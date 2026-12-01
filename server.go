package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"homelab-gateway/internal/console"
	"homelab-gateway/internal/control"
	"homelab-gateway/internal/identity"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
)

func newController(db *sql.DB, cfg gatewayConfig) (http.Handler, *nodelink.Server, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := checkRuntimeRole(ctx, db); err != nil {
		return nil, nil, err
	}
	if err := checkSchema(ctx, db); err != nil {
		return nil, nil, err
	}
	s := &store.Store{DB: db}
	if err := s.EnsureSelfNode(ctx, cfg.Control.SelfToken); err != nil {
		return nil, nil, err
	}
	if err := s.LoadProxySettings(ctx); err != nil {
		return nil, nil, err
	}
	auth, err := identity.New(db, cfg.Control.PublicURL)
	if err != nil {
		return nil, nil, err
	}
	issuer, _ := url.Parse(cfg.Control.PublicURL)
	host := hostname(issuer.Host)
	manager := http.NewServeMux()
	manager.Handle("/api/", control.New(s, host))
	manager.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if checkSchema(r.Context(), db) != nil {
			http.Error(w, "database not ready", 503)
			return
		}
		w.WriteHeader(200)
	})
	auth.Register(manager)
	hub := nodelink.NewServer(s, auth.NodeAuthorization, auth.NodeCall)
	ui, err := console.New(s, cfg.Control.PublicURL, cfg.ExternalOIDC, hub.LastSeen)
	if err != nil {
		hub.Stop()
		return nil, nil, err
	}
	manager.Handle("/", ui)
	controlHTTP := s.ClientIPHandler(manager)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, nodelink.ServicePrefix) {
			hub.Handler().ServeHTTP(w, r)
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			// Publish committed route and authorization changes before reporting success.
			w = &nodeUpdateWriter{ResponseWriter: w, notify: func() {
				if err := hub.NotifyAndWait(r.Context()); err != nil {
					log.Printf("node update acknowledgement pending: %v", err)
				}
			}}
		}
		controlHTTP.ServeHTTP(w, r)
	}), hub, nil
}

type nodeUpdateWriter struct {
	http.ResponseWriter
	notify func()
}

func (w *nodeUpdateWriter) WriteHeader(status int) {
	if w.notify != nil && status >= 200 {
		if status < 400 {
			w.notify()
		}
		w.notify = nil
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *nodeUpdateWriter) Write(p []byte) (int, error) {
	if w.notify != nil {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func serve(db *sql.DB, cfg gatewayConfig) error {
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	var addresses []string
	var handlers []http.Handler
	if cfg.Control != nil {
		handler, hub, err := newController(db, cfg)
		if err != nil {
			return err
		}
		defer hub.Stop()
		handlers = append(handlers, handler)
		addresses = append(addresses, cfg.Control.Listen)
	}
	if g := cfg.Gateway; g != nil {
		client, err := nodelink.NewClient(g.ControlURL, g.ControlToken)
		if err != nil {
			return err
		}
		admission := identity.NewNodeAdmission(client)
		data := newDataPlane(client.SiteByDomain, admission.Admit, client.IdentityKey)
		defer data.verified.CloseIdleConnections()
		defer data.unverified.CloseIdleConnections()
		handler := client.ClientIPHandler(data)
		go client.Run(stop)
		if c := cfg.Control; c != nil && c.Listen == g.Listen {
			public, _ := url.Parse(c.PublicURL)
			controlHandler := handlers[0]
			shared := dispatch(hostname(public.Host), controlHandler, handler)
			handlers[0] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// A node may dial the listener's address instead of the public issuer.
				if strings.HasPrefix(r.URL.Path, nodelink.ServicePrefix) && directRPC(r, c.Listen) {
					controlHandler.ServeHTTP(w, r)
					return
				}
				shared.ServeHTTP(w, r)
			})
		} else {
			handlers = append(handlers, handler)
			addresses = append(addresses, g.Listen)
		}
	}
	return listenAndServe(stop, addresses, handlers, cfg.Control != nil)
}

func directRPC(r *http.Request, listen string) bool {
	host := hostname(r.Host)
	if r.ProtoMajor != 2 || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		return false
	}
	if host == hostname(listen) {
		return true
	}
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	bound := hostname(addr.String())
	return host == bound || (host == "localhost" && net.ParseIP(bound).IsLoopback())
}

func listenAndServe(stop context.Context, addresses []string, handlers []http.Handler, hasControl bool) error {
	var listeners []net.Listener
	for _, addr := range addresses {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return err
		}
		listeners = append(listeners, listener)
	}
	done := make(chan error, len(listeners))
	var servers []*http.Server
	for i, l := range listeners {
		server := &http.Server{Handler: handlers[i], ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second}
		if hasControl && i == 0 {
			server.Protocols = new(http.Protocols)
			server.Protocols.SetHTTP1(true)
			server.Protocols.SetUnencryptedHTTP2(true)
		}
		servers = append(servers, server)
		log.Printf("HTTP listening on %s", l.Addr())
		go func() { done <- server.Serve(l) }()
	}
	var err error
	select {
	case <-stop.Done():
	case err = <-done:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		if server.Shutdown(ctx) != nil {
			server.Close()
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
