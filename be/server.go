package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"homelab-gateway/internal/control"
	"homelab-gateway/internal/identity"
	"homelab-gateway/internal/store"
)

func webUI(dir string) (http.Handler, error) {
	assets := os.DirFS(dir)
	if _, err := fs.Stat(assets, "index.html"); err != nil {
		return nil, fmt.Errorf("control UI: build fe with pnpm build: %w", err)
	}
	files := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", 405)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" {
			info, err := fs.Stat(assets, name)
			if err == nil && info.Mode().IsRegular() {
				files.ServeHTTP(w, r)
				return
			}
		}
		// Assets or unregistered protocol paths should never return the SPA document.
		if strings.HasPrefix(name, "assets/") || strings.HasPrefix(name, ".well-known/") || strings.HasPrefix(name, "oidc/") || path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		clone := r.Clone(r.Context())
		clone.URL.Path = "/"
		files.ServeHTTP(w, clone)
	}), nil
}

func serve(db *sql.DB) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := checkRuntimeRole(ctx, db); err != nil {
		return err
	}
	if err := checkSchema(ctx, db); err != nil {
		return err
	}
	ui, err := webUI(cfg.Control.UIDir)
	if err != nil {
		return err
	}
	s := &store.Store{DB: db}
	auth, err := identity.New(db, cfg.Control.PublicURL)
	if err != nil {
		return err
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
	manager.Handle("/", ui)
	data := newDataPlane(s.SiteByDomain, auth.Allow)
	defer data.verified.CloseIdleConnections()
	defer data.unverified.CloseIdleConnections()
	handlers := []http.Handler{manager}
	addresses := []string{cfg.Control.Listen}
	if cfg.Data.Listen == cfg.Control.Listen {
		handlers[0] = dispatch(host, manager, data)
	} else {
		handlers = append(handlers, data)
		addresses = append(addresses, cfg.Data.Listen)
	}
	return listenAndServe(addresses, handlers)
}

func listenAndServe(addresses []string, handlers []http.Handler) error {
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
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
