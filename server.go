package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"homelab-gateway/internal/appupgrade"
	"homelab-gateway/internal/certissuer"
	"homelab-gateway/internal/console"
	"homelab-gateway/internal/control"
	"homelab-gateway/internal/identity"
	"homelab-gateway/internal/nodeinstall"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/tlsfallback"
)

func currentBuild() nodelink.Build {
	return nodelink.Build{Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

func newController(stop context.Context, db *sql.DB, cfg gatewayConfig, restart func()) (http.Handler, *nodelink.Server, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := checkRuntimeRole(ctx, db); err != nil {
		return nil, nil, err
	}
	if err := checkSchema(ctx, db); err != nil {
		return nil, nil, err
	}
	s := &store.Store{DB: db}
	if cfg.Control.CertificateAESKey != "" {
		key, err := cfg.Control.certificateKey()
		if err != nil {
			return nil, nil, err
		}
		s.Certificates, err = store.NewCertificateStore(ctx, db, key, cfg.Control.ACMEStaging)
		clear(key)
		if err != nil {
			return nil, nil, err
		}
	} else {
		var inUse bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM site_https h JOIN sites s ON s.id=h.site_id WHERE s.deleted_at IS NULL)`).Scan(&inUse); err != nil {
			return nil, nil, err
		}
		if inUse {
			return nil, nil, errors.New("HTTPS bindings exist: restore control.certificate_aes_key or remove the bindings before disabling certificate management")
		}
	}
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
	if nodeinstall.ValidControl(cfg.Control.PublicURL) {
		manager.HandleFunc("GET "+nodeinstall.ScriptPath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, nodeinstall.Script)
			}
		})
		manager.HandleFunc("GET "+nodeinstall.BinaryPath, hub.ServeInstallBinary)
	}
	if err := hub.ConfigureUpgrade(currentBuild(), nil, 0); err != nil {
		log.Printf("node version reporting unavailable: %v", err)
	}
	// Opening /proc/self/exe pins the running Linux binary even if the path is
	// replaced on disk while the controller is online.
	if f, err := os.Open("/proc/self/exe"); err == nil {
		if info, err := f.Stat(); err == nil {
			if err := hub.ConfigureUpgrade(currentBuild(), f, info.Size()); err == nil {
				hub.SetUpgradeSourceClose(f.Close)
			} else {
				f.Close()
				log.Printf("node upgrade source unavailable: %v", err)
			}
		} else {
			f.Close()
			log.Printf("node upgrade source unavailable: %v", err)
		}
	}
	nodeOptions := console.NodeOptions{
		Manager: hub, Version: version, RestartControl: restart,
	}
	if installer, installErr := appupgrade.NewInstaller(); installErr == nil {
		nodeOptions.StagedUpdate = installer.Staged
		nodeOptions.ApplyUpdate = installer.InstallStaged
	} else {
		nodeOptions.StagedUpdate = func() (string, string, error) {
			path, _ := appupgrade.StagedPath()
			return path, "", installErr
		}
	}
	ui, err := console.New(s, cfg.Control.PublicURL, cfg.ExternalOIDC, nodeOptions)
	if err != nil {
		hub.Stop()
		return nil, nil, err
	}
	manager.Handle("/", ui)
	if s.Certificates != nil {
		hub.ConfigureCertificates(s.Certificates)
		go certissuer.Run(stop, s.Certificates, hub)
	}
	controlHTTP := s.ClientIPHandler(manager)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, nodelink.ServicePrefix) {
			hub.Handler().ServeHTTP(w, r)
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			// Node commands use their existing streams and do not change data-plane configuration.
			if strings.HasPrefix(r.URL.Path, "/nodes/") &&
				(strings.HasSuffix(r.URL.Path, "/upgrade") || strings.HasSuffix(r.URL.Path, "/restart")) {
				break
			}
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

func (w *nodeUpdateWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func serve(db *sql.DB, cfg gatewayConfig) error {
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	stop, finish := context.WithCancelCause(stop)
	defer finish(nil)
	restart := func() { finish(errRestart) }
	var addresses []string
	var handlers []http.Handler
	var gatewayTLS *tls.Config
	var fallback tlsfallback.Router
	if cfg.Control != nil {
		handler, hub, err := newController(stop, db, cfg, restart)
		if err != nil {
			return err
		}
		defer hub.Stop()
		defer context.AfterFunc(stop, hub.Stop)()
		handlers = append(handlers, handler)
		addresses = append(addresses, cfg.Control.Listen)
	}
	if g := cfg.Gateway; g != nil {
		client, err := nodelink.NewClient(g.ControlURL, g.ControlToken)
		if err != nil {
			return err
		}
		var install func(context.Context, nodelink.Upgrade, io.Reader) error
		var installIssue string
		if cfg.App.AllowUpgrade {
			installer, err := appupgrade.NewInstaller()
			if err != nil {
				installIssue = appupgrade.Issue(err)
				log.Printf("node upgrades disabled: %v", err)
			} else {
				install = func(ctx context.Context, upgrade nodelink.Upgrade, source io.Reader) error {
					return installer.Install(ctx, source, upgrade.Size, upgrade.SHA256)
				}
			}
		}
		client.ConfigureUpgrade(currentBuild(), nodelink.LocalPermissions{
			AllowUpgrade: cfg.App.AllowUpgrade, AllowRestart: cfg.App.AllowRestart, UpgradeIssue: installIssue,
		}, install, restart)
		admission := identity.NewNodeAdmission(client)
		data := newDataPlane(client.SiteByDomain, admission.Admit, client.IdentityKey)
		data.httpFallback = client.HTTPFallback
		data.handleHTTPS = client.HandleHTTPS
		data.requestLog = admission.RequestLogger(stop)
		defer data.verified.CloseIdleConnections()
		defer data.unverified.CloseIdleConnections()
		handler := client.ClientIPHandler(data)
		if g.HTTPSListen != "" {
			gatewayTLS = client.EnableTLS()
			fallback = client
		}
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
		if gatewayTLS != nil {
			handlers = append(handlers, handler)
			addresses = append(addresses, g.HTTPSListen)
		}
	}
	err := listenAndServe(stop, addresses, handlers, cfg.Control != nil, gatewayTLS, fallback)
	if errors.Is(context.Cause(stop), errRestart) {
		return errRestart
	}
	return err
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

func listenAndServe(stop context.Context, addresses []string, handlers []http.Handler, hasControl bool, gatewayTLS *tls.Config, fallback tlsfallback.Router) error {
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
		if gatewayTLS != nil && i == len(listeners)-1 {
			server.TLSConfig = gatewayTLS
			log.Printf("HTTPS listening on %s", l.Addr())
			go func() { done <- server.ServeTLS(tlsfallback.Wrap(l, fallback), "", "") }()
			continue
		}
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
