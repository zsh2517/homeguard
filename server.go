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
	"homelab-gateway/internal/l4log"
	"homelab-gateway/internal/nodeinstall"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/tlsfallback"
)

func currentBuild() nodelink.Build {
	return nodelink.Build{Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

type controller struct {
	http.Handler
	hub     *nodelink.Server
	ingress bool
}

func newController(stop context.Context, db *sql.DB, cfg gatewayConfig, restart func(), issue string) (*controller, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := checkRuntimeRole(ctx, db); err != nil {
		return nil, err
	}
	if err := checkSchema(ctx, db); err != nil {
		return nil, err
	}
	s := &store.Store{DB: db}
	if cfg.Control.CertificateAESKey != "" {
		key, err := cfg.Control.certificateKey()
		if err != nil {
			return nil, err
		}
		s.Certificates, err = store.NewCertificateStore(ctx, db, key, cfg.Control.ACMEStaging)
		clear(key)
		if err != nil {
			return nil, err
		}
	} else {
		var inUse bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM site_https h JOIN sites s ON s.id=h.site_id WHERE s.deleted_at IS NULL) OR EXISTS(SELECT FROM gateway_l4_certificates)`).Scan(&inUse); err != nil {
			return nil, err
		}
		if inUse {
			return nil, errors.New("HTTPS bindings exist: restore control.certificate_aes_key or remove website and L4 certificate references before disabling certificate management")
		}
	}
	if err := s.EnsureSelfNode(ctx, cfg.Control.SelfToken); err != nil {
		return nil, err
	}
	local, _ := cfg.controlIngress()
	enabled, err := s.EnsureControlSite(ctx, cfg.Control.PublicURL, local)
	if err != nil {
		return nil, err
	}
	if err := s.LoadProxySettings(ctx); err != nil {
		return nil, err
	}
	auth, err := identity.New(db, cfg.Control.PublicURL)
	if err != nil {
		return nil, err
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
	hub.ConfigureL4Logs(func(ctx context.Context, id int64, entries []l4log.Entry) error {
		return l4log.Append(ctx, db, id, entries)
	})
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
		Manager: hub, Version: version, RestartControl: restart, ControlSiteIssue: issue,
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
		return nil, err
	}
	manager.Handle("/", ui)
	if s.Certificates != nil {
		hub.ConfigureCertificates(s.Certificates)
		go certissuer.Run(stop, s.Certificates, hub)
	}
	controlHTTP := s.ClientIPHandler(manager)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	})
	return &controller{Handler: handler, hub: hub, ingress: enabled}, nil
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
	listeners, problems, err := bindListeners(cfg)
	if err != nil {
		return err
	}
	defer listeners.close()
	var handlers []http.Handler
	var gatewayTLS *tls.Config
	var fallback tlsfallback.Router
	local, issue := cfg.controlIngress()
	if issue != "" {
		problems = append(problems, issue)
	}
	for _, message := range problems {
		log.Print(message)
	}
	var ctrl *controller
	var tcpLogs *l4log.Queue
	var mux *l4Manager
	if cfg.Control != nil {
		ctrl, err = newController(stop, db, cfg, restart, strings.Join(problems, " "))
		if err != nil {
			return err
		}
		defer ctrl.hub.Stop()
		handlers = append(handlers, ctrl)
	}
	if g := cfg.Gateway; g != nil {
		var client *nodelink.Client
		if local {
			client, err = nodelink.NewSelfClient(listeners[0], g.ControlToken)
		} else {
			client, err = nodelink.NewClient(g.ControlURL, g.ControlToken)
		}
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
		if ctrl != nil && ctrl.ingress {
			data.control = ctrl
		}
		if c := cfg.Control; c != nil {
			public, _ := url.Parse(c.PublicURL)
			client.ReserveControlHost(hostname(public.Host))
		}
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
		if c := cfg.Control; c != nil && c.Listen == g.Listen {
			public, _ := url.Parse(c.PublicURL)
			controlHandler := handlers[0]
			shared := handler
			if !ctrl.ingress {
				// Preserve shared-port access until a usable route exists,
				// including when a conflicting seed needs manual repair.
				shared = dispatch(hostname(public.Host), controlHandler, handler)
			}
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
		}
		if gatewayTLS != nil {
			handlers = append(handlers, handler)
		}
		policy := cfg.listenerPolicy()
		extended := policy.MoreHTTP || policy.MoreHTTPS || strings.TrimSpace(policy.AllowedPorts) != ""
		if extended || gatewayTLS != nil {
			tcpLogs = l4log.NewQueue(client.SendL4Logs)
		}
		if extended {
			// Keep bindListeners' original sockets intact for deferred shutdown.
			listeners = append(boundListeners(nil), listeners...)
			mux = startL4(stop, policy, client, handler, listeners, finish, tcpLogs.Record)
		} else {
			client.ConfigureL4(policy, nil)
		}
		// Keep the authenticated session alive until pending close records have
		// been sent. The last batch uses that same session, including for SELF.
		linkCtx, disconnect := context.WithCancel(context.WithoutCancel(stop))
		defer disconnect()
		go client.Run(linkCtx)
	}
	err = serveListeners(stop, listeners, handlers, cfg.Control != nil, gatewayTLS, fallback, tcpLogs, func() {
		finish(nil)
		if mux != nil {
			mux.close()
		}
		if tcpLogs != nil {
			tcpLogs.Close()
		}
		if ctrl != nil {
			ctrl.hub.Stop()
		}
	})
	if errors.Is(context.Cause(stop), errRestart) {
		return errRestart
	}
	if cause := context.Cause(stop); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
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

type boundListeners []net.Listener

func (ls boundListeners) close() {
	for _, l := range ls {
		if l != nil {
			l.Close()
		}
	}
}

// Bind control first, before starting SELF. Keep the index of an unavailable
// public listener so that a surviving HTTPS socket can never serve plaintext.
func bindListeners(cfg gatewayConfig) (boundListeners, []string, error) {
	var addresses, problems []string
	if c := cfg.Control; c != nil {
		addresses = append(addresses, c.Listen)
	}
	if g := cfg.Gateway; g != nil {
		if cfg.Control == nil || cfg.Control.Listen != g.Listen {
			addresses = append(addresses, g.Listen)
		}
		if g.HTTPSListen != "" {
			addresses = append(addresses, g.HTTPSListen)
		}
	}
	listeners := make(boundListeners, len(addresses))
	for i, addr := range addresses {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			if cfg.Control != nil && i > 0 {
				problems = append(problems, "网关监听失败，请检查端口后重启。 "+err.Error())
				continue
			}
			listeners.close()
			return nil, nil, err
		}
		listeners[i] = listener
	}
	return listeners, problems, nil
}

func serveListeners(stop context.Context, listeners boundListeners, handlers []http.Handler, hasControl bool, gatewayTLS *tls.Config, fallback tlsfallback.Router, tcpLogs *l4log.Queue, drain func()) error {
	done := make(chan error, len(listeners))
	var servers []*http.Server
	var legacy net.Listener
	for i, l := range listeners {
		if l == nil {
			continue
		}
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
			var record func(l4log.Entry)
			if tcpLogs != nil {
				record = tcpLogs.Record
			}
			legacy = tlsfallback.WrapLogged(l, fallback, record)
			go func() { done <- server.ServeTLS(legacy, "", "") }()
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
	if legacy != nil {
		legacy.Close()
	}
	if drain != nil {
		drain()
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
