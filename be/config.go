package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type gatewayConfig struct {
	Control struct {
		Listen    string
		PublicURL string `toml:"public_url"`
		UIDir     string `toml:"ui_dir"`
	}
	Data struct{ Listen string }
}

func loadConfig() (gatewayConfig, error) {
	var cfg gatewayConfig
	path := os.Getenv("GATEWAY_CONFIG")
	if path == "" {
		path = "gateway.toml"
		if _, err := os.Stat(path); os.IsNotExist(err) {
			path = filepath.Join("..", "gateway.toml")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, fmt.Errorf("open gateway config (set GATEWAY_CONFIG to its path): %w", err)
	}
	defer f.Close()
	if err := toml.NewDecoder(f).DisallowUnknownFields().Decode(&cfg); err != nil {
		return cfg, err
	}
	if addr := os.Getenv("LISTEN_ADDR"); addr != "" {
		if cfg.Control.Listen == cfg.Data.Listen {
			cfg.Data.Listen = addr
		}
		cfg.Control.Listen = addr
	}
	for _, addr := range []string{cfg.Control.Listen, cfg.Data.Listen} {
		_, port, err := net.SplitHostPort(addr)
		n, parseErr := strconv.Atoi(port)
		if err != nil || parseErr != nil || n < 1 || n > 65535 {
			return cfg, fmt.Errorf("invalid listen address %q", addr)
		}
	}
	_, controlPort, _ := net.SplitHostPort(cfg.Control.Listen)
	_, dataPort, _ := net.SplitHostPort(cfg.Data.Listen)
	if controlPort == dataPort && cfg.Control.Listen != cfg.Data.Listen {
		return cfg, errors.New("use identical listen addresses to share one port")
	}
	issuer, err := url.Parse(cfg.Control.PublicURL)
	if err != nil || issuer.Scheme != "http" || issuer.Hostname() == "" || issuer.User != nil || issuer.Opaque != "" ||
		(issuer.Path != "" && issuer.Path != "/") || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" {
		return cfg, errors.New("control.public_url must be an absolute HTTP origin")
	}
	cfg.Control.PublicURL = "http://" + issuer.Host
	if cfg.Control.UIDir == "" {
		return cfg, errors.New("control.ui_dir is required")
	}
	if !filepath.IsAbs(cfg.Control.UIDir) {
		cfg.Control.UIDir = filepath.Join(filepath.Dir(path), cfg.Control.UIDir)
	}
	return cfg, nil
}

// HTTP Host can include a port or a bracketed IPv6 literal.
func hostname(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		authority = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(authority, "[]"), "."))
}

func dispatch(controlHost string, control, data http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostname(r.Host) == controlHost {
			control.ServeHTTP(w, r)
			return
		}
		data.ServeHTTP(w, r)
	})
}
