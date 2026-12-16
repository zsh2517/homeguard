package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"homelab-gateway/internal/console"
)

type controlConfig struct {
	Listen    string
	PublicURL string `toml:"public_url"`
	SelfToken string `toml:"self_token"`
}

type nodeConfig struct {
	Enabled      *bool `toml:"enabled"`
	Listen       string
	ControlURL   string `toml:"control_url"`
	ControlToken string `toml:"control_token"`
}

type appConfig struct {
	AllowUpgrade bool `toml:"allowUpgrade"`
	AllowRestart bool `toml:"allowRestart"`
}

type gatewayConfig struct {
	App          appConfig `toml:"app"`
	Control      *controlConfig
	Gateway      *nodeConfig
	ExternalOIDC []console.ExternalProvider `toml:"external_oidc"`
}

func loadConfig() (gatewayConfig, error) {
	// Older installations have always accepted standalone restarts. An
	// explicit local false opts out independently of binary replacement.
	cfg := gatewayConfig{App: appConfig{AllowRestart: true}}
	path := os.Getenv("GATEWAY_CONFIG")
	if path == "" {
		path = "homeguard.toml"
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, fmt.Errorf("open %s (set GATEWAY_CONFIG to its path): %w", path, err)
	}
	defer f.Close()
	if err = toml.NewDecoder(f).DisallowUnknownFields().Decode(&cfg); err != nil {
		return cfg, err
	}
	if cfg.Control == nil && cfg.Gateway == nil {
		return cfg, errors.New("configure at least one of [control] or [gateway]")
	}
	// Disabled components need no credentials or network configuration.
	if g := cfg.Gateway; g != nil && g.Enabled != nil && !*g.Enabled {
		cfg.Gateway = nil
	}
	// Keep the established single-address override for development and CI.
	if addr := os.Getenv("LISTEN_ADDR"); addr != "" {
		if cfg.Gateway != nil && (cfg.Control == nil || cfg.Gateway.Listen == cfg.Control.Listen) {
			cfg.Gateway.Listen = addr
		}
		if cfg.Control != nil {
			cfg.Control.Listen = addr
		}
	}
	if c := cfg.Control; c != nil {
		if err := validateListener(c.Listen); err != nil {
			return cfg, err
		}
		if c.PublicURL, err = configOrigin("control.public_url", c.PublicURL); err != nil {
			return cfg, err
		}
		if c.SelfToken, err = configToken("control.self_token", c.SelfToken); err != nil {
			return cfg, err
		}
	} else if len(cfg.ExternalOIDC) != 0 {
		return cfg, errors.New("external_oidc requires [control]")
	}
	if g := cfg.Gateway; g != nil {
		if err := validateListener(g.Listen); err != nil {
			return cfg, err
		}
		if g.ControlURL, err = nodeOrigin(g.ControlURL); err != nil {
			return cfg, err
		}
		if g.ControlToken, err = configToken("gateway.control_token", g.ControlToken); err != nil {
			return cfg, err
		}
		if g.ControlToken == "" {
			return cfg, errors.New("[gateway] requires control_token")
		}
		if c := cfg.Control; c != nil && c.Listen != g.Listen {
			_, a, _ := net.SplitHostPort(c.Listen)
			_, b, _ := net.SplitHostPort(g.Listen)
			if a == b {
				return cfg, errors.New("use identical listen addresses to share one port")
			}
		}
	}
	return cfg, nil
}

// Only explicit whole-field references are expanded, so credentials in errors
// and unrelated TOML values never undergo shell interpolation.
func configToken(field, value string) (string, error) {
	if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") {
		name := value[2 : len(value)-1]
		var ok bool
		if value, ok = os.LookupEnv(name); !ok || value == "" {
			return "", fmt.Errorf("%s references an unset environment variable", field)
		}
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return "", fmt.Errorf("%s cannot contain whitespace", field)
	}
	return value, nil
}

func validateListener(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	n, parseErr := strconv.Atoi(port)
	if err != nil || parseErr != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid listen address %q", addr)
	}
	return nil
}

func nodeOrigin(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		host, port, err := net.SplitHostPort(raw)
		if err != nil || validateListener(raw) != nil {
			return "", errors.New("gateway.control_url must be an HTTP(S) origin or host:port")
		}
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		raw = "http://" + net.JoinHostPort(host, port)
	}
	return configOrigin("gateway.control_url", raw)
}

func configOrigin(field, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return "", fmt.Errorf("%s must be an absolute HTTP or HTTPS origin", field)
	}
	return u.Scheme + "://" + u.Host, nil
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
