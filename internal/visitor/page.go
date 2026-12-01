package visitor

import (
	_ "embed"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sync"

	"github.com/nikolalohinski/gonja/v2"
	"github.com/nikolalohinski/gonja/v2/config"
	"github.com/nikolalohinski/gonja/v2/exec"
	"github.com/nikolalohinski/gonja/v2/loaders"
	"homelab-gateway/internal/store"
)

//go:embed page.html
var source string

const ScriptPath = "/_gateway/assets/site-login.js"

//go:embed site-login.js
var loginScript []byte

func Script(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		_, _ = w.Write(loginScript)
	}
}

// The issuer is configuration, but a URL inserted in a CSP directive must
// also be a single, concrete source (no wildcard, semicolon or whitespace).
var cspAuthority = regexp.MustCompile(`^[a-zA-Z0-9.\-:\[\]]+$`)

func probeOrigin(values map[string]any) string {
	raw, _ := values["probe_url"].(string)
	silent, _ := values["silent_url"].(string)
	account, _ := values["account_url"].(string)
	if raw == "" || silent == "" || account == "" {
		return ""
	}
	probe, err := url.Parse(raw)
	if err != nil || probe.Scheme != "http" && probe.Scheme != "https" || probe.User != nil || !cspAuthority.MatchString(probe.Host) ||
		probe.Hostname() == "" || probe.Path != "/oidc/account-status" {
		return ""
	}
	next, err := url.ParseRequestURI(silent)
	if err != nil || next.IsAbs() || next.Host != "" || next.EscapedPath() != "/_gateway/login/account" || next.Query().Get("prompt") != "none" {
		return ""
	}
	return probe.Scheme + "://" + probe.Host
}

var template = sync.OnceValues(func() (*exec.Template, error) {
	loader, err := loaders.NewMemoryLoader(map[string]string{"/page.html": source})
	if err != nil {
		return nil, err
	}
	cfg := config.New()
	cfg.AutoEscape = true
	return exec.NewTemplate("/page.html", cfg, loader, gonja.DefaultEnvironment)
})

func Error(w http.ResponseWriter, site store.Site, status int, title, message string) {
	Page(w, site, status, title, map[string]any{"message": message})
}

func Page(w http.ResponseWriter, site store.Site, status int, title string, values map[string]any) {
	if site.Name != "" && (status < http.StatusBadRequest || site.ShowSiteNameOnError) {
		title += " " + site.Name
	}
	values["title"] = title
	values["problem"] = status >= 400
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	policy := "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	checked, _ := values["checked"].(bool)
	key, _ := values["turnstile_key"].(string)
	origin := probeOrigin(values)
	if origin != "" && !checked {
		values["checking"] = true
		values["script_path"] = ScriptPath
		policy += "; connect-src " + origin
	}
	if key != "" {
		policy += "; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com"
	} else if origin != "" && !checked {
		policy += "; script-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", policy)
	page, err := template()
	var body []byte
	if err == nil {
		body, err = page.ExecuteToBytes(exec.NewContext(values))
	}
	if err != nil {
		log.Printf("render visitor page: %v", err)
		http.Error(w, "无法显示页面", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
