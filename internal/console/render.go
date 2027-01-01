package console

import (
	"embed"
	"fmt"
	"net/http"

	"github.com/nikolalohinski/gonja/v2"
	"github.com/nikolalohinski/gonja/v2/config"
	"github.com/nikolalohinski/gonja/v2/exec"
	"github.com/nikolalohinski/gonja/v2/loaders"
)

//go:embed templates/*.html
var templates embed.FS

//go:embed static/console.css
var stylesheet []byte

//go:embed static/console.js
var consoleScript []byte

//go:embed static/site-editor.js
var siteScript []byte

//go:embed static/password-actions.js
var passwordScript []byte

//go:embed static/node-proxy-export.js
var nodeProxyExportScript []byte

type Renderer struct {
	pages map[string]*exec.Template
}

func NewRenderer() (*Renderer, error) {
	entries, err := templates.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	sources := make(map[string]string, len(entries))
	for _, entry := range entries {
		source, err := templates.ReadFile("templates/" + entry.Name())
		if err != nil {
			return nil, err
		}
		sources["/"+entry.Name()] = string(source)
	}
	loader, err := loaders.NewMemoryLoader(sources)
	if err != nil {
		return nil, err
	}
	cfg := config.New()
	cfg.AutoEscape = true
	r := &Renderer{pages: make(map[string]*exec.Template)}
	for _, name := range []string{
		"control-site.html",
		"pki.html", "l4.html", "l4-logs.html",
		"groups.html", "user-group.html", "site-group.html",
		"cert-disabled.html", "cert-dns.html", "certificates.html", "cert-new.html", "certificate.html", "cert-issuances.html", "site-https.html",
		"nodes.html", "node-delete.html", "node-proxy-export.html", "node-restart.html", "node-install.html", "node-settings.html",
		"external-apps.html", "external-app.html", "external-app-delete.html",
		"oidc-interaction.html",
		"login.html", "external-error.html", "sites.html", "site.html", "users.html", "user.html", "profile.html", "password.html", "access-logs.html", "audit.html", "audit-cleanup.html", "user-delete.html",
		"register.html", "system-registration.html", "system-sessions.html", "system-invitations.html", "system-filing.html", "system-proxy.html", "system-captcha.html", "system-mail.html", "system-misc.html",
	} {
		page, err := exec.NewTemplate("/"+name, cfg, loader, gonja.DefaultEnvironment)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", name, err)
		}
		r.pages[name] = page
	}
	return r, nil
}

func (r *Renderer) Render(w http.ResponseWriter, status int, page string, ctx map[string]any) error {
	t, ok := r.pages[page]
	if !ok {
		return fmt.Errorf("unknown console template %q", page)
	}
	body, err := t.ExecuteToBytes(exec.NewContext(ctx))
	if err != nil {
		return fmt.Errorf("render %s: %w", page, err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	policy := "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'"
	if page == "login.html" {
		policy += "; img-src 'self'"
	}
	if siteKey, _ := ctx["turnstile_key"].(string); siteKey != "" {
		policy += "; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self'"
	} else if ctx["user"] != nil || page == "site.html" || page == "audit.html" || page == "password.html" || page == "login.html" || page == "register.html" || page == "profile.html" || page == "nodes.html" || page == "node-proxy-export.html" || page == "node-install.html" {
		policy += "; script-src 'self'; connect-src 'self'"
	}
	if page != "login.html" && page != "oidc-interaction.html" {
		policy += "; form-action 'self'"
	}
	if page == "oidc-interaction.html" {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	w.Header().Set("Content-Security-Policy", policy)
	w.WriteHeader(status)
	_, err = w.Write(body)
	return err
}

func (r *Renderer) Styles(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	if req.Method != http.MethodHead {
		_, _ = w.Write(stylesheet)
	}
}
func (r *Renderer) ConsoleScript(w http.ResponseWriter, req *http.Request) {
	serveScript(w, req, consoleScript)
}
func (r *Renderer) SiteScript(w http.ResponseWriter, req *http.Request) {
	serveScript(w, req, siteScript)
}
func (r *Renderer) PasswordScript(w http.ResponseWriter, req *http.Request) {
	serveScript(w, req, passwordScript)
}
func serveScript(w http.ResponseWriter, req *http.Request, script []byte) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	if req.Method != http.MethodHead {
		_, _ = w.Write(script)
	}
}
