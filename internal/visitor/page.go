package visitor

import (
	_ "embed"
	"log"
	"net/http"
	"sync"

	"github.com/nikolalohinski/gonja/v2"
	"github.com/nikolalohinski/gonja/v2/config"
	"github.com/nikolalohinski/gonja/v2/exec"
	"github.com/nikolalohinski/gonja/v2/loaders"
)

//go:embed page.html
var source string

var template = sync.OnceValues(func() (*exec.Template, error) {
	loader, err := loaders.NewMemoryLoader(map[string]string{"/page.html": source})
	if err != nil {
		return nil, err
	}
	cfg := config.New()
	cfg.AutoEscape = true
	return exec.NewTemplate("/page.html", cfg, loader, gonja.DefaultEnvironment)
})

func Error(w http.ResponseWriter, status int, title, message string) {
	Page(w, status, map[string]any{"title": title, "message": message})
}

func Page(w http.ResponseWriter, status int, values map[string]any) {
	values["problem"] = status >= 400
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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
