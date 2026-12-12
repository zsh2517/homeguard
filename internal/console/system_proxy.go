package console

import (
	"net/http"

	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/store"
)

func (c console) registerProxy(mux *http.ServeMux) {
	mux.HandleFunc("GET /system/proxy", c.authorized(true, c.proxySettings))
	mux.HandleFunc("POST /system/proxy", c.managed("system.proxy", c.proxySettings))
}

func (c console) proxySettings(w http.ResponseWriter, r *http.Request, u store.User) {
	policy := c.store.ProxySettings()
	mode, ranges := policy.Mode, policy.Ranges()
	status, message := http.StatusOK, ""
	if r.Method == http.MethodPost {
		mode = r.PostForm.Get("mode")
		if mode != "direct" || r.PostForm.Has("trusted_proxies") {
			ranges = r.PostForm.Get("trusted_proxies")
		}
		proposed, err := clientip.ParsePolicy(mode, ranges)
		if err != nil {
			status, message = http.StatusBadRequest, err.Error()
		} else {
			if err := c.store.SetProxySettings(r.Context(), proposed); err != nil {
				dbFailure(w, err)
				return
			}
			http.Redirect(w, r, "/system/proxy?saved=1", http.StatusSeeOther)
			return
		}
	}
	c.render(w, r, status, "system-proxy.html", map[string]any{
		"user": u, "title": "前置代理", "section": "system", "system_tab": "proxy",
		"mode": mode, "trusted_proxies": ranges, "error": message, "saved": r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1",
	})
}
