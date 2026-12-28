package console

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"homelab-gateway/internal/store"
)

// Keep the control entry independent of ordinary site authentication, grants
// and upstream settings, including when a stale or modified form is submitted.
func submittedControlSite(form url.Values, site store.Site) (store.Site, error) {
	for field := range form {
		switch field {
		case "csrf_token", "public_url", "aliases", "request_log_mode":
		default:
			return site, errors.New("此处仅支持设置控制面入口地址和访问日志。")
		}
	}
	site.PublicURL = strings.TrimSpace(form.Get("public_url"))
	if aliases := submittedAliases(form); aliases != nil {
		site.Aliases = aliases
	}
	if form.Has("request_log_mode") {
		site.RequestLogMode = form.Get("request_log_mode")
	}
	return site, nil
}

func (c console) controlSiteForm(w http.ResponseWriter, r *http.Request, current store.User, site store.Site) {
	status, message, field := http.StatusOK, "", ""
	if r.Method == http.MethodPost {
		var err error
		site, err = submittedControlSite(r.PostForm, site)
		normalized := site
		if err == nil {
			err = normalized.NormalizeControl()
		}
		if err != nil {
			status = http.StatusBadRequest
			message, field = siteValidationError(err)
		} else {
			_, err = c.store.SaveControlSite(r.Context(), normalized)
			if err == nil {
				http.Redirect(w, r, "/sites?saved=1", http.StatusSeeOther)
				return
			}
			status, message = formResult(err)
		}
	}
	c.render(w, r, status, "control-site.html", map[string]any{
		"title": "HomeGuard 控制面", "user": current, "site": site,
		"aliases": strings.Join(site.Aliases, "\n"), "control_origin": c.origin,
		"control_issue": c.nodes.ControlSiteIssue, "error": message, "error_field": field,
	})
}
