package console

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

type certChoice struct {
	certificateView
	Value, Summary, Reason, GrantWarning string
	Uncovered                            []string
}

type certChoiceGroup struct {
	Key, Label string
	Options    []certChoice
}

type certificateMenu struct {
	Groups                 []certChoiceGroup
	Active, Label, Warning string
}

func siteCertificateMenu(certs []store.Certificate, hosts []string, site store.Site, nodes []store.GatewayNode, staging bool, selected string) certificateMenu {
	menu := certificateMenu{Active: "off", Label: "不绑定证书", Groups: []certChoiceGroup{
		{Key: "fixed", Label: "可用的固定解析"},
		{Key: "wildcard", Label: "可用的泛解析"},
		{Key: "new", Label: "新申请"},
		{Key: "unavailable", Label: "不可用证书"},
	}}
	nodeNames := make(map[int64]string, len(nodes))
	for _, node := range nodes {
		nodeNames[node.ID] = node.Name
	}
	now := time.Now()
	for _, cert := range certs {
		row := certChoice{certificateView: describeCertificate(cert, now), Value: strconv.FormatInt(cert.ID, 10)}
		index := 0
		if cert.Kind == "wildcard" {
			index = 1
			var missing []string
			for _, id := range site.NodeIDs {
				if !slices.Contains(cert.NodeIDs, id) {
					name := nodeNames[id]
					if name == "" {
						name = fmt.Sprintf("#%d", id)
					}
					missing = append(missing, name)
				}
			}
			if len(missing) != 0 {
				row.GrantWarning = "未授权节点 " + strings.Join(missing, "、")
			} else if len(cert.NodeIDs) == 0 {
				row.GrantWarning = "尚未授权任何节点"
			}
		}
		for _, host := range hosts {
			if !store.CertificateCovers(cert.Domains, host) {
				row.Uncovered = append(row.Uncovered, host)
			}
		}
		switch {
		case cert.Staging != staging:
			row.Reason = "签发环境不同"
		case len(hosts) == 0 || len(row.Uncovered) == len(hosts):
			row.Reason = "未覆盖本站域名"
		case len(row.Uncovered) > 0 && row.Uncovered[0] == hosts[0]:
			row.Reason = "仅匹配附加入口"
		case !row.Usable:
			row.Reason = row.StateLabel
		}
		if row.Reason != "" {
			index = 3
		}
		row.Summary = fmt.Sprintf("%s · %s · 覆盖 %d/%d", row.TypeLabel, cert.Name, len(hosts)-len(row.Uncovered), len(hosts))
		if row.Value == selected {
			menu.Active = menu.Groups[index].Key
			menu.Label = row.Summary
			menu.Warning = row.Reason
			if row.GrantWarning != "" {
				menu.Warning += " " + row.GrantWarning
			}
			if len(row.Uncovered) > 0 {
				menu.Warning += " 未覆盖 " + strings.Join(row.Uncovered, "、")
			}
		}
		menu.Groups[index].Options = append(menu.Groups[index].Options, row)
	}
	for _, key := range []int{0, 1} {
		slices.SortStableFunc(menu.Groups[key].Options, func(a, b certChoice) int { return len(a.Uncovered) - len(b.Uncovered) })
	}
	if selected == "new-single" {
		menu.Active, menu.Label = "new", "新申请 · 单域名"
	}
	if selected == "new-multi" {
		menu.Active, menu.Label = "new", "新申请 · 多域名 / 泛解析"
	}
	return menu
}

func httpsOrigins(site store.Site) bool {
	for _, origin := range append([]string{site.PublicURL}, site.Aliases...) {
		if !strings.HasPrefix(origin, "https://") {
			return false
		}
	}
	return true
}

func (c console) siteHTTPS(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	site, err := c.store.SiteForEdit(r.Context(), id)
	if err != nil {
		status, msg := certFormResult(err)
		http.Error(w, msg, status)
		return
	}
	hosts, err := exportSiteHosts(site)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	repo := c.store.Certificates
	bindings, err := repo.SiteBindings(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	binding := siteHTTPSMap(bindings)[id]
	binding.SiteID = id
	selected := strconv.FormatInt(binding.CertificateID, 10)
	draft := store.Certificate{Kind: "fixed", Name: site.Domain, Domains: hosts, Method: "dns-01"}
	status, msg, notice := 200, "", ""
	if r.Method == http.MethodPost && r.PostForm.Has("pending_id") && r.PostForm.Get("pending_id") != strconv.FormatInt(binding.PendingCertificateID, 10) {
		// A successful issuance can switch the live certificate while this
		// page is open. Do not undo that switch with a stale form.
		status, msg = http.StatusConflict, "站点的待切换证书已变化。已加载最新设置，请核对后重新提交。"
	} else if r.Method == http.MethodPost {
		audit.ManagementTarget(r, id, id, site.Name)
		selected = r.PostForm.Get("certificate_id")
		binding.ForceHTTPS = r.PostForm.Has("force_https")
		target := fmt.Sprintf("/sites/%d/https?saved=1", id)
		switch selected {
		case "new-single", "new-multi":
			kind := "auto"
			if selected == "new-single" {
				kind = "fixed"
			} else if r.PostForm.Has("restrict_nodes") {
				kind = "wildcard"
			}
			draft, err = submittedCertificate(r.PostForm, kind)
			if selected == "new-single" {
				draft.Domains = []string{site.Domain}
			}
			if err == nil {
				var certID int64
				certID, err = requestCertificate(r.Context(), repo, draft, &binding)
				if err == nil {
					target = fmt.Sprintf("/certificates/%d?queued=1", certID)
				}
			}
		default:
			var certID int64
			certID, err = strconv.ParseInt(selected, 10, 64)
			if err != nil || certID < 0 {
				err = fmt.Errorf("%w：请选择证书或取消绑定。", store.ErrBadInput)
			} else {
				settings := binding
				settings.CertificateID = certID
				err = repo.BindSite(r.Context(), settings)
			}
			if err != nil {
				selected = strconv.FormatInt(binding.CertificateID, 10)
			}
		}
		if err == nil {
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		status, msg = certFormResult(err)
	} else if r.URL.Query().Get("saved") == "1" {
		notice = "站点 HTTPS 设置已保存。"
	}
	certs, err := repo.Certificates(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	data := map[string]any{
		"user": u, "title": "HTTPS 与证书", "section": "sites", "site": site, "https": binding,
		"error": msg, "notice": notice, "cert": draft, "domains": strings.Join(draft.Domains, "\n"),
		"selected": selected, "quick": true, "http_origin": !httpsOrigins(site),
	}
	if binding.PendingCertificateID != 0 {
		for _, cert := range certs {
			if cert.ID == binding.PendingCertificateID {
				data["pending"] = describeCertificate(cert, time.Now())
				break
			}
		}
	}
	nodes, err := c.certificateFormData(r, data)
	if err != nil {
		dbFailure(w, err)
		return
	}
	data["menu"] = siteCertificateMenu(certs, hosts, site, nodes, repo.IsStaging(), selected)
	c.render(w, r, status, "site-https.html", data)
}
