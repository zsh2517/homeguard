package console

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

type providerType struct {
	Kind, Label, AccessLabel, SecretLabel string
}

var providerTypes = []providerType{
	{"alidns", "阿里云 DNS", "AccessKey ID", "AccessKey Secret"},
	{"tencentcloud", "腾讯云 DNSPod（国内版）", "SecretId", "SecretKey"},
	{"cloudflare", "Cloudflare", "", "API Token"},
	{"dynadot", "Dynadot", "API Key", "API Secret"},
}

type providerView struct {
	ID                int64
	Name, Kind, Label string
	Domains           []string
}

type zoneView struct {
	store.DNSZone
	Provider string
}

func submittedProvider(p store.DNSProvider, form url.Values) (store.DNSProvider, error) {
	if p.ID == 0 {
		p.Kind = form.Get("kind")
	}
	p.Name = strings.TrimSpace(form.Get("name"))
	p.AccessKey = strings.TrimSpace(form.Get("access_key"))
	p.Secret = strings.TrimSpace(form.Get("secret"))
	switch p.Kind {
	case "cloudflare":
		p.AccessKey = ""
	case "dynadot":
		if (p.AccessKey == "") != (p.Secret == "") || p.ID == 0 && p.AccessKey == "" {
			return p, fmt.Errorf("%w：Dynadot 的 API Key 和 API Secret 需同时填写。编辑时两项均留空可保留原凭据。", store.ErrBadInput)
		}
	}
	return p, nil
}

// A Dynadot API Key is also a credential in its own right.
func providerForEdit(p store.DNSProvider) store.DNSProvider {
	p.Secret = ""
	if p.Kind != "alidns" && p.Kind != "tencentcloud" {
		p.AccessKey = ""
	}
	return p
}

// Never pass a provider secret (including one just submitted) to templates.
func describeProviders(providers []store.DNSProvider, zones []store.DNSZone) []providerView {
	zonesByID := make(map[int64][]string)
	for _, zone := range zones {
		zonesByID[zone.ProviderID] = append(zonesByID[zone.ProviderID], zone.Domain)
	}
	rows := make([]providerView, 0, len(providers))
	for _, p := range providers {
		label := p.Kind
		for _, k := range providerTypes {
			if k.Kind == p.Kind {
				label = k.Label
				break
			}
		}
		rows = append(rows, providerView{p.ID, p.Name, p.Kind, label, zonesByID[p.ID]})
	}
	return rows
}

func describeZones(zones []store.DNSZone, providers []store.DNSProvider) []zoneView {
	names := make(map[int64]string)
	for _, p := range providers {
		names[p.ID] = p.Name
	}
	rows := make([]zoneView, 0, len(zones))
	for _, z := range zones {
		rows = append(rows, zoneView{z, names[z.ProviderID]})
	}
	return rows
}

func (c console) dnsPage(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	base, section, title := "/certificates/providers", "cert-providers", "DNS 提供商管理"
	domains := strings.HasPrefix(r.URL.Path, "/certificates/domains")
	if domains {
		base, section, title = "/certificates/domains", "cert-domains", "域名管理"
	}
	repo := c.store.Certificates
	providers, err := repo.Providers(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	zones, err := repo.Zones(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	provider := store.DNSProvider{Kind: "alidns"}
	var zone store.DNSZone
	status, msg, notice := 200, "", ""
	edit := r.URL.Path != base || r.Method == http.MethodPost
	action := base
	if id > 0 {
		if domains {
			for _, z := range zones {
				if z.ID == id {
					zone = z
					break
				}
			}
		} else {
			for _, p := range providers {
				if p.ID == id {
					provider = p
					break
				}
			}
		}
		if zone.ID == 0 && provider.ID == 0 {
			http.NotFound(w, r)
			return
		}
		action += "/" + strconv.FormatInt(id, 10) + "/save"
	}
	if r.Method == http.MethodPost {
		if strings.HasSuffix(r.URL.Path, "/delete") {
			edit = false
			if domains {
				audit.ManagementTarget(r, id, 0, zone.Domain)
				err = repo.DeleteZone(r.Context(), id)
			} else {
				audit.ManagementTarget(r, id, 0, provider.Name)
				err = repo.DeleteProvider(r.Context(), id)
			}
		} else if domains {
			zone.Domain = strings.TrimSpace(r.PostForm.Get("domain"))
			zone.ProviderID, err = strconv.ParseInt(r.PostForm.Get("provider_id"), 10, 64)
			audit.ManagementTarget(r, id, 0, zone.Domain)
			if err != nil || zone.ProviderID < 1 {
				err = fmt.Errorf("%w：请选择 DNS 提供商。", store.ErrBadInput)
			} else {
				_, err = repo.SaveZone(r.Context(), zone)
			}
		} else {
			provider, err = submittedProvider(provider, r.PostForm)
			audit.ManagementTarget(r, id, 0, provider.Name)
			if err == nil {
				_, err = repo.SaveProvider(r.Context(), provider)
			}
		}
		if err == nil {
			http.Redirect(w, r, base+"?saved=1", http.StatusSeeOther)
			return
		}
		status, msg = certFormResult(err)
	} else if r.URL.Query().Get("saved") == "1" {
		notice = "设置已保存。"
	}
	if edit {
		prefix := "添加"
		if id > 0 {
			prefix = "编辑"
		}
		if !domains {
			prefix += " "
		}
		title = prefix + strings.TrimSuffix(title, "管理")
	}
	c.render(w, r, status, "cert-dns.html", map[string]any{
		"user": u, "title": title, "section": section, "base": base, "domains": domains, "edit": edit, "action": action,
		"kinds": providerTypes, "providers": describeProviders(providers, zones), "zones": describeZones(zones, providers),
		"provider": providerForEdit(provider), "zone": zone, "error": msg, "notice": notice,
	})
}
