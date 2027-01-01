package console

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

//go:embed static/certificates.js
var certificateScript []byte

func (c console) registerCertificates(mux *http.ServeMux) {
	c.registerPKI(mux)
	mux.HandleFunc("GET /assets/certificates.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, certificateScript) })
	get := func(path, section string, fn userHandler) {
		mux.HandleFunc("GET "+path, c.authorized(true, c.withCertificates(section, fn)))
	}
	post := func(path, op string, fn userHandler) {
		mux.HandleFunc("POST "+path, c.managed(op, c.withCertificates("certificates", fn)))
	}
	for _, dir := range []struct{ base, section, op string }{
		{"/certificates/providers", "cert-providers", "dns_provider."},
		{"/certificates/domains", "cert-domains", "dns_zone."},
	} {
		get(dir.base, dir.section, c.dnsPage)
		get(dir.base+"/new", dir.section, c.dnsPage)
		get(dir.base+"/{id}", dir.section, c.dnsPage)
		post(dir.base, dir.op+"create", c.dnsPage)
		post(dir.base+"/{id}/save", dir.op+"update", c.dnsPage)
		post(dir.base+"/{id}/delete", dir.op+"delete", c.dnsPage)
	}
	get("/certificates", "certificates", c.certificates)
	get("/certificates/new", "certificates", c.newCertificate)
	get("/certificates/issuances", "certificates", c.certificateIssuances)
	get("/certificates/{id}", "certificates", c.certificateDetail)
	post("/certificates", "certificate.create", c.newCertificate)
	post("/certificates/{id}/nodes", "certificate.nodes", c.certificateDetail)
	post("/certificates/{id}/retry", "certificate.retry", c.certificateDetail)
	post("/certificates/{id}/delete", "certificate.delete", c.certificateDetail)
	get("/sites/{id}/https", "sites", c.siteHTTPS)
	post("/sites/{id}/https", "site.https", c.siteHTTPS)
}

func (c console) withCertificates(section string, next userHandler) userHandler {
	return func(w http.ResponseWriter, r *http.Request, u store.User) {
		if c.store.Certificates == nil {
			status := 200
			if r.Method == http.MethodPost {
				status = http.StatusConflict
			}
			c.render(w, r, status, "cert-disabled.html", map[string]any{"title": "证书管理未启用", "section": section, "user": u})
			return
		}
		next(w, r, u)
	}
}

func certFormResult(err error) (int, string) {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return 409, "名称或域名已被使用，请检查后重试。"
		case "23503", "23001":
			return 409, "关联项目不存在或仍在使用，请核对域名、证书及站点绑定。"
		}
	}
	return formResult(err)
}

type certificateView struct {
	store.Certificate
	TypeLabel, StateLabel, Badge, Expiry string
	Usable                               bool
}

func describeCertificate(cert store.Certificate, now time.Time) certificateView {
	v := certificateView{Certificate: cert, TypeLabel: "固定解析", Expiry: "尚未签发"}
	if cert.Kind == "wildcard" {
		v.TypeLabel = "泛解析"
	}
	if cert.NotAfter != nil {
		v.Expiry = cert.NotAfter.In(auditZone).Format("2006-01-02 15:04 MST")
		v.Usable = now.Before(*cert.NotAfter)
	}
	switch cert.Status {
	case "pending":
		v.StateLabel, v.Badge = "待申请", "badge-warn"
		if v.Usable {
			v.StateLabel = "等待续期"
		}
	case "issuing":
		v.StateLabel, v.Badge = "申请中", "badge-warn"
		if v.Usable {
			v.StateLabel = "续期中"
		}
	case "failed":
		v.StateLabel, v.Badge = "申请失败", "badge-danger"
		if v.Usable {
			v.StateLabel = "续期失败"
		}
	case "ready":
		v.StateLabel, v.Badge = "有效", "badge-ok"
		if !v.Usable {
			v.StateLabel, v.Badge = "已过期", "badge-danger"
		}
	}
	if cert.PublicOnly {
		v.Usable, v.StateLabel, v.Badge = false, "仅公开证书", "badge-warn"
	}
	return v
}

func (c console) certificates(w http.ResponseWriter, r *http.Request, u store.User) {
	certs, err := c.store.Certificates.Certificates(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	rows := make([]certificateView, 0, len(certs))
	now := time.Now()
	for _, cert := range certs {
		rows = append(rows, describeCertificate(cert, now))
	}
	c.render(w, r, 200, "certificates.html", map[string]any{
		"user": u, "section": "certificates", "title": "服务器证书", "certs": rows, "staging": c.store.Certificates.IsStaging(),
		"deleted": r.URL.Query().Get("deleted") == "1",
	})
}

func siteHTTPSMap(bindings []store.SiteHTTPS) map[int64]store.SiteHTTPS {
	bySite := make(map[int64]store.SiteHTTPS, len(bindings))
	for _, b := range bindings {
		bySite[b.SiteID] = b
	}
	return bySite
}

func submittedCertificate(form url.Values, kind string) (store.Certificate, error) {
	domains := strings.FieldsFunc(form.Get("domains"), func(r rune) bool { return r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ',' || r == '，' })
	if kind == "auto" {
		kind = "fixed"
		for _, domain := range domains {
			if strings.HasPrefix(domain, "*.") {
				kind = "wildcard"
				break
			}
		}
	}
	cert := store.Certificate{Name: strings.TrimSpace(form.Get("name")), Kind: kind, Method: form.Get("challenge"), Domains: domains}
	if cert.Kind == "wildcard" {
		var err error
		cert.NodeIDs, err = selectedIDs(form, "node_ids")
		if err != nil {
			return cert, err
		}
		if cert.Method != "dns-01" {
			return cert, fmt.Errorf("%w：泛解析证书仅支持 DNS-01。", store.ErrBadInput)
		}
	}
	if form.Get("accept_terms") != "1" {
		return cert, fmt.Errorf("%w：申请证书前请确认 Let's Encrypt 服务条款。", store.ErrBadInput)
	}
	return cert, nil
}

// Check each DNS owner before queueing, without reading the provider secrets.
func requestCertificate(ctx context.Context, repo store.CertificateRepository, cert store.Certificate, binding *store.SiteHTTPS) (int64, error) {
	if cert.Method == "dns-01" {
		zones, err := repo.Zones(ctx)
		if err != nil {
			return 0, err
		}
		for _, domain := range cert.Domains {
			owner := "_acme-challenge." + strings.TrimPrefix(domain, "*.")
			if _, ok := store.MatchZone(zones, owner); !ok {
				return 0, fmt.Errorf("%w：%s 未匹配托管域名，请核对域名或先在域名管理中添加 DNS 区域。", store.ErrBadInput, domain)
			}
		}
	}
	return repo.CreateCertificate(ctx, cert, binding)
}

func (c console) certificateFormData(r *http.Request, data map[string]any) ([]store.GatewayNode, error) {
	nodes, err := c.store.GatewayNodes(r.Context())
	if err != nil {
		return nil, err
	}
	providers, err := c.store.Certificates.Providers(r.Context())
	if err != nil {
		return nil, err
	}
	zones, err := c.store.Certificates.Zones(r.Context())
	if err != nil {
		return nil, err
	}
	data["nodes"] = nodes
	data["zones"] = describeZones(zones, providers)
	data["staging"] = c.store.Certificates.IsStaging()
	return nodes, nil
}

func (c console) newCertificate(w http.ResponseWriter, r *http.Request, u store.User) {
	cert := store.Certificate{Kind: "fixed", Method: "dns-01"}
	status, msg := 200, ""
	if r.Method == http.MethodPost {
		var err error
		cert, err = submittedCertificate(r.PostForm, r.PostForm.Get("kind"))
		audit.ManagementTarget(r, 0, 0, cert.Name)
		if err == nil {
			var id int64
			id, err = requestCertificate(r.Context(), c.store.Certificates, cert, nil)
			if err == nil {
				http.Redirect(w, r, fmt.Sprintf("/certificates/%d?queued=1", id), http.StatusSeeOther)
				return
			}
		}
		status, msg = certFormResult(err)
	}
	data := map[string]any{"title": "申请证书", "section": "certificates", "user": u, "cert": cert, "error": msg, "domains": strings.Join(cert.Domains, "\n")}
	if _, err := c.certificateFormData(r, data); err != nil {
		dbFailure(w, err)
		return
	}
	c.render(w, r, status, "cert-new.html", data)
}

func (c console) certificateDetail(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	repo := c.store.Certificates
	certs, err := repo.Certificates(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	var cert store.Certificate
	for _, item := range certs {
		if item.ID == id {
			cert = item
			break
		}
	}
	if cert.ID == 0 {
		http.NotFound(w, r)
		return
	}
	status, msg, notice := 200, "", ""
	target := "/certificates/" + strconv.FormatInt(id, 10)
	if r.Method == http.MethodPost {
		audit.ManagementTarget(r, id, 0, cert.Name)
		switch {
		case strings.HasSuffix(r.URL.Path, "/delete"):
			err = repo.DeleteCertificate(r.Context(), id)
			target = "/certificates?deleted=1"
		case strings.HasSuffix(r.URL.Path, "/retry"):
			err = repo.RetryCertificate(r.Context(), id)
			target += "?queued=1"
		case strings.HasSuffix(r.URL.Path, "/nodes"):
			var ids []int64
			ids, err = selectedIDs(r.PostForm, "node_ids")
			if err == nil {
				err = repo.SetCertificateNodes(r.Context(), id, ids)
			}
			target += "?saved=1"
		}
		if err == nil {
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		status, msg = certFormResult(err)
	} else if r.URL.Query().Get("queued") == "1" {
		notice = "申请已提交。可刷新查看签发状态。"
	} else if r.URL.Query().Get("saved") == "1" {
		notice = "节点授权已保存。"
	}
	history, err := loadIssuances(r.Context(), repo, r.URL.Query(), id)
	if err != nil {
		status, msg := certFormResult(err)
		http.Error(w, msg, status)
		return
	}
	data := map[string]any{"user": u, "section": "certificates", "title": cert.Name, "cert": describeCertificate(cert, time.Now()), "error": msg, "notice": notice, "history": history}
	data["staging"] = repo.IsStaging()
	if cert.Staging != repo.IsStaging() {
		c.render(w, r, status, "certificate.html", data)
		return
	}
	if cert.Kind == "wildcard" {
		data["nodes"], err = c.store.GatewayNodes(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	bindings, err := repo.SiteBindings(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	sites, err := c.store.Sites(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	bySite := siteHTTPSMap(bindings)
	var bound, pending []store.Site
	for _, site := range sites {
		binding := bySite[site.ID]
		if binding.CertificateID == cert.ID {
			bound = append(bound, site)
		}
		if binding.PendingCertificateID == cert.ID {
			pending = append(pending, site)
		}
	}
	data["bound"] = bound
	data["pending"] = pending
	c.render(w, r, status, "certificate.html", data)
}
