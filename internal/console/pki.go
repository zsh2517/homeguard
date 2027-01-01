package console

import (
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

//go:embed static/pki.js
var pkiScript []byte

var pkiTitles = map[string]string{"server": "服务器证书", "client": "客户端证书", "ca": "CA 证书", "trust": "信任证书"}

func (c console) registerPKI(mux *http.ServeMux) {
	mux.HandleFunc("GET /assets/pki.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, pkiScript) })
	handle := func(fn userHandler) userHandler {
		return func(w http.ResponseWriter, r *http.Request, u store.User) {
			kind := r.PathValue("kind")
			if pkiTitles[kind] == "" {
				http.NotFound(w, r)
				return
			}
			c.withCertificates(pkiSection(kind), fn)(w, r, u)
		}
	}
	mux.HandleFunc("GET /pki/{kind}", c.authorized(true, handle(c.pkiList)))
	mux.HandleFunc("GET /pki/{kind}/new", c.authorized(true, handle(c.pkiCreate)))
	mux.HandleFunc("POST /pki/{kind}", c.managed("pki.create", handle(c.pkiCreate)))
	mux.HandleFunc("GET /pki/{kind}/{id}", c.authorized(true, handle(c.pkiDetail)))
	mux.HandleFunc("GET /pki/{kind}/{id}/public", c.authorized(true, handle(c.pkiDetail)))
	for _, op := range []string{"append", "default", "delete"} {
		mux.HandleFunc("POST /pki/{kind}/{id}/"+op, c.managed("pki."+op, handle(c.pkiDetail)))
	}
}

func pkiSection(kind string) string {
	if kind == "server" {
		return "certificates"
	}
	return "pki-" + kind
}

func pkiData(kind string, u store.User) map[string]any {
	base := "/pki/" + kind
	back := base
	if kind == "server" {
		back = "/certificates"
	}
	return map[string]any{"title": pkiTitles[kind], "kind": kind, "section": pkiSection(kind), "base": base, "back": back, "user": u}
}

type pkiRow struct {
	store.PKIItem
	Expiry, Source string
}

func describePKI(item store.PKIItem) pkiRow {
	source := "ACME"
	switch item.Method {
	case "imported":
		source = "导入"
	case "local":
		source = "CA 签发"
		if item.Kind == "ca" {
			source = "自签根 CA"
		}
	}
	return pkiRow{item, item.NotAfter.In(auditZone).Format("2006-01-02 15:04 MST"), source}
}

func (c console) pkiList(w http.ResponseWriter, r *http.Request, u store.User) {
	kind := r.PathValue("kind")
	if kind == "server" {
		http.Redirect(w, r, "/certificates", http.StatusSeeOther)
		return
	}
	items, err := c.store.Certificates.PKIList(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	var rows []pkiRow
	for _, item := range items {
		if item.Kind == kind {
			rows = append(rows, describePKI(item))
		}
	}
	data := pkiData(kind, u)
	data["items"] = rows
	if r.URL.Query().Get("deleted") == "1" {
		data["notice"] = "已删除证书。"
	}
	c.render(w, r, http.StatusOK, "pki.html", data)
}

func (c console) pkiCreate(w http.ResponseWriter, r *http.Request, u store.User) {
	kind := r.PathValue("kind")
	upload := r.URL.Query().Get("mode") == "import" || kind == "trust"
	repo := c.store.Certificates
	data := pkiData(kind, u)
	status := http.StatusOK
	days := "365"
	if kind == "ca" {
		days = "3650"
	}
	var caID int64
	if r.Method == http.MethodPost {
		f := r.PostForm
		days = f.Get("days")
		upload = f.Get("mode") == "import"
		var id int64
		var err error
		req := store.PKIRequest{Name: f.Get("name"), Kind: kind, Default: f.Get("default") == "1"}
		switch f.Get("mode") {
		case "import":
			req.Chain = []byte(f.Get("chain"))
			req.Key = []byte(f.Get("key"))
			id, err = repo.PKIImport(r.Context(), req)
			clear(req.Key)
		case "issue":
			req.CommonName, req.Organization = f.Get("subject"), f.Get("organization")
			req.Days, _ = strconv.Atoi(days)
			req.Hosts = strings.FieldsFunc(f.Get("hosts"), func(ch rune) bool { return strings.ContainsRune(" ,，\r\n\t", ch) })
			if v := f.Get("ca_id"); v != "" {
				caID, err = strconv.ParseInt(v, 10, 64)
				if err != nil || caID < 1 {
					err = fmt.Errorf("%w：请选择签发 CA", store.ErrBadInput)
				}
				req.CAID = caID
			}
			if err == nil {
				id, err = repo.PKIIssue(r.Context(), req)
			}
		default:
			err = fmt.Errorf("%w：请选择新建或导入", store.ErrBadInput)
		}
		if err == nil {
			http.Redirect(w, r, fmt.Sprintf("/pki/%s/%d?saved=1", kind, id), http.StatusSeeOther)
			return
		}
		status, data["error"] = certFormResult(err)
		// Do not pass the form, PEM strings or request to any renderer.
		for _, k := range []string{"name", "subject", "organization", "hosts", "default"} {
			data[k] = f.Get(k)
		}
	}
	data["title"] = "导入" + pkiTitles[kind]
	if !upload && kind == "ca" {
		data["title"] = "新建根 CA"
	}
	if !upload && (kind == "server" || kind == "client") {
		data["title"] = "签发" + pkiTitles[kind]
		list, err := repo.PKIList(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
		var issuers []pkiRow
		for _, item := range list {
			if item.Kind == "ca" && item.HasKey && item.Usable {
				issuers = append(issuers, describePKI(item))
				if item.Default && caID == 0 {
					caID = item.ID
				}
			}
		}
		data["issuers"] = issuers
		data["ca_id"] = caID
	}
	data["days"] = days
	data["create"], data["upload"] = true, upload
	c.render(w, r, status, "pki.html", data)
}

func (c console) pkiDetail(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	kind := r.PathValue("kind")
	ctx, repo := r.Context(), c.store.Certificates
	items, err := repo.PKIList(ctx)
	if err != nil {
		dbFailure(w, err)
		return
	}
	var row pkiRow
	for _, item := range items {
		if item.ID == id && item.Kind == kind {
			row = describePKI(item)
			break
		}
	}
	if row.ID == 0 || row.NotAfter.IsZero() {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/public") {
		crt, err := repo.PKIPublic(ctx, id)
		if err != nil {
			dbFailure(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="homeguard-%s-%d.pem"`, kind, id))
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodHead {
			_, _ = w.Write(crt)
		}
		return
	}
	data := pkiData(kind, u)
	target := fmt.Sprintf("/pki/%s/%d", kind, id)
	status := http.StatusOK
	if r.Method == http.MethodPost {
		audit.ManagementTarget(r, id, 0, row.Name)
		switch {
		case strings.HasSuffix(r.URL.Path, "/default") && kind == "ca":
			err = repo.PKISetDefault(ctx, id)
		case strings.HasSuffix(r.URL.Path, "/append"):
			err = repo.PKIAppend(ctx, id, []byte(r.PostForm.Get("chain")))
		case strings.HasSuffix(r.URL.Path, "/delete") && kind != "server":
			err = repo.DeleteCertificate(ctx, id)
			if err == nil {
				http.Redirect(w, r, "/pki/"+kind+"?deleted=1", http.StatusSeeOther)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		if err == nil {
			http.Redirect(w, r, target+"?saved=1", http.StatusSeeOther)
			return
		}
		status, data["error"] = certFormResult(err)
	} else if r.URL.Query().Get("saved") == "1" {
		data["notice"] = "证书设置已保存。"
	}
	detail, err := repo.PKIDetail(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrBadInput) {
			http.Error(w, err.Error(), http.StatusBadRequest)
		} else {
			dbFailure(w, err)
		}
		return
	}
	data["title"], data["item"], data["chain"], data["path"] = row.Name, row, detail, target
	data["append_open"] = status != http.StatusOK && strings.HasSuffix(r.URL.Path, "/append")
	data["can_append"] = row.Method == "local" || row.Method == "imported"
	c.render(w, r, status, "pki.html", data)
}
