package console

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/store"
)

//go:embed static/l4-model.js
var l4ModelScript []byte

//go:embed static/l4-editor.js
var l4EditorScript []byte

//go:embed static/l4.js
var l4Script []byte

func (c console) registerL4(mux *http.ServeMux) {
	for name, script := range map[string][]byte{"l4-model.js": l4ModelScript, "l4-editor.js": l4EditorScript, "l4.js": l4Script} {
		mux.HandleFunc("GET /assets/"+name, func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, script) })
	}
	mux.HandleFunc("GET /l4", c.authorized(true, c.l4Page))
	mux.HandleFunc("GET /l4/features", c.authorized(true, c.l4Page))
	mux.HandleFunc("GET /l4/config", c.authorized(true, c.l4Config))
	mux.HandleFunc("POST /nodes/{id}/l4", c.managedLarge("node.l4", c.saveL4Node))
	mux.HandleFunc("POST /l4/features", c.managedLarge("l4.features", c.saveL4Features))
}

func (c console) l4Page(w http.ResponseWriter, r *http.Request, u store.User) {
	title, section, view := "四层网关", "l4", "list"
	if r.URL.Path == "/l4/features" {
		title, section, view = "首包特征管理", "l4-features", "features"
	}
	c.render(w, r, http.StatusOK, "l4.html", map[string]any{
		"title": title, "section": section, "view": view, "user": u,
	})
}

type l4NodeView struct {
	store.L4Node
	Online bool
}

type l4View struct {
	Nodes           []l4NodeView
	Features        []l4.Feature
	HTTPPrefixes    []string
	FeatureRevision int64
	Certificates    []store.PKIItem
}

// The graph is loaded on demand, so the old node forms don't depend on the
// editor. This endpoint returns references only, never node-link snapshots.
func (c console) l4Config(w http.ResponseWriter, r *http.Request, _ store.User) {
	ctx := r.Context()
	nodes, err := c.store.L4Nodes(ctx)
	if err != nil {
		dbFailure(w, err)
		return
	}
	view := l4View{HTTPPrefixes: l4.HTTPPrefixes()}
	for _, node := range nodes {
		row := l4NodeView{L4Node: node}
		if c.nodes.Manager != nil {
			_, row.Online = c.nodes.Manager.LastSeen(node.ID)
		}
		view.Nodes = append(view.Nodes, row)
	}
	view.Features, view.FeatureRevision, err = c.store.L4Features(ctx)
	if err != nil {
		dbFailure(w, err)
		return
	}
	if c.store.Certificates != nil {
		view.Certificates, err = c.store.Certificates.PKIList(ctx)
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(view)
}

func readL4Form(w http.ResponseWriter, r *http.Request, dst any) (int64, bool) {
	revision, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	raw := strings.TrimSpace(r.PostForm.Get("config"))
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || revision < 0 || raw == "null" || dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "配置格式或版本无效，请刷新后重试。", http.StatusBadRequest)
		return 0, false
	}
	return revision, true
}

func l4Result(w http.ResponseWriter, err error) {
	if err != nil {
		status, message := formResult(err)
		http.Error(w, message, status)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c console) saveL4Node(w http.ResponseWriter, r *http.Request, _ store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	var cfg l4.Config
	if rev, ok := readL4Form(w, r, &cfg); ok {
		l4Result(w, c.store.SaveL4WithOptions(r.Context(), id, rev, cfg, r.PostForm.Get("discard_paused") == "1"))
	}
}

func (c console) saveL4Features(w http.ResponseWriter, r *http.Request, _ store.User) {
	var features []l4.Feature
	if rev, ok := readL4Form(w, r, &features); ok {
		l4Result(w, c.store.SaveL4Features(r.Context(), rev, features))
	}
}
