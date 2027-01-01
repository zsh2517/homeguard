package integration

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/html"
	"homelab-gateway/internal/store"
)

// Submit the rendered fields, including checkboxes outside the main form.
// Reconstructing the form after a conflict catches lost selections on retry.
func siteCopyFields(t *testing.T, page response, initial bool) url.Values {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader(page.body))
	if err != nil {
		t.Fatal(err)
	}
	// x/net/html exposes template contents as descendants. Browsers keep
	// them outside the live form until the editor instantiates a row.
	var templates []*html.Node
	for n := range doc.Descendants() {
		if n.Type == html.ElementNode && n.Data == "template" {
			templates = append(templates, n)
		}
	}
	for _, n := range templates {
		n.Parent.RemoveChild(n)
	}
	attrs := func(n *html.Node) map[string]string {
		m := map[string]string{}
		for _, a := range n.Attr {
			m[a.Key] = a.Val
		}
		return m
	}
	form := url.Values{}
	var create, dialog bool
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		a := attrs(n)
		if n.Data == "form" && a["id"] == "site-settings" {
			create = a["method"] == "post" && a["action"] == "/sites"
		}
		if n.Data == "dialog" && a["id"] == "copy-options" {
			dialog = true
			if initial {
				for child := range n.Descendants() {
					if c := attrs(child); c["type"] == "checkbox" {
						optIn := c["data-fields"] == "path_allowlist" || c["data-fields"] == "cache_policy"
						if _, checked := c["checked"]; checked == optIn {
							t.Fatalf("unexpected copy default: %s %s checked=%t", c["name"], c["data-fields"], checked)
						}
					}
				}
			}
		}
		name := a["name"]
		if name == "" {
			continue
		}
		owner := a["form"]
		if owner == "" {
			for p := range n.Ancestors() {
				if p.Data == "form" {
					owner = attrs(p)["id"]
					break
				}
			}
		}
		if owner != "site-settings" {
			continue
		}
		switch n.Data {
		case "input":
			if a["type"] == "checkbox" || a["type"] == "radio" {
				if _, ok := a["checked"]; !ok {
					continue
				}
				if _, ok := a["value"]; !ok {
					a["value"] = "on"
				}
			}
			form.Add(name, a["value"])
		case "textarea":
			form.Set(name, "")
			if n.FirstChild != nil {
				form.Set(name, n.FirstChild.Data)
			}
		case "select":
			// Each rule has its own select with the same name.
			var value string
			var found bool
			for opt := range n.Descendants() {
				if opt.Type != html.ElementNode || opt.Data != "option" {
					continue
				}
				option := attrs(opt)
				if _, selected := option["selected"]; selected || !found {
					value, found = option["value"], true
				}
			}
			if found {
				form.Add(name, value)
			}
		}
	}
	if !create || !dialog || !form.Has("copy_source_id") {
		t.Fatal("copy page is not a create-only form")
	}
	return form
}

func TestSiteCopyFields(t *testing.T) {
	page := response{body: []byte(`
		<dialog id="copy-options">
			<input form="site-settings" name="copy_source_id" value="7">
			<template><input type="checkbox" name="copy_unused" form="site-settings"></template>
		</dialog>
		<form id="site-settings" method="post" action="/sites">
			<template><input name="cache_rule_pattern" value=""></template>
			<input name="cache_rule_pattern" value="^/private/">
			<select name="cache_rule_mode"><option value="no_store"></option></select>
			<input name="cache_rule_pattern" value="^/assets/">
			<select name="cache_rule_mode"><option value="no_store"></option><option value="force" selected></option></select>
		</form>`)}
	got := siteCopyFields(t, page, true)
	if !slices.Equal(got["cache_rule_pattern"], []string{"^/private/", "^/assets/"}) ||
		!slices.Equal(got["cache_rule_mode"], []string{"no_store", "force"}) {
		t.Fatalf("template controls or misaligned cache rows: %v", got)
	}
}

func TestSiteCopy(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("requires a migrated gateway test database")
	}
	control, _ := startServer(t, exe, false)
	admin := browser(t)
	login := request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	var me account
	if err := json.Unmarshal(login.body, &me); err != nil || me.ID == 0 {
		t.Fatal("missing administrator", err)
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := store.Store{DB: db}
	ctx := t.Context()
	tag := "copy-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	number := func(id int64) string { return strconv.FormatInt(id, 10) }
	cleanup := func(path string) { t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+path, nil, 204) }) }
	create := func(path string, data any) int64 {
		t.Helper()
		var saved struct{ ID int64 }
		if err := json.Unmarshal(request(t, admin, "POST", control+"/api"+path, data, 201).body, &saved); err != nil || saved.ID == 0 {
			t.Fatal("create", path, err)
		}
		cleanup(path + "/" + number(saved.ID))
		return saved.ID
	}
	users := create("/user-groups", map[string]any{"name": tag})
	group := create("/site-groups", map[string]any{"name": tag, "policy": "allowlist", "user_auth": true})
	origin := "http://" + tag + ".test"
	alias := "http://alias-" + tag + ".test"
	var raw [32]byte
	rand.Read(raw[:])
	key := base64.RawURLEncoding.EncodeToString(raw[:])
	headers := store.DefaultIdentityHeaders()
	headers.Enabled, headers.UID.Enabled, headers.UID.Name = true, true, "X-Copy-User"
	source := create("/sites", map[string]any{
		"name": tag, "public_url": origin, "aliases": []string{alias}, "upstream_url": control,
		"policy": "allowlist", "user_auth": true, "password_auth": true, "site_group_id": group,
		"allowed_user_ids": []int64{me.ID}, "allowed_user_group_ids": []int64{users},
		"access_log_mode": "brief", "request_log_mode": "detailed", "identity_headers": headers, "identity_header_key": key,
		"path_allowlist": "^/public/", "cache_policy": store.CachePolicy{Mode: "media", Rules: []store.CacheRule{
			{Pattern: "^/assets/", Mode: "force"},
		}},
	})
	path := "/sites/" + number(source)
	editor := request(t, admin, "GET", control+path+"/edit", nil, 200)
	names := []string{"active", "expired", "disabled", "excluded", "deleted"}
	for _, name := range names {
		fields := url.Values{"name": {name}, "password": {tag + "-" + name}}
		if name == "expired" {
			fields.Set("expires_at", "2000-01-02T03:04")
		}
		editor = submitForm(t, admin, editor, control+path+"/passwords", fields)
	}
	passwords := func(id int64) []store.SitePassword {
		t.Helper()
		list, err := s.SitePasswords(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	original := passwords(source)
	if len(original) != len(names) {
		t.Fatal("incomplete password fixture")
	}
	deleted := original[4].ID
	if err := s.DeleteSitePassword(ctx, source, deleted); err != nil {
		t.Fatal(err)
	}
	submitForm(t, admin, editor, control+path+"/passwords/"+number(original[2].ID), url.Values{"name": {"disabled"}})
	// Copy a public site whose private roster and login methods are inactive.
	request(t, admin, "PUT", control+"/api"+path, map[string]any{"name": tag, "public_url": origin, "upstream_url": control, "policy": "public"}, 200)
	siteForEdit := func(id int64) store.Site {
		t.Helper()
		site, err := s.SiteForEdit(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return site
	}
	before := siteForEdit(source)
	original = passwords(source)
	if len(original) != 4 || !original[1].Expired || original[2].Enabled {
		t.Fatal("missing expired or disabled password fixture")
	}
	count := func(want int) {
		t.Helper()
		var total int
		if err := db.QueryRow("SELECT count(*) FROM sites WHERE starts_with(name,$1)", tag).Scan(&total); err != nil || total != want {
			t.Fatalf("got %d sites, want %d: %v", total, want, err)
		}
	}
	unchanged := func() {
		t.Helper()
		if !reflect.DeepEqual(before, siteForEdit(source)) || !reflect.DeepEqual(original, passwords(source)) {
			t.Fatal("copy workflow changed the source site or its credentials")
		}
	}
	fields := func(page response, initial bool) url.Values {
		t.Helper()
		for _, text := range []string{key, path + "/identity-key/reveal", path + "/passwords/"} {
			if bytes.Contains(page.body, []byte(text)) {
				t.Fatal("copy page exposed key or source credential actions")
			}
		}
		for _, name := range names {
			if bytes.Contains(page.body, []byte(tag+"-"+name)) {
				t.Fatal("copy page exposed a plaintext password")
			}
		}
		f := siteCopyFields(t, page, initial)
		if f.Get("copy_source_id") != number(source) || !f.Has("copy_access") || !f.Has("copy_key") || f.Get("visibility") != "public" ||
			f.Get("allowed_user_ids") != number(me.ID) || f.Get("allowed_user_group_ids") != number(users) || f.Get("site_group_id") != number(group) {
			t.Fatal("missing source, key or inactive grants")
		}
		return f
	}
	open := func() response { return request(t, admin, "GET", control+path+"/copy", nil, 200) }
	draft := fields(open(), true)
	if draft.Get("path_allowlist") != "" || draft.Get("cache_mode") != "no_store" || draft.Has("cache_rule_pattern") {
		t.Fatal("copy inherited path exemptions or cache rules without opting in")
	}
	var ids []string
	for _, pw := range original {
		ids = append(ids, number(pw.ID))
	}
	if !slices.Equal(draft["copy_password_ids"], ids) || draft.Get("public_url") != origin || draft.Get("aliases") != alias || draft.Get("identity_uid_name") != "X-Copy-User" {
		t.Fatal("copy did not prefill the original site and every live credential")
	}
	// Abandoning the prefilled draft creates nothing.
	request(t, admin, "GET", control+"/sites", nil, 200)
	count(1)
	unchanged()

	// A replacement key must not be echoed or silently replaced by plaintext
	// identity headers when an unrelated validation error clears the input.
	rand.Read(raw[:])
	replacement := base64.RawURLEncoding.EncodeToString(raw[:])
	draft.Del("copy_key")
	draft.Set("identity_header_key", replacement)
	conflict := request(t, admin, "POST", control+"/sites", draft, 409)
	retry := siteCopyFields(t, conflict, false)
	if bytes.Contains(conflict.body, []byte(replacement)) || retry.Has("copy_key") || retry.Has("identity_headers_enabled") {
		t.Fatal("failed copy leaked or discarded the replacement key without disabling identity forwarding")
	}

	draft = fields(open(), true)
	draft.Set("name", tag+"-new")
	draft["copy_password_ids"] = ids[:3:3]
	addr := "http://new-" + tag + ".test"
	for _, url := range []string{origin, addr} {
		// First conflict is the main origin; second is the remaining alias.
		draft.Set("public_url", url)
		draft = fields(request(t, admin, "POST", control+"/sites", draft, 409), false)
		if draft.Get("public_url") != url || !slices.Equal(draft["copy_password_ids"], ids[:3]) {
			t.Fatal("conflict lost draft selections")
		}
		count(1)
	}
	draft.Set("aliases", "")
	draft.Add("copy_password_ids", number(deleted))
	failed := request(t, admin, "POST", control+"/sites", draft, 400)
	count(1)
	unchanged()
	draft = fields(failed, false)
	if !slices.Equal(draft["copy_password_ids"], ids[:3]) {
		t.Fatal("stale password did not leave a retryable selection")
	}
	saved := submitForm(t, admin, failed, control+"/sites", draft)
	if saved.url.Path != "/sites" {
		t.Fatal("copy did not return to site list")
	}
	count(2)
	lookup := func(url string) store.Site {
		t.Helper()
		var id int64
		if err := db.QueryRow("SELECT id FROM sites WHERE public_url=$1 AND deleted_at IS NULL", url).Scan(&id); err != nil || id == source {
			t.Fatal("missing independent copy", err)
		}
		cleanup("/sites/" + number(id))
		return siteForEdit(id)
	}
	cloned := lookup(addr)
	if cloned.PathAllowlist != "" || cloned.CachePolicy == nil || cloned.CachePolicy.Mode != "no_store" || len(cloned.CachePolicy.Rules) != 0 {
		t.Fatal("saved copy inherited path exemptions or cache rules without opting in")
	}
	private, user, password := cloned.PrivateAccess()
	if cloned.Policy != "public" || cloned.UserAuth || cloned.PasswordAuth || private != "allowlist" || !user || !password ||
		!slices.Equal(cloned.AllowedUserIDs, []int64{me.ID}) || !slices.Equal(cloned.AllowedUserGroupIDs, []int64{users}) ||
		cloned.SiteGroupID != group || len(cloned.Aliases) != 0 || cloned.AccessLogMode != "brief" || cloned.RequestLogMode != "detailed" ||
		!reflect.DeepEqual(cloned.IdentityHeaders, before.IdentityHeaders) {
		t.Fatal("public copy lost its inactive grants, identity headers or log preferences")
	}
	target := control + "/sites/" + number(cloned.ID)
	copied := passwords(cloned.ID)
	if len(copied) != 3 {
		t.Fatal("copy did not honor the password selection")
	}
	csrf := draft.Get("csrf_token")
	copyCredential(t, admin, target+"/identity-key/reveal", csrf, "", 200, key)
	for i, pw := range copied {
		old := original[i]
		if pw.ID == old.ID || pw.SiteID != cloned.ID || pw.Name != old.Name || pw.Enabled != old.Enabled || pw.Expired != old.Expired || !reflect.DeepEqual(pw.ExpiresAt, old.ExpiresAt) {
			t.Fatal("copy did not preserve password state under a new identity")
		}
		secret := tag + "-" + pw.Name
		copyCredential(t, admin, target+"/passwords/"+number(pw.ID)+"/reveal", csrf, "", 200, secret)
		copyCredential(t, admin, target+"/passwords/"+number(old.ID)+"/reveal", csrf, "", 404, secret)
	}
	// Mutating the new site's key and credentials must leave the source intact.
	submitForm(t, admin, failed, target+"/passwords/"+number(copied[0].ID), url.Values{"name": {"changed"}})
	request(t, admin, "PUT", fmt.Sprintf("%s/api/sites/%d", control, cloned.ID), map[string]any{
		"name": cloned.Name, "public_url": addr, "upstream_url": control, "policy": "allowlist", "clear_identity_header_key": true,
	}, 200)
	restored := siteForEdit(cloned.ID)
	if !restored.UserAuth || !restored.PasswordAuth || restored.IdentityHeaders.HasKey || passwords(cloned.ID)[0].Enabled {
		t.Fatal("failed to restore private settings and edit the copied credentials")
	}
	copyCredential(t, admin, control+path+"/identity-key/reveal", csrf, "", 200, key)
	unchanged()

	// A copy can opt out of credentials and the entire inactive roster.
	blank := fields(open(), true)
	for _, name := range []string{"copy_access", "copy_key", "copy_password_ids", "identity_headers_enabled"} {
		blank.Del(name)
	}
	bare := "http://empty-" + tag + ".test"
	blank.Set("public_url", bare)
	blank.Set("aliases", "")
	blank.Set("site_group_id", "0")
	request(t, admin, "POST", control+"/sites", blank, 200)
	empty := lookup(bare)
	if empty.SiteGroupID != 0 || len(empty.AllowedUserIDs)+len(empty.AllowedUserGroupIDs)+len(passwords(empty.ID)) != 0 || empty.IdentityHeaders.HasKey || empty.IdentityHeaders.Enabled {
		t.Fatal("deselected copy settings still granted access")
	}
	unchanged()
}
