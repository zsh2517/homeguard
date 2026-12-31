package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"homelab-gateway/internal/identity"
	"homelab-gateway/internal/store"
)

// Use the gateway's actual admission path, including session validation.
type cacheTestLink struct{}

func (cacheTestLink) Authorization() (json.RawMessage, error) { return json.RawMessage("1"), nil }
func (cacheTestLink) Call(context.Context, []byte) ([]byte, error) {
	return []byte(`{"Status":200,"State":"allow","Principal":{"Method":"account","UID":42},"Revision":1,"ValidFor":60000000000}`), nil
}

func TestSiteCacheAfterAdmission(t *testing.T) {
	const etag = `"preview-v1"`
	const expires = "Thu, 01 Jan 1970 00:00:00 GMT"
	upstream := []string{"private, no-cache", "must-revalidate"}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/base/preview/photo.jpg" {
			t.Errorf("unexpected upstream path %q", r.URL.Path)
		}
		for _, v := range upstream {
			w.Header().Add("Cache-Control", v)
		}
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", expires)
		w.Header().Set("ETag", etag)
		w.Header().Set("Vary", "Accept")
		w.Header().Set("X-Seen-UID", r.Header.Get("X-Homeguard-Uid"))
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Write([]byte("image"))
	}))
	defer up.Close()

	noStore := []string{"private, no-store"}
	forced := []string{"private, max-age=86400"}
	for _, tc := range []struct {
		name, access, uid string
		policy            *store.CachePolicy
		want              []string
	}{
		{"public default", "public", "", nil, noStore},
		{"protected default", "protected", "42", nil, noStore},
		{"protected follow", "protected", "", &store.CachePolicy{Mode: "follow"}, upstream},
		{"protected follow with identity", "protected", "42", &store.CachePolicy{Mode: "follow"}, upstream},
		{"public follow with identity", "public", "0", &store.CachePolicy{Mode: "follow"}, upstream},
		{"public media", "public", "", &store.CachePolicy{Mode: "media"}, forced},
		{"protected static", "protected", "42", &store.CachePolicy{Mode: "static"}, forced},
		{"protected force", "protected", "42", &store.CachePolicy{Mode: "no_store", Rules: []store.CacheRule{
			{Pattern: "^/preview/photo[.]jpg$", Mode: "force"},
		}}, forced},
		{"allowlisted override", "allowlisted", "0", &store.CachePolicy{Mode: "follow", Rules: []store.CacheRule{
			{Pattern: "^/preview/photo[.]jpg$", Mode: "custom", MaxAge: 0, MustRevalidate: true},
		}}, []string{"private, max-age=0, must-revalidate"}},
		{"protected no store", "protected", "", &store.CachePolicy{Mode: "media", Rules: []store.CacheRule{
			{Pattern: "^/preview/", Mode: "no_store"},
		}}, noStore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := store.Site{ID: 1, Enabled: true, UpstreamURL: up.URL + "/base", PublicURL: "https://app.test",
				Policy: "authenticated", UserAuth: true, CachePolicy: tc.policy}
			if tc.access == "public" {
				site.Policy = "public"
			} else if tc.access == "allowlisted" {
				site.PathAllowlist = "^/preview/"
			}
			if tc.uid != "" {
				cfg := store.DefaultIdentityHeaders()
				cfg.Enabled, cfg.UID.Enabled = true, true
				site.IdentityHeaders = &cfg
			}
			if err := site.PrepareCachePolicy(); err != nil {
				t.Fatal(err)
			}
			d := proxyForTest(&site)
			defer d.verified.CloseIdleConnections()
			d.admit = identity.NewNodeAdmission(cacheTestLink{}).Admit
			for _, status := range []int{http.StatusOK, http.StatusNotModified} {
				r := httptest.NewRequest("GET", site.PublicURL+"/preview/photo.jpg?v=1", nil)
				if tc.access == "protected" {
					r.AddCookie(&http.Cookie{Name: "hg_session", Value: strings.Repeat("a", 43)})
				}
				if status == http.StatusNotModified {
					r.Header.Set("If-None-Match", etag)
				}
				w := httptest.NewRecorder()
				d.ServeHTTP(w, r)
				h := w.Result().Header
				if w.Code != status || !slices.Equal(h.Values("Cache-Control"), tc.want) {
					t.Fatalf("got %d %q, want %d %q", w.Code, h.Values("Cache-Control"), status, tc.want)
				}
				if h.Get("ETag") != etag || h.Get("Vary") != "Accept" || h.Get("Set-Cookie") != "theme=dark" || h.Get("X-Seen-UID") != tc.uid {
					t.Errorf("unexpected proxy metadata: %v", h)
				}
				if slices.Equal(tc.want, upstream) {
					if h.Get("Pragma") != "no-cache" || h.Get("Expires") != expires {
						t.Error("follow mode lost upstream cache headers")
					}
				} else if h.Values("Pragma") != nil || h.Values("Expires") != nil {
					t.Error("overridden cache policy kept conflicting cache headers")
				}
			}
		})
	}
}

func TestCachePolicyCannotOverrideGatewayResponses(t *testing.T) {
	site := store.Site{ID: 1, Enabled: true, PublicURL: "https://app.test", Policy: "authenticated", UserAuth: true,
		CachePolicy: &store.CachePolicy{Mode: "follow", Rules: []store.CacheRule{{Pattern: "^/", Mode: "force"}}}}
	d := proxyForTest(&site)
	d.admit = identity.NewNodeAdmission(cacheTestLink{}).Admit
	for method, status := range map[string]int{"GET": 303, "HEAD": 303, "POST": 401} {
		w := httptest.NewRecorder()
		d.ServeHTTP(w, httptest.NewRequest(method, site.PublicURL+"/image.jpg", nil))
		if w.Code != status || !slices.Equal(w.Result().Header.Values("Cache-Control"), []string{"private, no-store"}) {
			t.Errorf("%s: got %d %v", method, w.Code, w.Header())
		}
	}
}

func TestCacheAssetTypes(t *testing.T) {
	for _, tc := range []struct {
		path, typ     string
		media, static bool
	}{
		{"/asset/1", "image/avif", true, true},
		{"/asset/2", "video/quicktime", true, true},
		{"/asset/3", "font/woff2", true, true},
		{"/asset/4", "application/vnd.ms-fontobject", true, true},
		{"/asset/5", "text/css; charset=utf-8", false, true},
		{"/asset/6", "Application/JavaScript", false, true},
		{"/audio.mp3", "audio/mpeg", false, false},
		{"/first.PNG", "", true, true},
		{"/one.WOFF2", "application/octet-stream", true, true},
		{"/two.mp4", "", true, true},
		{"/main.mjs", "", false, true},
		{"/private.css", "text/html", false, false},
		{"/photo.jpg", "application/json", false, false},
		{"/asset", "", false, false},
	} {
		for mode, want := range map[string]bool{"media": tc.media, "static": tc.static} {
			if got := cacheableAsset(tc.path, tc.typ, mode == "static"); got != want {
				t.Errorf("%s %s %q: %v", mode, tc.path, tc.typ, got)
			}
		}
	}
}

func TestExtensionlessPreviewRevalidation(t *testing.T) {
	r := httptest.NewRequest("GET", "/preview/42", nil)
	for _, tc := range []struct{ mode, want string }{
		{"media", ""}, {"static", ""}, {"no_store", "private, no-store"},
		{"force", "private, max-age=86400"}, {"follow", "private, no-cache"},
	} {
		h := http.Header{"Cache-Control": {"private, no-cache"}, "Etag": {`"image"`}}
		applyResponseCachePolicy(&http.Response{StatusCode: 304, Header: h}, r, store.CacheRule{Mode: tc.mode})
		if h.Get("Cache-Control") != tc.want || h.Get("ETag") != `"image"` {
			t.Errorf("%s: %v", tc.mode, h)
		}
	}
}

func TestCacheOverrideOnlyForSuccessfulReads(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
		want   string
	}{
		{"HEAD", 200, "private, max-age=60"},
		{"GET", 206, "private, max-age=60"},
		{"POST", 200, "private, no-store"},
		{"GET", 302, "private, no-store"},
		{"GET", 403, "private, no-store"},
		{"GET", 500, "private, no-store"},
	} {
		resp := &http.Response{StatusCode: tc.status, Header: make(http.Header)}
		applyResponseCachePolicy(resp, httptest.NewRequest(tc.method, "/document", nil), store.CacheRule{Mode: "custom", MaxAge: 60})
		if got := resp.Header.Get("Cache-Control"); got != tc.want {
			t.Errorf("%s %d: got %q, want %q", tc.method, tc.status, got, tc.want)
		}
	}
}
