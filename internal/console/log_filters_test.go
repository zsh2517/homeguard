package console

import (
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"homelab-gateway/internal/logquery"
	"homelab-gateway/internal/store"
)

func TestLogFilterParameters(t *testing.T) {
	q := url.Values{
		"site": {" HOME.test ", "alias.test", "home.TEST"}, "username": {"Alice", "former,user", "Alice"},
		"site_id": {"1", "3"}, "site_group_id": {"2", "5"}, "user_group_id": {"7", "9", "9"},
		"page": {"3"}, "through": {"100"}, "before": {"65"}, "page_size": {"20"},
		"path_mode": {"prefix"}, "path": {"/photos/%2F_"},
	}
	want := logquery.Selection{Sites: []string{"home.test", "alias.test"}, Usernames: []string{"Alice", "former,user"}, SiteIDs: []int64{1, 3}, SiteGroupIDs: []int64{2, 5}, UserGroupIDs: []int64{7, 9}}
	a, err := auditFilters(q)
	if err != nil || !reflect.DeepEqual(a.Selection, want) || a.PageSize != 20 || a.Page != 3 || a.ThroughID != 100 || a.BeforeID != 65 || a.PathMode != "prefix" {
		t.Fatalf("audit filters: %+v, %v", a, err)
	}
	q["node_id"] = []string{"3", "7"}
	want.NodeIDs = []int64{3, 7}
	r, err := requestFilters(q)
	if err != nil || !reflect.DeepEqual(r.Selection, want) || r.PageSize != a.PageSize || r.Page != a.Page || r.ThroughID != a.ThroughID || r.BeforeID != a.BeforeID || r.PathMode != a.PathMode || r.Path != a.RequestPath {
		t.Fatalf("access filters: %+v, %v", r, err)
	}
	for _, invalid := range []url.Values{
		{"page_size": {"5000"}}, {"page_size": {"-1"}}, {"site_id": {"1", "0"}}, {"site_group_id": {"1", "abc"}}, {"user_group_id": {"-2"}},
		{"path_mode": {"unknown"}}, {"path_mode": {"regex"}, "path": {strings.Repeat("a", 513)}},
		{"page": {"2"}, "through": {"10"}, "after": {"11"}}, {"page": {"2"}, "through": {"10"}, "before": {"1"}, "after": {"2"}},
		{"before": {"0"}}, {"before": {"42"}}, {"through": {"42"}, "after": {"3"}},
	} {
		if _, err := auditFilters(invalid); err == nil {
			t.Errorf("bad audit filter accepted: %v", invalid)
		}
		if _, err := requestFilters(invalid); err == nil {
			t.Errorf("bad access log filter accepted: %v", invalid)
		}
	}
}

func TestLogValidationPreservesManualChoices(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	c := console{renderer: renderer}
	for path, handler := range map[string]userHandler{"/audit": c.auditPage, "/access-logs": c.accessLogs} {
		q := url.Values{"username": {"reader", "<b>former</b>"}, "site": {"old.test"}, "site_group_id": {"7"}, "user_group_id": {"5"}, "ip": {"bad"}, "page_size": {"100"}}
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest("GET", path+"?"+q.Encode(), nil), store.User{Role: "admin"})
		body := w.Body.String()
		if w.Code != 400 || strings.Contains(body, "<b>former</b>") {
			t.Fatalf("%s: invalid response %d or unescaped input", path, w.Code)
		}
		for _, text := range []string{`name="username" value="reader" checked`, `name="username" value="&lt;b&gt;former&lt;/b&gt;" checked`,
			`name="site" value="old.test" checked`, `name="site_group_id" value="7" checked`, `name="user_group_id" value="5" checked`,
			`name="page_size" form="audit-filters" value="100"`, "请输入有效的 IP 或网段"} {
			if !strings.Contains(body, text) {
				t.Errorf("%s: missing %s", path, text)
			}
		}
	}
}
