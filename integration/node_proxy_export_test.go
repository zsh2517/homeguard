package integration

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNodeProxyExportSiteSelection(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("requires a migrated gateway test database")
	}
	control, _ := startServer(t, exe, false)
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)

	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	create := func(prefix string, enabled bool, nodes []int64) site {
		t.Helper()
		domain := prefix + "-" + tag + ".test"
		payload := map[string]any{"name": prefix + "-" + tag, "public_url": "http://" + domain, "aliases": []string{"http://alias." + domain},
			"upstream_url": "http://internal-" + domain + ":9001", "policy": "public", "enabled": enabled, "node_ids": nodes}
		var row site
		if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", payload, 201).body, &row); err != nil || row.ID < 1 {
			t.Fatal("creating site for export")
		}
		t.Cleanup(func() { request(t, admin, "DELETE", control+"/api/sites/"+strconv.FormatInt(row.ID, 10), nil, 204) })
		return row
	}
	selected := create("selected", true, []int64{1})
	disabled := create("disabled", false, []int64{1})
	unassigned := create("unassigned", true, []int64{})
	target := control + "/nodes/1/proxy-config"
	page := request(t, admin, "GET", target, nil, 200)
	if bytes.Contains(page.body, []byte(unassigned.Name)) {
		t.Fatal("form lists a site outside the node")
	}
	var selectedByDefault []string
	for _, input := range regexp.MustCompile(`<input\b[^>]*>`).FindAllString(string(page.body), -1) {
		if strings.Contains(input, `name="site_ids"`) && strings.Contains(input, "checked") {
			selectedByDefault = append(selectedByDefault, input)
		}
	}
	for _, row := range []site{selected, disabled} {
		if !strings.Contains(strings.Join(selectedByDefault, "\n"), `value="`+strconv.FormatInt(row.ID, 10)+`"`) {
			t.Fatalf("assigned site %s was not selected on initial display", row.Name)
		}
	}
	form := url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "preset": {"nginx-http"}, "backend": {"127.0.0.1:18448"}, "action": {"download"}}
	request(t, admin, "POST", target, form, 400)
	form["site_ids"] = []string{strconv.FormatInt(selected.ID, 10), strconv.FormatInt(unassigned.ID, 10)}
	request(t, admin, "POST", target, form, 400)
	form.Set("site_ids", strconv.FormatInt(selected.ID, 10))
	config := string(request(t, admin, "POST", target, form, 200).body)
	if !strings.Contains(config, "server_name") || !strings.Contains(config, "alias."+selected.Name+".test") ||
		strings.Contains(config, disabled.Name) || strings.Contains(config, unassigned.Name) || strings.Contains(config, "internal-"+selected.Name) {
		t.Fatal("download did not contain exactly the selected site's public hostnames")
	}
	audit := request(t, admin, "GET", control+"/audit?kind=management&operation=node.export_proxy&result=success&target=1", nil, 200)
	if !bytes.Contains(audit.body, []byte("<td>导出前置网关配置<span")) {
		t.Fatal("missing node export audit event")
	}
	update := map[string]any{"name": selected.Name, "public_url": selected.PublicURL, "upstream_url": selected.UpstreamURL, "policy": "public", "enabled": true, "node_ids": []int64{}}
	request(t, admin, "PUT", control+"/api/sites/"+strconv.FormatInt(selected.ID, 10), update, 200)
	request(t, admin, "POST", target, form, 400)
}
