package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/store"
)

func TestNodeLogTraceAndBatches(t *testing.T) {
	stub := &admissionStub{version: json.RawMessage("1")}
	stub.reply = nodeReply{State: "allow", Revision: stub.version, Status: 200, ValidFor: time.Hour,
		Principal: &store.SitePrincipal{Method: "password", PasswordID: 7, PasswordName: "guest"}, PasswordValue: "never-log"}
	node := NewNodeAdmission(stub)
	site := store.Site{ID: 8, Enabled: true, PasswordAuth: true, Policy: "allowlist", PublicURL: "http://site.test", Domain: "site.test", AccessLogMode: "off"}
	raw := randomValue()
	var entry accesslog.Entry
	for i := range 2 {
		r := httptest.NewRequest("GET", site.PublicURL+"/asset?password=never-log", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: raw})
		w, r := accesslog.Observe(httptest.NewRecorder(), r, time.Now(), false)
		if p := node.Admit(w, r, site); p == nil || p.PasswordValue != "never-log" {
			t.Fatal("gateway failed to authenticate")
		}
		w.WriteHeader(200)
		entry = w.Finish(false)
		if entry.SessionRef != accesslog.SessionRef(raw) || entry.AuthMethod != "password" || entry.AuthResult != "success" || len(stub.requests) != 1 {
			t.Fatalf("missing session trace on request %d or credential cache lost", i)
		}
	}
	stub.requests = nil
	stub.reply = nodeReply{Status: http.StatusNoContent}
	entries := make([]accesslog.Entry, accesslog.BatchLimit)
	entry.UserAgent = strings.Repeat("x", 512)
	entry.Path = "/" + strings.Repeat("a", 4095)
	for i := range entries {
		entries[i] = entry
		entries[i].Query += "&q=" + strings.Repeat("b", 8000)
	}
	if failed := node.sendRequests(context.Background(), logOrigin{site.ID, site.Domain}, entries); failed != 0 {
		t.Fatalf("dropped %d", failed)
	}
	total := 0
	for _, msg := range stub.requests {
		packet, err := json.Marshal(msg)
		if err != nil || len(packet) > maxNodeRequest || msg.Action != "request_log" || msg.SiteID != site.ID || msg.Host != site.Domain || strings.Contains(string(packet), raw) || strings.Contains(string(packet), "never-log") {
			t.Fatal("log RPC had wrong routing, excessive size or secret fields")
		}
		total += len(msg.Requests)
	}
	if total != len(entries) || len(stub.requests) < 2 {
		t.Fatal("oversized batch not split correctly")
	}
}

type blockedNode struct {
	admissionStub
	waiting chan struct{}
}

func (b *blockedNode) Call(ctx context.Context, packet []byte) ([]byte, error) {
	select {
	case b.waiting <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRequestLogQueueDoesNotBlockTraffic(t *testing.T) {
	stub := &blockedNode{waiting: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	send := NewNodeAdmission(stub).RequestLogger(ctx)
	send(1, "site.test", accesslog.Entry{})
	select {
	case <-stub.waiting:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not attempt delivery")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 4096 {
			send(1, "site.test", accesslog.Entry{})
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("blocked log sink stalled proxy")
	}
}
