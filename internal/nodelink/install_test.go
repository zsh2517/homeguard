package nodelink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"homelab-gateway/internal/store"
)

type installDirectory struct {
	*testNodes
	id int64
}

func (d *installDirectory) NodeByToken(ctx context.Context, token string) (store.GatewayNode, error) {
	node, err := d.testNodes.NodeByToken(ctx, token)
	node.ID = d.id
	return node, err
}

func TestInstallBinaryRequiresLiveTokenAndMatchingPlatform(t *testing.T) {
	program := []byte("running controller executable")
	digest := sha256.Sum256(program)
	nodes := &installDirectory{testNodes: &testNodes{token: "initial-token"}, id: 2}
	hub := NewServer(nodes, nil, nil)
	t.Cleanup(hub.Stop)
	if err := hub.ConfigureUpgrade(Build{Version: "0.2.0", OS: "linux", Arch: "amd64"}, bytes.NewReader(program), int64(len(program))); err != nil {
		t.Fatal(err)
	}
	check := func(method, platform string, want int, tokens ...string) {
		t.Helper()
		req := httptest.NewRequest(method, "/install", nil)
		req.Header.Set("X-HomeGuard-Platform", platform)
		for _, token := range tokens {
			req.Header.Add("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		hub.ServeInstallBinary(res, req)
		if res.Code != want || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("install status %d, want %d; headers %v", res.Code, want, res.Header())
		}
		if want != http.StatusOK {
			if res.Header().Get("X-HomeGuard-SHA256") != "" || bytes.Equal(res.Body.Bytes(), program) {
				t.Fatal("installation responded with unauthorized artifact information")
			}
			return
		}
		if res.Header().Get("Content-Length") != strconv.Itoa(len(program)) ||
			res.Header().Get("X-HomeGuard-SHA256") != hex.EncodeToString(digest[:]) {
			t.Fatal("missing binary length or SHA-256")
		}
		if (method == http.MethodGet && !bytes.Equal(res.Body.Bytes(), program)) ||
			(method == http.MethodHead && res.Body.Len() != 0) {
			t.Fatal("wrong response body")
		}
	}
	check(http.MethodGet, "linux/amd64", http.StatusUnauthorized)
	check(http.MethodGet, "linux/amd64", http.StatusUnauthorized, "initial-token", "initial-token")
	check(http.MethodGet, "linux/arm64", http.StatusConflict, "initial-token")
	check(http.MethodGet, "linux/amd64", http.StatusOK, "initial-token")
	check(http.MethodHead, "linux/amd64", http.StatusOK, "initial-token")
	nodes.token = "rotated-token"
	check(http.MethodGet, "linux/amd64", http.StatusUnauthorized, "initial-token")
	check(http.MethodGet, "linux/amd64", http.StatusOK, "rotated-token")
	nodes.id = store.SelfNodeID
	check(http.MethodGet, "linux/amd64", http.StatusForbidden, "rotated-token")
}
