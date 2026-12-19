package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNodeFallbackNormalize(t *testing.T) {
	for _, tc := range []struct{ raw, want NodeFallback }{
		{NodeFallback{}, NodeFallback{}},
		{NodeFallback{HTTPURL: " NaS:8080 "}, NodeFallback{HTTPURL: "http://nas:8080"}},
		{NodeFallback{HTTPURL: "HTTPS://NAS.example./"}, NodeFallback{HTTPURL: "https://nas.example"}},
		{NodeFallback{HTTPURL: "[::1]:080"}, NodeFallback{HTTPURL: "http://[::1]:80"}},
		{NodeFallback{HTTPSAddr: "tls.internal:443"}, NodeFallback{HTTPSAddr: "tls.internal:443"}},
		{NodeFallback{HTTPSAddr: "https://[2001:db8::1]/", ProxyProtocol: "v1"},
			NodeFallback{HTTPSAddr: "[2001:db8::1]:443", ProxyProtocol: "v1"}},
		{NodeFallback{HTTPURL: "http://[::1]:65535/", HTTPSAddr: "https://GW.example.:8443", ProxyProtocol: " V2 "},
			NodeFallback{HTTPURL: "http://[::1]:65535", HTTPSAddr: "gw.example:8443", ProxyProtocol: "v2"}},
	} {
		got := tc.raw
		for range 2 { // Values sent to a gateway must remain valid on receipt.
			if err := got.Normalize(); err != nil || got != tc.want {
				t.Errorf("Normalize(%+v) = %+v, %v, want %+v", tc.raw, got, err, tc.want)
				break
			}
		}
	}
}

func TestNodeFallbackRejectsInvalidTargets(t *testing.T) {
	for _, addr := range []string{
		"host", "host:", ":80", "host:0", "host:65536", "host:not-a-port",
		"https://", "https://:443", "https://host:", "https://host:0", "https://host:65536",
		"https://private:secret@host", "https://host/path", "https://host//", "https://host/%2f",
		"https://host?", "https://host/?key=secret", "https://host#", "https://host/#frag",
		"ftp://host:21", "tcp://host:443", "unix:///tmp/socket", "https://x\\y", "abc..com:80",
		"https://user@host:443", "https://host\r\nX-Host:x", "https://*", "[invalid]:443", "2001:db8::1:443",
	} {
		for _, invalid := range []NodeFallback{{HTTPURL: addr}, {HTTPSAddr: addr}} {
			if err := invalid.Normalize(); !errors.Is(err, ErrBadInput) || strings.Contains(err.Error(), "secret") {
				t.Errorf("invalid or sensitive address was not handled safely: %q, %v", addr, err)
			}
		}
	}
	for _, invalid := range []NodeFallback{
		{HTTPSAddr: "http://host:443"}, {ProxyProtocol: "v1"}, {HTTPSAddr: "host:443", ProxyProtocol: "v3"},
	} {
		if err := invalid.Normalize(); !errors.Is(err, ErrBadInput) {
			t.Errorf("accepted invalid TLS forwarding settings: %+v, %v", invalid, err)
		}
	}
}

func TestNodeFallbackLifecycle(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated node database with no active gateways")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := Store{DB: db}
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	revision := func() (v int64) {
		t.Helper()
		check(db.QueryRowContext(ctx, "SELECT version FROM node_auth_revision WHERE singleton").Scan(&v))
		return v
	}
	expect := func(id int64, want NodeFallback) {
		t.Helper()
		got, err := s.NodeFallback(ctx, id)
		check(err)
		if got != want {
			t.Fatalf("node %d got %+v, want %+v", id, got, want)
		}
	}
	edge, _, err := s.CreateNode(ctx, fmt.Sprintf("fallback-%d", time.Now().UnixNano()))
	check(err)
	defer s.DeleteNode(ctx, edge.ID)
	expect(SelfNodeID, NodeFallback{})
	expect(edge.ID, NodeFallback{})

	httpOnly := NodeFallback{HTTPURL: "http://nas:8080"}
	before := revision()
	check(s.SetNodeFallback(ctx, SelfNodeID, NodeFallback{HTTPURL: "nas:8080"}))
	defer s.SetNodeFallback(ctx, SelfNodeID, NodeFallback{})
	expect(SelfNodeID, httpOnly)
	expect(edge.ID, NodeFallback{})
	if revision() != before+1 {
		t.Fatal("HTTP fallback did not invalidate the snapshot")
	}
	httpsOnly := NodeFallback{HTTPSAddr: "backend:8443", ProxyProtocol: "v2"}
	check(s.SetNodeFallback(ctx, edge.ID, httpsOnly))
	expect(edge.ID, httpsOnly)
	before = revision()
	check(s.TouchNode(ctx, edge.ID))
	check(s.SetNodeFallback(ctx, edge.ID, httpsOnly))
	if err = s.SetNodeFallback(ctx, edge.ID, NodeFallback{ProxyProtocol: "v1"}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("invalid write: %v", err)
	}
	if revision() != before {
		t.Fatal("unchanged or rejected settings invalidated the snapshot")
	}
	expect(edge.ID, httpsOnly)
	httpsOnly.ProxyProtocol = "v1"
	check(s.SetNodeFallback(ctx, edge.ID, httpsOnly))
	if revision() != before+1 {
		t.Fatal("PROXY protocol change missed snapshot refresh")
	}
	_, _, err = s.RotateNodeToken(ctx, edge.ID)
	check(err)
	expect(edge.ID, httpsOnly)
	check(s.SetNodeFallback(ctx, SelfNodeID, NodeFallback{}))
	expect(SelfNodeID, NodeFallback{})
	expect(edge.ID, httpsOnly)
	check(s.DeleteNode(ctx, edge.ID))
	if _, err = s.NodeFallback(ctx, edge.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted node was readable: %v", err)
	}
	if err = s.SetNodeFallback(ctx, edge.ID, httpOnly); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted node was writable: %v", err)
	}
}
