package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNodeReportValidation(t *testing.T) {
	report := NodeReport{Version: "0.5.0", OS: "linux", Arch: "amd64", AllowUpgrade: true}
	for _, issue := range []string{"", "transport", "permissions", "readonly", "capabilities", "unsupported", "installer"} {
		report.UpgradeIssue = issue
		if !report.Valid() {
			t.Errorf("valid issue rejected: %q", issue)
		}
	}
	report.UpgradeIssue = "local_disabled"
	report.AllowUpgrade = false
	if !report.Valid() {
		t.Fatal("local opt-out rejected")
	}
	legacy := NodeReport{Version: "0.1.0", Legacy: true, UpgradeIssue: "legacy_disabled"}
	if !legacy.Valid() {
		t.Fatal("missing platform must be accepted on legacy connections")
	}
	for _, invalid := range []NodeReport{
		{Version: "0.5.0", OS: "linux", Arch: "amd64", UpgradeIssue: "error: sensitive detail"},
		{Version: "0.5.0", OS: "linux", Arch: "amd64", UpgradeIssue: "legacy_disabled"},
		{Version: "0.5.0", OS: "linux", Arch: "amd64", AllowUpgrade: true, UpgradeIssue: "local_disabled"},
		{Version: "0.5.0", OS: "linux", Arch: "amd64\x00"},
		{Version: "0.5.0", OS: "linux"},
		{Version: "0.5.0", OS: "https://control.example", Arch: "amd64"},
		{Version: "0.5.0", OS: strings.Repeat("a", 33), Arch: "amd64"},
		{Version: "0.01.0", Legacy: true},
		{Version: "0.1.0 extra", Legacy: true},
		{Version: "0.1", Legacy: true},
		{Version: "0.1.18446744073709551616", Legacy: true},
	} {
		if invalid.Valid() {
			t.Errorf("accepted invalid report: %+v", invalid)
		}
	}
}

func TestNodeConfigLifecycle(t *testing.T) {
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
	edge, token, err := s.CreateNode(ctx, fmt.Sprintf("node-report-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteNode(ctx, edge.ID)
	hash := sha256.Sum256([]byte(token))
	check := func(want *NodeReport) time.Time {
		t.Helper()
		cfg, err := s.NodeConfig(ctx, edge.ID)
		if err != nil {
			t.Fatal(err)
		}
		nodes, err := s.GatewayNodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, node := range nodes {
			if node.ID != edge.ID {
				continue
			}
			if want == nil {
				if cfg != (NodeConfig{}) || node.Config != (NodeConfig{}) {
					t.Fatal("retained an old or fabricated report")
				}
				return time.Time{}
			}
			if cfg.Report == nil || *cfg.Report != *want || node.Config.Report == nil || *node.Config.Report != *want {
				t.Fatalf("missing report or stale settings: got %+v and %+v, want %+v", cfg.Report, node.Config.Report, want)
			}
			if cfg.ReportedAt == nil || cfg.ReportedAt.IsZero() || node.Config.ReportedAt == nil || !cfg.ReportedAt.Equal(*node.Config.ReportedAt) {
				t.Fatal("missing or mismatched report time")
			}
			return *cfg.ReportedAt
		}
		t.Fatal("missing gateway node")
		return time.Time{}
	}
	check(nil)
	legacy := NodeReport{Version: "0.1.0", Legacy: true, UpgradeIssue: "legacy_disabled"}
	if err := s.ReportNodeConfig(ctx, edge.ID, legacy, hash); err != nil {
		t.Fatal(err)
	}
	before := check(&legacy)
	if err := s.TouchNode(ctx, edge.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportNodeConfig(ctx, edge.ID, NodeReport{}, hash); !errors.Is(err, ErrBadInput) {
		t.Fatalf("invalid report error: %v", err)
	}
	if !check(&legacy).Equal(before) {
		t.Fatal("invalid report or heartbeat changed configuration timestamp")
	}
	current := NodeReport{Version: "0.5.0", OS: "linux", Arch: "amd64", AllowUpgrade: true, UpgradeIssue: "permissions", CanRestart: true}
	if err := s.ReportNodeConfig(ctx, edge.ID, current, hash); err != nil {
		t.Fatal(err)
	}
	check(&current)
	_, rotated, err := s.RotateNodeToken(ctx, edge.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReportNodeConfig(ctx, edge.ID, current, hash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale credential could republish original report: %v", err)
	}
	check(nil)
	hash = sha256.Sum256([]byte(rotated))
	current.UpgradeIssue = ""
	if err := s.ReportNodeConfig(ctx, edge.ID, current, hash); err != nil {
		t.Fatal(err)
	}
	check(&current)
	if err := s.DeleteNode(ctx, edge.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportNodeConfig(ctx, edge.ID, current, hash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted node could publish a report: %v", err)
	}
	if _, err := s.NodeConfig(ctx, edge.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted node still had a readable report: %v", err)
	}
}
