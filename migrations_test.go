package main

import (
	"strings"
	"testing"
)

func TestConfiguredRuntimeRole(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://App%20%22Web:secret@db.example/custom")
	t.Setenv("MIGRATION_RUNTIME_ROLE", "")
	if got, err := configuredRuntimeRole(); err != nil || got != `App "Web` {
		t.Fatalf("role from DSN = %q, %v", got, err)
	}
	t.Setenv("DATABASE_URL", "postgres://secret%XZ")
	if _, err := configuredRuntimeRole(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("invalid DSN did not produce a redacted error: %v", err)
	}
	t.Setenv("MIGRATION_RUNTIME_ROLE", "Runtime Group")
	if got, err := configuredRuntimeRole(); err != nil || got != "Runtime Group" {
		t.Fatalf("explicit role = %q, %v", got, err)
	}
}

func TestMigrationArgs(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		wantAction string
		wantSteps  int
	}{
		{nil, "up", 0}, {[]string{"up"}, "up", 0}, {[]string{"status"}, "status", 0},
		{[]string{"down", "1"}, "down", 1}, {[]string{"down", "3"}, "down", 3},
		{[]string{"down"}, "", 0}, {[]string{"down", "0"}, "", 0}, {[]string{"down", "-1"}, "", 0},
		{[]string{"down", "all"}, "", 0}, {[]string{"up", "1"}, "", 0},
	} {
		got, steps, err := parseMigration(tc.args)
		if got != tc.wantAction || steps != tc.wantSteps || (err != nil) != (tc.wantAction == "") {
			t.Errorf("parseMigration(%q) = %q, %d, %v", tc.args, got, steps, err)
		}
	}
}

func TestServeAndMigrationRequireSeparateSettings(t *testing.T) {
	t.Setenv("HOMEGUARD_SELF_TOKEN", "test-self")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("MIGRATION_DATABASE_URL", "deliberately invalid")
	if err := run(nil); err == nil || err.Error() != "DATABASE_URL is required" {
		t.Fatalf("serve: %v", err)
	}
	t.Setenv("DATABASE_URL", "deliberately invalid")
	t.Setenv("MIGRATION_DATABASE_URL", "")
	if err := run([]string{"migrate"}); err == nil || err.Error() != "MIGRATION_DATABASE_URL is required" {
		t.Fatalf("migrate: %v", err)
	}
}
