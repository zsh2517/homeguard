package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Exercise the actual embedded SQL without changing the test database's
// schema version. The only relations visible to the migration are temporary.
func TestPrivateAccessMigration(t *testing.T) {
	const variable = "GATEWAY_MIGRATION_TEST_DATABASE_URL"
	if os.Getenv(variable) == "" {
		t.Skip("set " + variable + " to test the private access migration")
	}
	db, err := openDatabase(variable)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(stmt string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec("SET LOCAL search_path TO pg_temp")
	exec(`CREATE TEMP TABLE sites (
		id int PRIMARY KEY, policy text NOT NULL, user_auth boolean NOT NULL, password_auth boolean NOT NULL
	)`)
	exec(`INSERT INTO sites VALUES (1,'public',false,false),(2,'public',false,true),
		(3,'allowlist',true,false),(4,'authenticated',true,true),(5,'authenticated',false,true)`)
	exec("CREATE TEMP TABLE original AS TABLE sites")
	for _, step := range []string{"up", "down", "up"} {
		body, err := migrations.ReadFile("sql/000026_private_access." + step + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
		var changed bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM original o FULL JOIN sites s USING(id)
			WHERE ROW(o.id,o.policy,o.user_auth,o.password_auth)
			IS DISTINCT FROM ROW(s.id,s.policy,s.user_auth,s.password_auth))`).Scan(&changed)
		if err != nil || changed {
			t.Fatalf("%s changed effective access: %v", step, err)
		}
		if step == "up" {
			exec(`UPDATE sites SET private_policy='authenticated',private_user_auth=true,
				private_password_auth=true WHERE id=1`)
		}
	}
}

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
