package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"homelab-gateway/internal/store"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The release pipeline confirms that this version matches the Git tag.
var version = "0.11.0"

var errRestart = errors.New("HomeGuard restart requested")

func openDatabase(variable string) (*sql.DB, error) {
	value := os.Getenv(variable)
	if value == "" {
		return nil, fmt.Errorf("%s is required", variable)
	}
	cfg, err := pgx.ParseConfig(value)
	if err != nil {
		return nil, fmt.Errorf("invalid %s", variable)
	}
	cfg.ConnectTimeout = 5 * time.Second
	// Both the runtime queries and the migrations use objects in public,
	// including when PostgreSQL has a schema named after the login role.
	cfg.RuntimeParams["search_path"] = "public"
	return stdlib.OpenDB(*cfg), nil
}

const unsafeRuntimePrivileges = `r.rolsuper OR pg_has_role(r.oid, n.nspowner, 'MEMBER')
        OR has_table_privilege(r.oid, 'public.schema_migrations', 'INSERT, UPDATE, DELETE, TRUNCATE')
        OR has_any_column_privilege(r.oid, 'public.schema_migrations', 'INSERT, UPDATE')`

func checkRuntimeRole(ctx context.Context, db *sql.DB) error {
	const query = `SELECT ` + unsafeRuntimePrivileges + `
        FROM pg_roles r, pg_namespace n WHERE r.rolname = current_user AND n.nspname = 'public'`
	var privileged bool
	if err := db.QueryRowContext(ctx, query).Scan(&privileged); err != nil {
		return err
	}
	if privileged {
		return errors.New("serve requires a runtime role without superuser, public schema ownership or schema_migrations write privileges")
	}
	return nil
}

func checkSchema(ctx context.Context, db *sql.DB) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var version int
	var dirty bool
	err := db.QueryRowContext(ctx, "SELECT version, dirty FROM public.schema_migrations").Scan(&version, &dirty)
	if err != nil {
		return err
	}
	if version != requiredVersion || dirty {
		return fmt.Errorf("expected clean schema version %d, got version %d, dirty=%t", requiredVersion, version, dirty)
	}
	return nil
}

func run(args []string) error {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(os.Stdout, version)
		return nil
	}
	if len(args) > 0 && args[0] == "migrate" {
		return runMigration(args[1:])
	}
	if len(args) == 2 && args[0] == "bootstrap-admin" {
		db, err := openDatabase("DATABASE_URL")
		if err != nil {
			return err
		}
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := checkRuntimeRole(ctx, db); err != nil {
			return err
		}
		if err := checkSchema(ctx, db); err != nil {
			return err
		}
		return (&store.Store{DB: db}).BootstrapAdmin(ctx, args[1], os.Getenv("GATEWAY_BOOTSTRAP_PASSWORD"))
	}
	if len(args) > 1 || (len(args) == 1 && args[0] != "serve") {
		return errors.New("usage: homeguard serve | version | migrate [up|status|down N] | bootstrap-admin USERNAME")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.Control == nil && cfg.Gateway == nil {
		log.Print("gateway disabled locally; no listeners or control connection started")
		return nil
	}
	if cfg.Control == nil {
		return serve(nil, cfg)
	}
	db, err := openDatabase("DATABASE_URL")
	if err != nil {
		return err
	}
	defer db.Close()
	return serve(db, cfg)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, errRestart) {
			log.Print(err)
			// Restart=on-failure also restarts existing installations.
			os.Exit(75)
		}
		log.Fatal(err)
	}
}
