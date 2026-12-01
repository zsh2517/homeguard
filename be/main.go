package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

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
	return stdlib.OpenDB(*cfg), nil
}

func checkRuntimeRole(ctx context.Context, db *sql.DB) error {
	const query = `SELECT r.rolsuper OR pg_has_role(n.nspowner, 'MEMBER')
        OR has_table_privilege('public.schema_migrations', 'INSERT, UPDATE, DELETE, TRUNCATE')
        OR has_any_column_privilege('public.schema_migrations', 'INSERT, UPDATE')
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

func serve(db *sql.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := checkRuntimeRole(ctx, db); err != nil {
		return err
	}
	if err := checkSchema(ctx, db); err != nil {
		return err
	}

	router := gin.New()
	router.GET("/healthz", func(c *gin.Context) {
		if checkSchema(c.Request.Context(), db) != nil {
			c.Status(http.StatusServiceUnavailable)
			return
		}
		c.Status(http.StatusOK)
	})
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18447"
	}
	server := &http.Server{Addr: addr, Handler: router, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("listening on %s", addr)
	return server.ListenAndServe()
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "migrate" {
		return runMigration(args[1:])
	}
	if len(args) > 1 || (len(args) == 1 && args[0] != "serve") {
		return errors.New("usage: gateway [serve|migrate]")
	}
	db, err := openDatabase("DATABASE_URL")
	if err != nil {
		return err
	}
	defer db.Close()
	return serve(db)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
