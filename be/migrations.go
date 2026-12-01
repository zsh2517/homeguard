package main

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/golang-migrate/migrate/v4"
	driver "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

//go:embed sql/*.sql
var migrations embed.FS

const requiredVersion = 1

func parseMigration(args []string) (action string, steps int, err error) {
	switch {
	case len(args) == 0:
		return "up", 0, nil
	case len(args) == 1 && (args[0] == "up" || args[0] == "status"):
		return args[0], 0, nil
	case len(args) == 2 && args[0] == "down":
		n, err := strconv.Atoi(args[1])
		if err == nil && n > 0 {
			return "down", n, nil
		}
	}
	return "", 0, errors.New("usage: gateway migrate [up|status|down <positive steps>]")
}

// Reading status must not initialize the migration driver's version table.
func writeStatus(db *sql.DB, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var exists bool
	if err := db.QueryRowContext(ctx, "SELECT to_regclass('public.schema_migrations') IS NOT NULL").Scan(&exists); err != nil {
		return err
	}
	if exists {
		var version int
		var dirty bool
		err := db.QueryRowContext(ctx, "SELECT version, dirty FROM public.schema_migrations").Scan(&version, &dirty)
		if err == nil {
			_, err = fmt.Fprintf(out, "version=%d dirty=%t\n", version, dirty)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	_, err := fmt.Fprintln(out, "version=none dirty=false")
	return err
}

func runMigration(args []string) error {
	action, steps, err := parseMigration(args)
	if err != nil {
		return err
	}
	db, err := openDatabase("MIGRATION_DATABASE_URL")
	if err != nil {
		return err
	}
	defer db.Close()
	if action == "status" {
		return writeStatus(db, os.Stdout)
	}
	src, err := iofs.New(migrations, "sql")
	if err != nil {
		return err
	}
	d, err := driver.WithInstance(db, &driver.Config{SchemaName: "public", StatementTimeout: 60 * time.Second})
	if err != nil {
		return err
	}
	m, err := migrate.NewWithInstance("iofs", src, "pgx5", d)
	if err != nil {
		_ = d.Close()
		return err
	}
	defer m.Close()
	if action == "down" {
		return m.Steps(-steps)
	}
	err = m.Up()
	if errors.Is(err, migrate.ErrNoChange) {
		return nil
	}
	return err
}
