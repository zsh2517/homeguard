package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5"
)

func configuredRuntimeRole() (string, error) {
	if role := os.Getenv("MIGRATION_RUNTIME_ROLE"); role != "" {
		return role, nil
	}
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		config, err := pgx.ParseConfig(dsn)
		if err != nil {
			return "", errors.New("invalid DATABASE_URL: set MIGRATION_RUNTIME_ROLE or provide a valid runtime connection string")
		}
		return config.User, nil
	}
	return "", nil
}

// Migrations since version 2 grant all three of these privileges to the
// runtime role on users. The owner is implicit and is never a candidate.
const runtimeRoleQuery = `WITH writers AS (
	SELECT acl.grantee
	FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) acl
	WHERE c.oid = to_regclass('public.users') AND acl.grantee NOT IN (0, c.relowner)
	  AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE')
	GROUP BY acl.grantee HAVING count(DISTINCT acl.privilege_type) = 3
)
SELECT r.rolname::text, r.rolname = current_user OR ` + unsafeRuntimePrivileges + `,
       to_regclass('public.users') IS NULL OR EXISTS (
           SELECT FROM writers w WHERE r.oid = w.grantee
       )
FROM pg_roles r CROSS JOIN pg_namespace n
WHERE n.nspname = 'public' AND (
    ($1::text <> '' AND r.rolname::text = $1)
    OR ($1 = '' AND r.oid = (SELECT (array_agg(grantee))[1] FROM writers HAVING count(*) = 1))
)`

type runtimeMigrationDriver struct {
	database.Driver
	db            *sql.DB
	requestedRole string
	quotedRole    string
}

// Resolve and check the role under the same lock as the schema changes. Two
// initial migrations with different settings must not split the grants.
func (d *runtimeMigrationDriver) Lock() error {
	if err := d.Driver.Lock(); err != nil {
		return err
	}
	if err := d.prepareGrants(); err != nil {
		return errors.Join(err, d.Driver.Unlock())
	}
	return nil
}

func (d *runtimeMigrationDriver) prepareGrants() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var role string
	var privileged, hasExistingGrants bool
	err := d.db.QueryRowContext(ctx, runtimeRoleQuery, d.requestedRole).Scan(&role, &privileged, &hasExistingGrants)
	switch {
	case errors.Is(err, sql.ErrNoRows) && d.requestedRole == "":
		return errors.New("set MIGRATION_RUNTIME_ROLE or DATABASE_URL: no unique existing runtime role could be identified")
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("runtime role %q does not exist", d.requestedRole)
	case err != nil:
		return err
	case privileged:
		return fmt.Errorf("runtime role %q must be separate from the migrator and lack superuser, public schema ownership and schema_migrations write privileges", role)
	case !hasExistingGrants:
		return fmt.Errorf("runtime role %q does not hold the existing HomeGuard grants: set MIGRATION_RUNTIME_ROLE to their holder or rename that role in PostgreSQL", role)
	}
	d.quotedRole = pgx.Identifier{role}.Sanitize()
	// golang-migrate creates this table before locking for Up or Steps.
	// Also repair its read grant when an existing deployment is up to date.
	_, err = d.db.ExecContext(ctx, "GRANT SELECT ON public.schema_migrations TO "+d.quotedRole)
	return err
}

func (d *runtimeMigrationDriver) Run(migration io.Reader) error {
	body, err := io.ReadAll(migration)
	if err != nil {
		return err
	}
	body = bytes.ReplaceAll(body, []byte(`:"runtime_role"`), []byte(d.quotedRole))
	return d.Driver.Run(bytes.NewReader(body))
}
