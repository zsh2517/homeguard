package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"

	"homelab-gateway/internal/audit"
)

// The public issuer seeds a new row only. Subsequent restarts apply the
// local access_in_gateway switch without replacing administrator-set origins.
func (s *Store) EnsureControlSite(ctx context.Context, publicURL string, enabled bool) (bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err = lockMemberships(ctx, tx); err != nil {
		return false, err
	}
	var v Site
	err = tx.QueryRowContext(ctx, "SELECT id,domain,enabled FROM sites WHERE is_control FOR UPDATE").Scan(&v.ID, &v.Domain, &v.Enabled)
	if errors.Is(err, sql.ErrNoRows) {
		if err = seedControlSite(ctx, tx, &v, publicURL); err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	if v.Domain == "" {
		log.Print("control gateway entry disabled: public URL is invalid or already in use; set an available site origin and restart")
		enabled = false
	}
	if enabled != v.Enabled {
		if _, err = tx.ExecContext(ctx, "UPDATE sites SET enabled=$2 WHERE id=$1 AND is_control", v.ID, enabled); err != nil {
			return false, err
		}
	}
	return enabled, tx.Commit()
}

func seedControlSite(ctx context.Context, tx *sql.Tx, v *Site, publicURL string) error {
	// An older installation may have changed its issuer to a hostname already
	// claimed by an ordinary site. Leave the new entry unconfigured in that case.
	domain, origin, err := normalizeOrigin(publicURL, "")
	if err == nil {
		var taken bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM site_origins WHERE domain=$1 AND deleted_at IS NULL)
			OR EXISTS(SELECT FROM sites WHERE domain=$1 AND deleted_at IS NULL)`, domain).Scan(&taken); err != nil {
			return err
		}
		if !taken {
			v.Domain, v.PublicURL = domain, origin
		}
	}

	// A non-HTTP upstream also fails closed on gateways predating is_control.
	err = tx.QueryRowContext(ctx, `INSERT INTO sites(is_control,name,domain,public_url,upstream_url,policy,enabled,user_auth)
		VALUES(true,'HomeGuard',$1,$2,'internal://control','public',false,false) RETURNING id`,
		v.Domain, v.PublicURL).Scan(&v.ID)
	if err != nil || v.Domain == "" {
		return err
	}
	return v.saveOrigins(ctx, tx)
}

func (v *Site) NormalizeControl() error {
	if err := v.normalizeOrigins(""); err != nil {
		return err
	}
	return validateRequestLogMode(v.RequestLogMode)
}

// Keep this write path separate from SaveSiteAPI. Only the entry points and
// request logging are mutable here. The controller owns activation and login.
func (s *Store) SaveControlSite(ctx context.Context, v Site) (Site, error) {
	if err := v.NormalizeControl(); err != nil {
		return Site{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Site{}, err
	}
	defer tx.Rollback()
	if err = lockMemberships(ctx, tx); err != nil {
		return Site{}, err
	}
	var oldMode string
	if err = tx.QueryRowContext(ctx, "SELECT request_log_mode FROM sites WHERE id=$1 AND is_control FOR UPDATE", v.ID).Scan(&oldMode); err != nil {
		return Site{}, err
	}
	v.IsControl = true
	if v.RequestLogMode == "" {
		v.RequestLogMode = oldMode
	}
	if err = validateSiteHTTPSChanges(ctx, tx, v); err != nil {
		return Site{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE sites SET domain=$2,public_url=$3,request_log_mode=$4
		WHERE id=$1 AND is_control`, v.ID, v.Domain, v.PublicURL, v.RequestLogMode); err != nil {
		return Site{}, err
	}
	if err = v.saveOrigins(ctx, tx); err != nil {
		return Site{}, err
	}
	saved, err := scanSite(tx.QueryRowContext(ctx, managedSites+" AND s.id=$1", v.ID), true, true)
	if err != nil {
		return Site{}, err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("is_control=true enabled=%t public_url=%s aliases=%v request_log_mode=%s",
		saved.Enabled, saved.PublicURL, saved.Aliases, saved.RequestLogMode))
	return saved, audit.CommitManagement(ctx, tx, saved.ID, saved.ID, saved.Name)
}
