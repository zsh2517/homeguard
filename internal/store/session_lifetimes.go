package store

import (
	"context"
	"fmt"

	"homelab-gateway/internal/audit"
)

const MaxSessionMinutes = 365 * 24 * 60

type SessionLifetimes struct {
	ControlMinutes int
	SiteMinutes    int
}

func (s *Store) SessionLifetimes(ctx context.Context) (SessionLifetimes, error) {
	var settings SessionLifetimes
	err := s.DB.QueryRowContext(ctx, "SELECT control_minutes,site_minutes FROM session_lifetimes WHERE singleton").Scan(&settings.ControlMinutes, &settings.SiteMinutes)
	return settings, err
}

func (s *Store) SaveSessionLifetimes(ctx context.Context, settings SessionLifetimes) error {
	if settings.ControlMinutes < 1 || settings.ControlMinutes > MaxSessionMinutes || settings.SiteMinutes < 1 || settings.SiteMinutes > MaxSessionMinutes {
		return ErrBadInput
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var updated bool
	err = tx.QueryRowContext(ctx, `UPDATE session_lifetimes SET control_minutes=$1,site_minutes=$2 WHERE singleton RETURNING singleton`,
		settings.ControlMinutes, settings.SiteMinutes).Scan(&updated)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("control_minutes=%d site_minutes=%d", settings.ControlMinutes, settings.SiteMinutes))
	return audit.CommitManagement(ctx, tx, 0, 0, "登录有效期")
}
