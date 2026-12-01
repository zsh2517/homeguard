package store

import (
	"context"
	"strconv"

	"homelab-gateway/internal/audit"
)

type MiscSettings struct {
	ShowSiteNameOnError bool
}

func (s *Store) MiscSettings(ctx context.Context) (MiscSettings, error) {
	var settings MiscSettings
	err := s.DB.QueryRowContext(ctx, "SELECT show_site_name_on_error FROM system_misc WHERE singleton").Scan(&settings.ShowSiteNameOnError)
	return settings, err
}

func (s *Store) SaveMiscSettings(ctx context.Context, settings MiscSettings) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE system_misc SET show_site_name_on_error=$1 WHERE singleton", settings.ShowSiteNameOnError); err != nil {
		return err
	}
	audit.ManagementSettings(ctx, "show_site_name_on_error="+strconv.FormatBool(settings.ShowSiteNameOnError))
	return audit.CommitManagement(ctx, tx, 0, 0, "杂项设置")
}
