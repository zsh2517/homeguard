package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SiteCopy is a create-only console instruction. Secrets never round-trip
// through the form. Explicit IDs exclude passwords added after it opened.
type SiteCopy struct {
	SourceID            int64
	Access, IdentityKey bool
	PasswordIDs         []int64
}

func (v *Site) prepareCopy(ctx context.Context, tx *sql.Tx, old *Site, copyKey bool) error {
	c := v.Copy
	if v.ID != 0 || c.SourceID < 1 {
		return fmt.Errorf("%w: 只能复制到新站点", ErrBadInput)
	}
	source, err := scanSite(tx.QueryRowContext(ctx, managedSites+" AND s.id=$1 FOR SHARE OF s", c.SourceID), true, true)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: 原站点已删除，请重新选择", ErrBadInput)
	}
	if err != nil {
		return err
	}
	if source.IsControl {
		return fmt.Errorf("%w: 控制面入口不可复制", ErrBadInput)
	}
	if c.Access {
		old.Policy, old.UserAuth, old.PasswordAuth = source.PrivateAccess()
		if v.AllowedUserIDs == nil {
			v.AllowedUserIDs = source.AllowedUserIDs
		}
		if v.AllowedUserGroupIDs == nil {
			v.AllowedUserGroupIDs = source.AllowedUserGroupIDs
		}
	}
	if copyKey {
		if len(source.identityKeyCipher) == 0 {
			return fmt.Errorf("%w: 原站点加密密钥已清除，请重新复制", ErrBadInput)
		}
		v.IdentityHeaderKey, err = OpenSetting(ctx, tx, identityKeyPurpose(c.SourceID), source.identityKeyCipher)
	}
	return err
}

func (v *Site) copyPasswords(ctx context.Context, tx *sql.Tx) error {
	c := v.Copy
	var root []byte
	if err := tx.QueryRowContext(ctx, "SELECT secret FROM site_password_keys WHERE singleton").Scan(&root); err != nil {
		return err
	}
	from, err := newPasswordKeys(root, c.SourceID)
	if err != nil {
		return err
	}
	to, err := newPasswordKeys(root, v.ID)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT name,enabled,expires_at,lookup_hash,ciphertext
 FROM site_passwords WHERE site_id=$1 AND id=ANY($2::bigint[]) AND deleted_at IS NULL ORDER BY id FOR SHARE`, c.SourceID, c.PasswordIDs)
	if err != nil {
		return err
	}
	defer rows.Close()
	type record struct {
		name         string
		enabled      bool
		expires      *time.Time
		hash, sealed []byte
	}
	var passwords []record
	for rows.Next() {
		var p record
		if err := rows.Scan(&p.name, &p.enabled, &p.expires, &p.hash, &p.sealed); err != nil {
			return err
		}
		passwords = append(passwords, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(passwords) != len(c.PasswordIDs) {
		return fmt.Errorf("%w: 所选独立密码已变更，请重新复制", ErrBadInput)
	}
	for _, p := range passwords {
		plain, err := from.aead.Open(nil, nil, p.sealed, p.hash)
		if err != nil {
			return err
		}
		hash := to.fingerprint(string(plain))
		sealed := to.aead.Seal(nil, nil, plain, hash)
		if _, err := tx.ExecContext(ctx, `INSERT INTO site_passwords(site_id,name,enabled,expires_at,lookup_hash,ciphertext)
 VALUES ($1,$2,$3,$4,$5,$6)`, v.ID, p.name, p.enabled, p.expires, hash, sealed); err != nil {
			return err
		}
	}
	return nil
}
