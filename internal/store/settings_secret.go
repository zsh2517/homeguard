package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
)

type settingsKeyReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func settingsAEAD(ctx context.Context, db settingsKeyReader) (cipher.AEAD, error) {
	var key []byte
	if err := db.QueryRowContext(ctx, "SELECT secret FROM system_settings_key WHERE singleton").Scan(&key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func SealSetting(ctx context.Context, db settingsKeyReader, purpose, plain string) ([]byte, error) {
	aead, err := settingsAEAD(ctx, db)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, []byte(plain), []byte(purpose)), nil
}

func OpenSetting(ctx context.Context, db settingsKeyReader, purpose string, encrypted []byte) (string, error) {
	aead, err := settingsAEAD(ctx, db)
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, nil, encrypted, []byte(purpose))
	return string(plain), err
}
