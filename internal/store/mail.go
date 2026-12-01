package store

import (
	"context"
	"errors"
	"fmt"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/mailer"
)

const mailSecret = "smtp.password"
const mailColumns = "mode,host,port,transport,username,from_address"

func (s *Store) MailConfig(ctx context.Context) (mailer.Config, error) {
	var c mailer.Config
	err := s.DB.QueryRowContext(ctx, "SELECT "+mailColumns+",password_cipher IS NOT NULL FROM system_mail WHERE singleton").
		Scan(&c.Mode, &c.Host, &c.Port, &c.Transport, &c.Username, &c.From, &c.HasPassword)
	return c, err
}

var ErrMailPassword = errors.New("使用 SMTP 账户时请输入密码。更换主机或账户后需要重新填写。")

func (s *Store) SaveMail(ctx context.Context, c mailer.Config, password string, clear bool) error {
	if err := c.Validate(); err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if c.Mode == "smtp" {
		var oldHost, oldUser string
		var encrypted []byte
		if err = tx.QueryRowContext(ctx, "SELECT host,username,password_cipher FROM system_mail WHERE singleton FOR UPDATE").Scan(&oldHost, &oldUser, &encrypted); err != nil {
			return err
		}
		if clear || oldHost != c.Host || oldUser != c.Username || c.Username == "" {
			encrypted = nil
		}
		if c.Username != "" && password != "" && !clear {
			encrypted, err = SealSetting(ctx, tx, mailSecret, password)
			if err != nil {
				return err
			}
		}
		if c.Username != "" && len(encrypted) == 0 {
			return ErrMailPassword
		}
		_, err = tx.ExecContext(ctx, `UPDATE system_mail SET mode=$1,host=$2,port=$3,transport=$4,username=$5,from_address=$6,password_cipher=$7 WHERE singleton`,
			c.Mode, c.Host, c.Port, c.Transport, c.Username, c.From, encrypted)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE system_mail SET mode=$1,password_cipher=CASE WHEN $2 THEN NULL ELSE password_cipher END WHERE singleton", c.Mode, clear)
	}
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("mode=%s", c.Mode))
	return audit.CommitManagement(ctx, tx, 0, 0, "邮件服务")
}

func (s *Store) SendMail(ctx context.Context, recipient, subject, body string) error {
	var c mailer.Config
	var encrypted []byte
	err := s.DB.QueryRowContext(ctx, "SELECT "+mailColumns+",password_cipher FROM system_mail WHERE singleton").
		Scan(&c.Mode, &c.Host, &c.Port, &c.Transport, &c.Username, &c.From, &encrypted)
	if err != nil {
		return err
	}
	if c.Mode != "smtp" {
		return errors.New("SMTP is not enabled")
	}
	var password string
	if len(encrypted) != 0 {
		password, err = OpenSetting(ctx, s.DB, mailSecret, encrypted)
		if err != nil {
			return err
		}
	}
	return c.Send(ctx, password, recipient, subject, body)
}
