package mailer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config is the public configuration. The password is supplied only when sending.
type Config struct {
	Mode, Host, Transport, Username, From string
	Port                                  int
	HasPassword                           bool
}

func Mailbox(value string) bool {
	a, err := mail.ParseAddress(value)
	return err == nil && value != "" && a.Address == value && !strings.ContainsAny(value, "\r\n\x00")
}

func (c Config) Validate() error {
	switch c.Mode {
	case "off", "service":
		return nil
	case "smtp":
	default:
		return errors.New("请选择有效的邮件服务。")
	}
	if len(c.Host) == 0 || strings.ContainsAny(c.Host, " /@?\\#\t\n\r\x00[]") || (strings.Contains(c.Host, ":") && net.ParseIP(c.Host) == nil) || c.Port < 1 || c.Port > 65535 {
		return errors.New("请分别填写 SMTP 主机和 1–65535 之间的端口。")
	}
	if c.Transport != "starttls" && c.Transport != "tls" && c.Transport != "plain" {
		return errors.New("请选择连接加密方式。")
	}
	if !Mailbox(c.From) {
		return errors.New("请填写有效的发件邮箱。")
	}
	if c.Username != "" && c.Transport == "plain" {
		return errors.New("使用 SMTP 用户名时请选择 STARTTLS 或 TLS。")
	}
	return nil
}

func (c Config) Send(ctx context.Context, password, to, subject, body string) error {
	if c.Mode != "smtp" {
		return errors.New("SMTP is not enabled")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if !Mailbox(to) || strings.ContainsAny(subject, "\r\n\x00") {
		return errors.New("invalid recipient or subject")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	tlsConfig := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var connection net.Conn = conn
	if c.Transport == "tls" {
		connection = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(connection, c.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if c.Transport == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not offer STARTTLS")
		}
		if err = client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if c.Username != "" {
		if err = c.authenticate(client, password); err != nil {
			return err
		}
	}
	if err = client.Mail(c.From); err != nil {
		return err
	}
	if err = client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	_, domain, _ := strings.Cut(c.From, "@")
	_, err = fmt.Fprintf(w, "Date: %s\r\nMessage-ID: <%s@%s>\r\nFrom: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
		time.Now().Format(time.RFC1123Z), rand.Text(), domain, c.From, to, mime.BEncoding.Encode("utf-8", subject))
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for len(encoded) > 0 && err == nil {
		n := min(76, len(encoded))
		_, err = fmt.Fprint(w, encoded[:n], "\r\n")
		encoded = encoded[n:]
	}
	if err != nil {
		return err
	}
	// A successful final DATA response is the SMTP relay's acceptance.
	if err = w.Close(); err != nil {
		return err
	}
	_ = client.Quit()
	return nil
}

func (c Config) authenticate(client *smtp.Client, password string) error {
	state, ok := client.TLSConnectionState()
	if !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		return errors.New("SMTP authentication requires verified TLS")
	}
	_, advertised := client.Extension("AUTH")
	mechanisms := strings.Fields(strings.ToUpper(advertised))
	switch {
	case slices.Contains(mechanisms, "PLAIN"):
		return client.Auth(smtp.PlainAuth("", c.Username, password, c.Host))
	case slices.Contains(mechanisms, "LOGIN"):
		return client.Auth(&loginAuth{host: c.Host, username: c.Username, password: password})
	default:
		return errors.New("SMTP server does not offer PLAIN or LOGIN authentication")
	}
}

type loginAuth struct {
	host, username, password string
	step                     int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS || server.Name != a.host {
		return "", nil, errors.New("invalid SMTP LOGIN server")
	}
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	// The LOGIN exchange defines two ordered prompts. Their text can be
	// localized or empty, so it must not be used to identify the field.
	a.step++
	switch a.step {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	default:
		return nil, errors.New("unexpected SMTP LOGIN challenge")
	}
}
