package mailer

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"
	"time"
)

func TestSMTPAuthenticationNegotiatesOverVerifiedTLS(t *testing.T) {
	// Use the standard library's test certificate as a locally trusted CA.
	source := httptest.NewTLSServer(http.NotFoundHandler())
	defer source.Close()
	trust := x509.NewCertPool()
	trust.AddCert(source.Certificate())
	host := "127.0.0.1"
	encode := base64.StdEncoding.EncodeToString
	for _, tc := range []struct {
		name, offered string
		login         bool
	}{
		{"login only", "LOGIN", true},
		{"prefer plain when both are advertised", "LOGIN PLAIN", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawClient, rawServer := net.Pipe()
			defer rawClient.Close()
			_ = rawClient.SetDeadline(time.Now().Add(5 * time.Second))
			_ = rawServer.SetDeadline(time.Now().Add(5 * time.Second))
			done := make(chan error, 1)
			go func() {
				defer rawServer.Close()
				conn := tls.Server(rawServer, &tls.Config{Certificates: source.TLS.Certificates, MinVersion: tls.VersionTLS12})
				reader := bufio.NewReader(conn)
				script := [][2]string{
					{"220 test SMTP", "EHLO localhost"},
				}
				extensions := "250-test\r\n250 AUTH " + tc.offered
				if tc.login {
					script = append(script, [2]string{extensions, "AUTH LOGIN"},
						[2]string{"334 " + encode([]byte("帳號：")), encode([]byte("test-user"))},
						[2]string{"334 " + encode([]byte("Password:")), encode([]byte("test-password"))})
				} else {
					script = append(script, [2]string{extensions, "AUTH PLAIN " + encode([]byte("\x00test-user\x00test-password"))})
				}
				for i, step := range script {
					if _, err := fmt.Fprintf(conn, "%s\r\n", step[0]); err != nil {
						done <- err
						return
					}
					line, err := reader.ReadString('\n')
					if err != nil || strings.TrimRight(line, "\r\n") != step[1] {
						done <- fmt.Errorf("unexpected command at SMTP step %d (%v)", i, err)
						return
					}
				}
				_, err := io.WriteString(conn, "235 authenticated\r\n")
				done <- err
			}()
			client, err := smtp.NewClient(tls.Client(rawClient, &tls.Config{ServerName: host, RootCAs: trust, MinVersion: tls.VersionTLS12}), host)
			if err != nil {
				t.Fatal(err)
			}
			c := Config{Host: host, Username: "test-user"}
			if err := c.authenticate(client, "test-password"); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSMTPMissingSTARTTLSSendsNoCredentials(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		fmt.Fprint(conn, "220 test SMTP\r\n")
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "EHLO ") {
			done <- errors.New("missing EHLO")
			return
		}
		fmt.Fprint(conn, "250-local test server\r\n250 AUTH LOGIN PLAIN\r\n")
		line, err = reader.ReadString('\n')
		if line != "" || !errors.Is(err, io.EOF) {
			done <- errors.New("unexpected command after missing STARTTLS")
			return
		}
		done <- nil
	}()
	c := Config{Mode: "smtp", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Transport: "starttls", From: "gateway@example.test", Username: "test-user"}
	if err := c.Send(context.Background(), "test-password", "recipient@example.test", "test", "test"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected missing STARTTLS error, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
