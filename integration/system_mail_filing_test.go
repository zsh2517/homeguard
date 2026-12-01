package integration

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise the live control plane against a local SMTP sink in the isolated CI
// database. Neither global settings nor outgoing mail reach a real deployment.
func TestSystemFilingAndMail(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated gateway CI database")
	}
	control, _ := startServer(t, exe, false)
	admin, guest := browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	landing := request(t, admin, "GET", control+"/system", nil, 200)
	for _, tab := range []string{"registration", "invitations", "filing", "proxy", "captcha", "mail"} {
		if !strings.Contains(string(landing.body), `href="/system/`+tab+`"`) {
			t.Fatalf("missing tab %s", tab)
		}
	}
	filing := control + "/system/filing"
	token := formValue(t, request(t, admin, "GET", filing, nil, 200), "csrf_token")
	data := url.Values{"csrf_token": {token}, "icp": {"京ICP备12345678号-1"}, "police": {"京公网安备 11000002000000 号"},
		"other_name": {"登记示例"}, "other_url": {"https://registry.example/check?id=2"}}
	request(t, admin, "POST", filing, data, 200)
	login := string(request(t, guest, "GET", control+"/login", nil, 200).body)
	for _, want := range []string{"https://beian.miit.gov.cn/", "https://beian.mps.gov.cn/#/query/webSearch?code=11000002000000", "/assets/police-filing.png", data.Get("icp"), data.Get("other_url")} {
		if !strings.Contains(login, want) {
			t.Fatalf("login footer missing %s", want)
		}
	}
	data.Set("other_url", "javascript:alert(1)")
	request(t, admin, "POST", filing, data, 400)
	request(t, admin, "POST", filing, url.Values{"csrf_token": {token}}, 200)
	if strings.Contains(string(request(t, guest, "GET", control+"/login", nil, 200).body), `aria-label="备案信息"`) {
		t.Fatal("blank filing still visible")
	}
	mailURL := control + "/system/mail"
	smtp := url.Values{"csrf_token": {token}, "mode": {"smtp"}, "host": {"localhost"}, "port": {"465"}, "transport": {"tls"},
		"from": {"gateway@example.test"}, "username": {"mailer"}, "password": {"ci-replaceable-secret"}}
	settings := request(t, admin, "POST", mailURL, smtp, 200)
	if strings.Contains(string(settings.body), smtp.Get("password")) || !strings.Contains(string(settings.body), "已保存密码") {
		t.Fatal("SMTP secret storage or redaction failed")
	}
	smtp.Set("password", "")
	request(t, admin, "POST", mailURL, smtp, 200)
	smtp.Set("host", "another-host.test")
	request(t, admin, "POST", mailURL, smtp, 400)

	sink, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	type delivery struct {
		message string
		err     error
	}
	done := make(chan delivery, 1)
	go func() {
		conn, err := sink.Accept()
		if err != nil {
			done <- delivery{err: err}
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		message, err := receiveTestMail(conn)
		done <- delivery{message, err}
	}()
	smtp.Set("host", "127.0.0.1")
	smtp.Set("port", strconv.Itoa(sink.Addr().(*net.TCPAddr).Port))
	smtp.Set("username", "")
	smtp.Set("transport", "plain")
	request(t, admin, "POST", mailURL, smtp, 200)
	request(t, admin, "POST", mailURL+"/test", url.Values{"csrf_token": {token}, "recipient": {"inbox@example.test"}}, 200)
	got := <-done
	if got.err != nil || !strings.Contains(got.message, "To: inbox@example.test") || !strings.Contains(got.message, "From: gateway@example.test") {
		t.Fatalf("unexpected test delivery: %v", got.err)
	}
	_, content, ok := strings.Cut(got.message, "\r\n\r\n")
	body, err := base64.StdEncoding.DecodeString(strings.TrimSpace(content))
	if !ok || err != nil || !strings.Contains(string(body), "测试邮件") {
		t.Fatal("invalid SMTP MIME body")
	}
	request(t, admin, "POST", mailURL, url.Values{"mode": {"service"}, "csrf_token": {token}}, 200)
	request(t, admin, "POST", mailURL+"/test", url.Values{"csrf_token": {token}, "recipient": {"inbox@example.test"}}, 400)
	request(t, admin, "POST", mailURL, url.Values{"mode": {"off"}, "csrf_token": {token}}, 200)
}

func receiveTestMail(conn net.Conn) (string, error) {
	reader := bufio.NewReader(conn)
	fmt.Fprint(conn, "220 localhost\r\n")
	var message strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		switch {
		case strings.HasPrefix(line, "EHLO "), strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
			io.WriteString(conn, "250 OK\r\n")
		case line == "DATA\r\n":
			io.WriteString(conn, "354 send mail\r\n")
			for {
				line, err = reader.ReadString('\n')
				if err != nil {
					return "", err
				}
				if line == ".\r\n" {
					break
				}
				message.WriteString(line)
			}
			io.WriteString(conn, "250 accepted\r\n")
		case line == "QUIT\r\n":
			io.WriteString(conn, "221 bye\r\n")
			return message.String(), nil
		default:
			return "", fmt.Errorf("unexpected SMTP command %q", line)
		}
	}
}
