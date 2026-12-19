package console

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"homelab-gateway/internal/store"
)

type nodeProxyPreset struct {
	ID, Label string
	NeedsCert bool
}

var nodeProxyPresets = []nodeProxyPreset{
	{"nginx-http", "Nginx · 仅 HTTP", false},
	{"nginx-cert-dual", "Nginx · 指定 HTTPS 证书，HTTP 不跳转", true},
	{"nginx-cert-301", "Nginx · 指定 HTTPS 证书，HTTP 301 跳转", true},
	{"caddy-http", "Caddy · 仅 HTTP", false},
	{"caddy-auto-301", "Caddy · 自动 HTTPS，HTTP 301 跳转", false},
	{"caddy-auto-dual", "Caddy · 自动 HTTPS，HTTP 不跳转", false},
	{"caddy-cert-301", "Caddy · 指定 HTTPS 证书，HTTP 301 跳转", true},
}

func renderNodeProxyConfig(preset, backend, certPaths string, sites []store.Site) (string, error) {
	i := slices.IndexFunc(nodeProxyPresets, func(p nodeProxyPreset) bool { return p.ID == preset })
	if i == -1 {
		return "", errors.New("请选择一种前置网关预设")
	}
	if len(sites) == 0 {
		return "", errors.New("请至少选择一个站点")
	}
	backend = strings.TrimSpace(backend)
	_, port, err := net.SplitHostPort(backend)
	if err != nil || port == "" || !store.ValidHTTPAuthority(backend) {
		return "", errors.New("网关地址须为主机名或 IP 加端口，例如 127.0.0.1:18448")
	}
	var cert, key string
	if nodeProxyPresets[i].NeedsCert {
		cert, key, err = exportCertPaths(certPaths)
		if err != nil {
			return "", err
		}
	}

	var out strings.Builder
	for idx, site := range sites {
		hosts, err := exportSiteHosts(site)
		if err != nil {
			return "", err
		}
		if idx > 0 {
			out.WriteByte('\n')
		}
		redirect := strings.HasSuffix(preset, "-301")
		if strings.HasPrefix(preset, "nginx-") {
			writeNginxSite(&out, backend, hosts, cert, key, redirect)
		} else {
			writeCaddySite(&out, backend, hosts, cert, key, preset != "caddy-http", redirect)
		}
	}
	return out.String(), nil
}

func exportCertPaths(raw string) (cert, key string, err error) {
	input := strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n"))
	lines := strings.Split(input, "\n")
	if len(lines) > 2 {
		return "", "", errors.New("请填写一个证书目录，或分两行填写证书和私钥文件")
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if !path.IsAbs(line) || strings.ContainsAny(line, "\"\\${}") || strings.IndexFunc(line, unicode.IsControl) >= 0 {
			return "", "", errors.New("证书路径须为绝对路径，且不能含有双引号、反斜杠、变量或控制字符")
		}
		lines[i] = line
	}
	if len(lines) == 1 {
		return path.Join(lines[0], "fullchain.pem"), path.Join(lines[0], "privkey.pem"), nil
	}
	if strings.HasSuffix(lines[0], "/") || strings.HasSuffix(lines[1], "/") || lines[0] == lines[1] {
		return "", "", errors.New("请分别填写证书与私钥的文件路径")
	}
	return lines[0], lines[1], nil
}

func exportSiteHosts(site store.Site) ([]string, error) {
	origins := append([]string{site.PublicURL}, site.Aliases...)
	hosts := make([]string, 0, len(origins))
	for _, raw := range origins {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || !store.ValidHTTPAuthority(u.Host) {
			return nil, fmt.Errorf("站点 %d 的入口域名无效", site.ID)
		}
		hosts = append(hosts, store.HostWithoutPort(u.Host))
	}
	return hosts, nil
}

func writeNginxSite(out *strings.Builder, backend string, hosts []string, cert, key string, redirect bool) {
	names := strings.Join(hosts, " ")
	escaped := make([]string, len(hosts))
	for i, host := range hosts {
		escaped[i] = regexp.QuoteMeta(host)
	}
	// Match the Host header that is forwarded, including when this virtual host
	// is Nginx's implicit default server. The first capture excludes the port.
	hostPattern := "^(" + strings.Join(escaped, "|") + ")[.]?(?::[0-9]+)?$"
	if redirect {
		fmt.Fprintf(out, `server {
    listen 80;
    listen [::]:80;
    server_name %s;
    if ($http_host !~* "%s") { return 404; }
    location ^~ /.well-known/acme-challenge/ {
        proxy_pass http://%s;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        if ($http_host ~* "%s") { return 301 https://$1$request_uri; }
        return 404;
    }
}

`, names, hostPattern, backend, hostPattern)
	}

	out.WriteString("server {\n")
	if !redirect {
		out.WriteString("    listen 80;\n    listen [::]:80;\n")
	}
	if cert != "" {
		out.WriteString("    listen 443 ssl;\n    listen [::]:443 ssl;\n")
		fmt.Fprintf(out, "    ssl_certificate \"%s\";\n    ssl_certificate_key \"%s\";\n", cert, key)
	}
	fmt.Fprintf(out, `    server_name %s;
    if ($http_host !~* "%s") { return 404; }

    location / {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        set $homeguard_connection "";
        if ($http_upgrade != "") { set $homeguard_connection upgrade; }
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $homeguard_connection;
    }
}
`, names, hostPattern, backend)
}

func writeCaddySite(out *strings.Builder, backend string, hosts []string, cert, key string, https, redirect bool) {
	var addresses []string
	for _, host := range hosts {
		if redirect {
			fmt.Fprintf(out, "http://%s {\n", host)
			if cert != "" {
				fmt.Fprintf(out, "\thandle /.well-known/acme-challenge/* {\n\t\treverse_proxy http://%s\n\t}\n\thandle {\n\t\tredir https://%s{uri} 301\n\t}\n", backend, host)
			} else {
				fmt.Fprintf(out, "\tredir https://%s{uri} 301\n", host)
			}
			out.WriteString("}\n\n")
		} else {
			addresses = append(addresses, "http://"+host)
		}
		if https {
			addresses = append(addresses, "https://"+host)
		}
	}
	fmt.Fprintf(out, "%s {\n", strings.Join(addresses, ", "))
	if cert != "" {
		fmt.Fprintf(out, "\ttls \"%s\" \"%s\"\n", cert, key)
	}
	fmt.Fprintf(out, "\treverse_proxy http://%s {\n\t\theader_up X-Real-IP {remote_host}\n\t}\n}\n", backend)
}
