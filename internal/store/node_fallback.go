package store

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
)

// NodeFallback contains controller-managed routing options. Its zero value
// leaves unmatched HTTP and TLS traffic on the gateway's usual error paths.
type NodeFallback struct {
	HTTPURL       string `json:"http_url,omitempty"`
	HTTPSAddr     string `json:"https_addr,omitempty"`
	ProxyProtocol string `json:"proxy_protocol,omitempty"`
}

func (f *NodeFallback) Normalize() error {
	httpURL, ok := fallbackTarget(f.HTTPURL, false)
	if !ok {
		return fmt.Errorf("%w：HTTP 回退地址请填写主机和端口或完整的 HTTP / HTTPS 地址，不含凭据、路径、参数或片段", ErrBadInput)
	}
	httpsAddr, ok := fallbackTarget(f.HTTPSAddr, true)
	if !ok {
		return fmt.Errorf("%w：HTTPS 回退地址请填写主机和端口或 https:// 地址，不含凭据、路径、参数或片段", ErrBadInput)
	}
	protocol := strings.ToLower(strings.TrimSpace(f.ProxyProtocol))
	switch protocol {
	case "":
	case "v1", "v2":
		if httpsAddr == "" {
			return fmt.Errorf("%w：启用 PROXY protocol 前请填写 HTTPS 回退地址", ErrBadInput)
		}
	default:
		return fmt.Errorf("%w：PROXY protocol 仅支持关闭、v1 或 v2", ErrBadInput)
	}
	*f = NodeFallback{HTTPURL: httpURL, HTTPSAddr: httpsAddr, ProxyProtocol: protocol}
	return nil
}

// A bare address requires a port. TLS passthrough dials a TCP endpoint,
// while HTTP forwarding needs a complete origin to select its transport.
func fallbackTarget(raw string, passthrough bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	scheme, authority, explicit := strings.Cut(raw, "://")
	if explicit {
		scheme = strings.ToLower(scheme)
		if scheme != "https" && (scheme != "http" || passthrough) {
			return "", false
		}
		authority = strings.TrimSuffix(authority, "/")
	} else {
		scheme, authority = "http", raw
	}
	if !ValidHTTPAuthority(authority) {
		return "", false
	}
	authority = strings.ToLower(authority)
	host, port, err := net.SplitHostPort(authority)
	if err == nil {
		n, _ := strconv.Atoi(port) // ValidHTTPAuthority verified the range.
		authority = net.JoinHostPort(strings.TrimSuffix(host, "."), strconv.Itoa(n))
	} else {
		if !explicit {
			return "", false
		}
		authority = strings.TrimSuffix(authority, ".")
		if passthrough {
			authority += ":443"
		}
	}
	if passthrough {
		return authority, true
	}
	return scheme + "://" + authority, true
}

func (s *Store) NodeFallback(ctx context.Context, id int64) (NodeFallback, error) {
	var f NodeFallback
	err := s.DB.QueryRowContext(ctx, `SELECT fallback_http_url, fallback_https_addr, fallback_proxy_protocol
		FROM gateway_nodes WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&f.HTTPURL, &f.HTTPSAddr, &f.ProxyProtocol)
	return f, err
}

func (s *Store) SetNodeFallback(ctx context.Context, id int64, f NodeFallback) error {
	if err := f.Normalize(); err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, `UPDATE gateway_nodes
		SET fallback_http_url=$2, fallback_https_addr=$3, fallback_proxy_protocol=$4
		WHERE id=$1 AND deleted_at IS NULL RETURNING name`, id, f.HTTPURL, f.HTTPSAddr, f.ProxyProtocol).Scan(&name)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("http=%s https=%s proxy_protocol=%s", f.HTTPURL, f.HTTPSAddr, f.ProxyProtocol))
	return audit.CommitManagement(ctx, tx, id, 0, name)
}
