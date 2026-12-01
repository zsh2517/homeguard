package store

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/clientip"
)

type proxyCache struct {
	mu     sync.Mutex
	policy atomic.Pointer[clientip.Policy]
}

func (s *Store) LoadProxySettings(ctx context.Context) error {
	s.proxy.mu.Lock()
	defer s.proxy.mu.Unlock()
	var mode, ranges string
	if err := s.DB.QueryRowContext(ctx, "SELECT mode, trusted_proxies FROM proxy_settings WHERE singleton").Scan(&mode, &ranges); err != nil {
		return err
	}
	p, err := clientip.ParsePolicy(mode, ranges)
	if err == nil {
		s.proxy.policy.Store(&p)
	}
	return err
}

func (s *Store) ProxySettings() clientip.Policy {
	if p := s.proxy.policy.Load(); p != nil {
		return *p
	}
	return clientip.Policy{Mode: "direct"}
}

func (s *Store) SetProxySettings(ctx context.Context, p clientip.Policy) error {
	// Serialize commits and cache publication so an older concurrent write
	// cannot replace the policy published by the latest committed transaction.
	s.proxy.mu.Lock()
	defer s.proxy.mu.Unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ranges := p.Ranges()
	if _, err := tx.ExecContext(ctx, "UPDATE proxy_settings SET mode=$1, trusted_proxies=$2 WHERE singleton", p.Mode, ranges); err != nil {
		return err
	}
	audit.ManagementSettings(ctx, "mode="+p.Mode+" trusted_proxies="+strings.ReplaceAll(ranges, "\n", ","))
	if err := audit.CommitManagement(ctx, tx, 0, 0, "前置代理"); err != nil {
		return err
	}
	s.proxy.policy.Store(&p)
	return nil
}

func (s *Store) ClientIPHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, s.ProxySettings().Request(r))
	})
}
