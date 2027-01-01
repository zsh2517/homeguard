package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/l4"
)

type L4Node struct {
	ID, Revision, Applied int64
	Name, Issue           string
	Policy                l4.Policy
	Config                l4.Config
	Paused                []l4.Listener
	Fallback              NodeFallback
	Domains               []string
	ReportedAt            *time.Time
}

func (s *Store) L4Nodes(ctx context.Context) ([]L4Node, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT g.id,g.name,g.l4_revision,g.l4_applied,g.l4_issue,
 g.l4_policy,g.config_reported_at,g.l4_config,g.fallback_http_url,g.fallback_https_addr,g.fallback_proxy_protocol,
 COALESCE((SELECT json_agg(o.domain ORDER BY o.domain) FROM site_origins o JOIN sites s ON s.id=o.site_id
 JOIN site_gateway_nodes a ON a.site_id=s.id WHERE a.node_id=g.id AND a.deleted_at IS NULL
 AND o.deleted_at IS NULL AND s.deleted_at IS NULL AND (s.enabled OR s.is_control) AND `+siteNodeScope+`),'[]')
 FROM gateway_nodes g WHERE g.deleted_at IS NULL ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []L4Node
	for rows.Next() {
		var n L4Node
		var raw, policy, domains []byte
		if err = rows.Scan(&n.ID, &n.Name, &n.Revision, &n.Applied, &n.Issue, &policy, &n.ReportedAt, &raw, &n.Fallback.HTTPURL, &n.Fallback.HTTPSAddr, &n.Fallback.ProxyProtocol, &domains); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &n.Config); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(domains, &n.Domains); err != nil {
			return nil, err
		}
		if len(policy) == 0 {
			n.Applied = -1
			n.Issue = "节点尚未上报四层能力或版本过旧"
		} else {
			if err = json.Unmarshal(policy, &n.Policy); err != nil {
				return nil, err
			}
			n.Paused = pausedListeners(n.Policy, n.Config)
			n.Config, _ = n.Policy.Reconcile(n.Config)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) L4Features(ctx context.Context) ([]l4.Feature, int64, error) {
	var data []byte
	var revision int64
	var fs []l4.Feature
	err := s.DB.QueryRowContext(ctx, "SELECT features,revision FROM gateway_l4_features WHERE singleton").Scan(&data, &revision)
	if err == nil {
		err = json.Unmarshal(data, &fs)
	}
	return fs, revision, err
}

func staleL4() error { return fmt.Errorf("%w：配置已变更，请刷新后再试", ErrBadInput) }

// The feature row serializes edits with rule saves. Never lose references to
// disabled rules or sockets that have been temporarily disabled in TOML.
func (s *Store) SaveL4Features(ctx context.Context, revision int64, features []l4.Feature) error {
	m, err := l4.FeatureMap(features)
	if err != nil {
		return fmt.Errorf("%w：%v", ErrBadInput, err)
	}
	if m["http"].Kind != "http" || m["socks5"].Kind != "socks5" {
		return fmt.Errorf("%w：不能删除内置协议", ErrBadInput)
	}
	raw, err := json.Marshal(features)
	if err != nil || len(raw) > 512<<10 {
		return fmt.Errorf("%w：首包特征总大小超过 512 KiB", ErrBadInput)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE gateway_l4_features SET revision=revision+1,features=$1 WHERE singleton AND revision=$2`, raw, revision)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return staleL4()
	}
	rows, err := tx.QueryContext(ctx, `SELECT l4_config FROM gateway_nodes WHERE deleted_at IS NULL AND l4_revision>0`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var config l4.Config
		var body []byte
		if err = rows.Scan(&body); err != nil {
			return err
		}
		if err = json.Unmarshal(body, &config); err != nil {
			return err
		}
		refs := config.StoredReferences()
		for id := range refs.Features {
			if m[id].ID == "" {
				return fmt.Errorf("%w：不能删除仍在使用的首包特征 %s", ErrBadInput, id)
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE gateway_nodes SET l4_revision=l4_revision+1,l4_issue='' WHERE deleted_at IS NULL AND l4_revision>0`)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("features=%d", len(features)))
	return audit.CommitManagement(ctx, tx, 0, 0, "首包特征")
}

func (s *Store) SaveL4(ctx context.Context, nodeID, revision int64, config l4.Config) error {
	return s.SaveL4WithOptions(ctx, nodeID, revision, config, false)
}

func (s *Store) SaveL4WithOptions(ctx context.Context, nodeID, revision int64, config l4.Config, discardPaused bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var policy, data, previous []byte
	var name string
	var current int64
	if err = tx.QueryRowContext(ctx, "SELECT features FROM gateway_l4_features WHERE singleton FOR SHARE").Scan(&data); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, `SELECT name,l4_policy,l4_config,l4_revision FROM gateway_nodes WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, nodeID).Scan(&name, &policy, &previous, &current); err != nil {
		return err
	}
	if current != revision {
		return staleL4()
	}
	var p l4.Policy
	if len(policy) == 0 || json.Unmarshal(policy, &p) != nil {
		return fmt.Errorf("%w：请等待节点上报端口授权", ErrBadInput)
	}
	var fs []l4.Feature
	if err = json.Unmarshal(data, &fs); err != nil {
		return err
	}
	features, err := l4.FeatureMap(fs)
	if err != nil {
		return err
	}
	refs, err := p.Validate(config, features)
	if err != nil {
		return fmt.Errorf("%w：%v", ErrBadInput, err)
	}
	for ref, required := range refs.Certificates {
		if !required {
			continue
		}
		cert, e := s.Certificates.pkiMaterial(ctx, tx, nodeID, ref.ID, ref.Purpose)
		clear(cert.Key)
		if e != nil {
			return fmt.Errorf("%w：证书 #%d 不可用，请检查用途、有效期和节点授权", ErrBadInput, ref.ID)
		}
	}
	var old l4.Config
	if err = json.Unmarshal(previous, &old); err != nil {
		return err
	}
	if !discardPaused {
		config = keepPaused(p, old, config)
	}
	raw, err := json.Marshal(config)
	if err != nil || len(raw) > 1<<20 {
		return fmt.Errorf("%w：节点规则总大小超过 1 MiB", ErrBadInput)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE gateway_nodes SET l4_config=$2,l4_revision=l4_revision+1,l4_issue='' WHERE id=$1`, nodeID, raw); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM gateway_l4_certificates WHERE node_id=$1", nodeID); err != nil {
		return err
	}
	for key := range config.StoredReferences().Certificates {
		if _, err = tx.ExecContext(ctx, `INSERT INTO gateway_l4_certificates(node_id,cert_id,purpose) VALUES ($1,$2,$3)`, nodeID, key.ID, key.Purpose); err != nil {
			return fmt.Errorf("%w：证书引用无效", ErrBadInput)
		}
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("listeners=%d revision=%d", len(config.Listeners), revision+1))
	return audit.CommitManagement(ctx, tx, nodeID, 0, name)
}

func pausedListeners(p l4.Policy, old l4.Config) []l4.Listener {
	var paused []l4.Listener
	ports, err := p.Ports()
	if err != nil {
		return nil
	}
	for _, l := range old.Listeners {
		if l.Kind == "extra" {
			_, v, _ := net.SplitHostPort(l.Address)
			n, _ := strconv.ParseUint(v, 10, 16)
			if !ports[n] {
				paused = append(paused, l)
			}
		} else if !p.Extended(l.Kind) && l.HasExtensions() {
			paused = append(paused, l)
		}
	}
	return paused
}

func keepPaused(p l4.Policy, old, next l4.Config) l4.Config {
	for _, l := range pausedListeners(p, old) {
		if l.Kind == "extra" {
			next.Listeners = append(next.Listeners, l)
		} else {
			found := false
			for i, t := range next.Listeners {
				if t.Kind == l.Kind {
					next.Listeners[i] = l
					found = true
					break
				}
			}
			if !found {
				next.Listeners = append(next.Listeners, l)
			}
		}
	}
	return next
}

type L4Snapshot struct {
	Revision  int64                      `json:"revision"`
	Config    l4.Config                  `json:"config"`
	Features  []l4.Feature               `json:"features,omitempty"`
	Materials map[string]NodeCertificate `json:"materials,omitempty"`
	Issue     string                     `json:"issue,omitempty"`
}

func (s *Store) NodeL4(ctx context.Context, id int64, p l4.Policy) (*L4Snapshot, error) {
	var cfgData, fData []byte
	var plan L4Snapshot
	err := s.DB.QueryRowContext(ctx, `SELECT n.l4_config,n.l4_revision,f.features FROM gateway_nodes n CROSS JOIN gateway_l4_features f WHERE n.id=$1 AND n.deleted_at IS NULL AND f.singleton`, id).Scan(&cfgData, &plan.Revision, &fData)
	if err != nil {
		return nil, err
	}
	var saved l4.Config
	var features []l4.Feature
	if err = json.Unmarshal(cfgData, &saved); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(fData, &features); err != nil {
		return nil, err
	}
	m, err := l4.FeatureMap(features)
	if err != nil {
		return nil, err
	}
	plan.Config, plan.Issue = p.Reconcile(saved)
	refs, err := p.Validate(plan.Config, m)
	if err != nil {
		plan.Issue = err.Error()
		plan.Config = p.Defaults()
		return &plan, nil
	}
	for _, f := range features {
		if refs.Features[f.ID] {
			plan.Features = append(plan.Features, f)
		}
	}
	plan.Materials = make(map[string]NodeCertificate)
	for ref, needed := range refs.Certificates {
		if !needed {
			continue
		}
		cert, e := s.Certificates.PKIMaterial(ctx, id, ref.ID, ref.Purpose)
		if e != nil {
			if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
				return nil, e
			}
			plan.Issue = fmt.Sprintf("证书 #%d 不可用，相关链路已停用", ref.ID)
			continue
		}
		plan.Materials[ref.Purpose+":"+strconv.FormatInt(ref.ID, 10)] = cert
	}
	return &plan, nil
}

// Apply feedback is conditional on both the authenticated credential and the
// exact desired revision. A late ACK cannot bless a newer edit or rotated node.
func (s *Store) AckL4(ctx context.Context, id, revision int64, issue string, digest [sha256.Size]byte) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE gateway_nodes SET l4_applied=CASE WHEN $3='' THEN $2 ELSE -1 END,l4_issue=$3
 WHERE id=$1 AND token_hash=$4 AND l4_revision=$2 AND deleted_at IS NULL AND
 (l4_applied IS DISTINCT FROM CASE WHEN $3='' THEN $2 ELSE -1 END OR l4_issue IS DISTINCT FROM $3)`, id, revision, issue, digest[:])
	return err
}
