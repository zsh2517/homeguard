package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
)

const SelfNodeID int64 = 1

type GatewayNode struct {
	ID       int64
	Name     string
	LastSeen *time.Time
	Config   NodeConfig
}

func (s *Store) GatewayNodes(ctx context.Context) ([]GatewayNode, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id,name,last_seen,"+nodeConfigColumns+" FROM gateway_nodes WHERE deleted_at IS NULL ORDER BY (id=1) DESC,name,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []GatewayNode
	for rows.Next() {
		var n GatewayNode
		if err := n.Config.scan(rows, &n.ID, &n.Name, &n.LastSeen); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func (s *Store) EnsureSelfNode(ctx context.Context, token string) error {
	var hash []byte
	if token != "" {
		digest := sha256.Sum256([]byte(token))
		hash = digest[:]
	}
	// A configured reserved token must never authenticate a second node. The
	// unique digest constraint also protects this check across simultaneous starts.
	_, err := s.DB.ExecContext(ctx, `INSERT INTO gateway_nodes (id,name,token_hash)
		VALUES (1, COALESCE((SELECT name FROM gateway_nodes WHERE id=1),
			(SELECT candidate FROM (
				SELECT i, CASE WHEN i=0 THEN 'SELF' ELSE 'SELF '||i END AS candidate
				FROM generate_series(0,(SELECT count(*) FROM gateway_nodes)) i) names
				WHERE NOT EXISTS (SELECT FROM gateway_nodes WHERE deleted_at IS NULL AND lower(name)=lower(candidate))
				ORDER BY i LIMIT 1)), $1)
		ON CONFLICT (id) DO UPDATE SET token_hash=EXCLUDED.token_hash,
			reported_config=NULL,config_reported_at=NULL,l4_policy=NULL,l4_applied=-1,l4_issue=''
		WHERE gateway_nodes.token_hash IS DISTINCT FROM EXCLUDED.token_hash`, hash)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.ConstraintName == "gateway_nodes_token_hash_key" {
		return errors.New("control.self_token conflicts with another gateway node")
	}
	return err
}

func nodeName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		return "", fmt.Errorf("%w：请输入 1–120 个字符的节点名称", ErrBadInput)
	}
	return name, nil
}

func nodeWriteError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.ConstraintName == "gateway_nodes_active_name" {
		return fmt.Errorf("%w：已有同名节点", ErrBadInput)
	}
	return err
}

func (s *Store) RenameNode(ctx context.Context, id int64, raw string) error {
	name, err := nodeName(raw)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, "UPDATE gateway_nodes SET name=$2 WHERE id=$1 AND deleted_at IS NULL RETURNING id", id, name).Scan(&id)
	if err != nil {
		return nodeWriteError(err)
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (s *Store) CreateNode(ctx context.Context, rawName string) (GatewayNode, string, error) {
	name, err := nodeName(rawName)
	if err != nil {
		return GatewayNode{}, "", err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return GatewayNode{}, "", err
	}
	defer tx.Rollback()
	n := GatewayNode{Name: name}
	if err = tx.QueryRowContext(ctx, "SELECT nextval('gateway_nodes_id_seq')").Scan(&n.ID); err != nil {
		return GatewayNode{}, "", err
	}
	token, hash, cipher, err := newNodeToken(ctx, tx, n.ID)
	if err != nil {
		return GatewayNode{}, "", err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO gateway_nodes (id,name,token_hash,token_cipher) VALUES ($1,$2,$3,$4)", n.ID, name, hash, cipher)
	if err != nil {
		return GatewayNode{}, "", nodeWriteError(err)
	}
	if err = audit.CommitManagement(ctx, tx, n.ID, 0, n.Name); err != nil {
		return GatewayNode{}, "", err
	}
	return n, token, nil
}

func nodeTokenPurpose(id int64) string { return fmt.Sprintf("gateway-node.%d.token", id) }

func newNodeToken(ctx context.Context, tx *sql.Tx, id int64) (string, []byte, []byte, error) {
	var raw [32]byte
	rand.Read(raw[:])
	token := "hg_node_" + base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	cipher, err := SealSetting(ctx, tx, nodeTokenPurpose(id), token)
	return token, hash[:], cipher, err
}

var ErrReservedNodeToken = fmt.Errorf("%w：保留节点的 Token 仅由控制面配置管理", ErrBadInput)

func (s *Store) RotateNodeToken(ctx context.Context, id int64) (GatewayNode, string, error) {
	if id == SelfNodeID {
		return GatewayNode{}, "", ErrReservedNodeToken
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return GatewayNode{}, "", err
	}
	defer tx.Rollback()
	token, hash, cipher, err := newNodeToken(ctx, tx, id)
	if err != nil {
		return GatewayNode{}, "", err
	}
	n := GatewayNode{ID: id}
	err = tx.QueryRowContext(ctx, `UPDATE gateway_nodes SET token_hash=$2,token_cipher=$3,
		reported_config=NULL,config_reported_at=NULL,l4_policy=NULL,l4_applied=-1,l4_issue=''
		WHERE id=$1 AND id<>1 AND deleted_at IS NULL RETURNING name`, id, hash, cipher).Scan(&n.Name)
	if err != nil {
		return GatewayNode{}, "", err
	}
	if err = audit.CommitManagement(ctx, tx, id, 0, n.Name); err != nil {
		return GatewayNode{}, "", err
	}
	return n, token, nil
}

func (s *Store) RevealNodeToken(ctx context.Context, id int64) (string, string, error) {
	if id == SelfNodeID {
		return "", "", ErrReservedNodeToken
	}
	var name string
	var cipher []byte
	err := s.DB.QueryRowContext(ctx, "SELECT name,token_cipher FROM gateway_nodes WHERE id=$1 AND id<>1 AND deleted_at IS NULL", id).Scan(&name, &cipher)
	if err != nil {
		return "", "", err
	}
	plain, err := OpenSetting(ctx, s.DB, nodeTokenPurpose(id), cipher)
	return name, plain, err
}

func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	if id == SelfNodeID {
		return fmt.Errorf("%w：SELF 不可删除", ErrBadInput)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	if err = tx.QueryRowContext(ctx, "UPDATE gateway_nodes SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL RETURNING name", id).Scan(&name); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE site_gateway_nodes SET deleted_at=now() WHERE node_id=$1 AND deleted_at IS NULL", id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM certificate_nodes WHERE node_id=$1", id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM gateway_l4_certificates WHERE node_id=$1", id); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (s *Store) NodeByToken(ctx context.Context, token string) (GatewayNode, error) {
	if token == "" {
		return GatewayNode{}, sql.ErrNoRows
	}
	hash := sha256.Sum256([]byte(token))
	var n GatewayNode
	err := s.DB.QueryRowContext(ctx, "SELECT id,name,last_seen FROM gateway_nodes WHERE token_hash=$1 AND deleted_at IS NULL", hash[:]).Scan(&n.ID, &n.Name, &n.LastSeen)
	return n, err
}

func (s *Store) TouchNode(ctx context.Context, id int64) error {
	var found int64
	return s.DB.QueryRowContext(ctx, "UPDATE gateway_nodes SET last_seen=clock_timestamp() WHERE id=$1 AND deleted_at IS NULL RETURNING id", id).Scan(&found)
}

// Recheck SELF at read time too. A stale assignment must never publish the
// controller's route or TLS key to a remote gateway.
const siteNodeScope = `(NOT s.is_control OR a.node_id=1)`
const nodeAssignment = `EXISTS (
	SELECT FROM site_gateway_nodes a JOIN gateway_nodes n ON a.node_id=n.id
	WHERE a.site_id=s.id AND a.node_id=$1 AND a.deleted_at IS NULL AND n.deleted_at IS NULL AND ` + siteNodeScope + `)`

// NodeProxySites reads the node and its assigned public origins in one snapshot.
// Disabled sites may be provisioned at the front proxy before they are enabled.
func (s *Store) NodeProxySites(ctx context.Context, id int64) (GatewayNode, []Site, error) {
	var node GatewayNode
	var origins []byte
	err := s.DB.QueryRowContext(ctx, `SELECT n.id, n.name, (
		SELECT COALESCE(json_agg(site ORDER BY site.name,site.id),'[]'::json) FROM (
			SELECT s.id,s.name,s.is_control,s.enabled,s.domain,s.public_url,
				(SELECT COALESCE(json_agg(o.origin ORDER BY o.position),'[]'::json)
				 FROM site_origins o WHERE o.site_id=s.id AND o.deleted_at IS NULL AND o.position>0) AS aliases
			FROM site_gateway_nodes a JOIN sites s ON s.id=a.site_id
			WHERE a.node_id=n.id AND a.deleted_at IS NULL AND s.deleted_at IS NULL AND s.domain<>'' AND `+siteNodeScope+`
		) site)
		FROM gateway_nodes n WHERE n.id=$1 AND n.deleted_at IS NULL`, id).Scan(&node.ID, &node.Name, &origins)
	if err != nil {
		return GatewayNode{}, nil, err
	}
	var sites []Site
	err = json.Unmarshal(origins, &sites)
	return node, sites, err
}

func (s *Store) NodeSites(ctx context.Context, id int64) ([]Site, error) {
	// Even when disabled, a control domain must never reach a fallback origin.
	rows, err := s.DB.QueryContext(ctx, "SELECT "+siteColumns+`,
		(SELECT COALESCE(json_agg(origin ORDER BY position),'[]'::json) FROM site_origins WHERE site_id=s.id AND deleted_at IS NULL AND position>0)
		FROM sites s `+siteGroupJoin+`WHERE (s.enabled OR (s.is_control AND s.domain<>'')) AND s.deleted_at IS NULL AND `+nodeAssignment+" ORDER BY s.id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		v, err := scanSite(rows, true, false)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) NodeSiteByDomain(ctx context.Context, id int64, domain string) (Site, error) {
	return scanSite(s.DB.QueryRowContext(ctx, `SELECT s.id,s.name,o.domain,o.origin,`+siteSettings+`
		FROM site_origins o JOIN sites s ON s.id=o.site_id `+siteGroupJoin+`
		WHERE o.domain=$2 AND o.deleted_at IS NULL AND s.deleted_at IS NULL AND s.enabled AND NOT s.is_control AND `+nodeAssignment,
		id, strings.ToLower(strings.TrimSuffix(domain, "."))), false, false)
}

const siteNodeIDs = `(SELECT COALESCE(json_agg(a.node_id ORDER BY a.node_id),'[]'::json)
	FROM site_gateway_nodes a JOIN gateway_nodes n ON n.id=a.node_id
	WHERE a.site_id=s.id AND a.deleted_at IS NULL AND n.deleted_at IS NULL AND ` + siteNodeScope + `)`

func setSiteNodes(ctx context.Context, tx *sql.Tx, siteID int64, ids []int64) error {
	res, err := tx.ExecContext(ctx, `INSERT INTO site_gateway_nodes(site_id,node_id)
		SELECT $1, id FROM (SELECT id FROM gateway_nodes WHERE id=ANY($2::bigint[]) AND deleted_at IS NULL ORDER BY id FOR SHARE) live
		ON CONFLICT (site_id,node_id) DO UPDATE SET deleted_at=NULL`, siteID, ids)
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if int(count) != len(ids) {
		return fmt.Errorf("%w：选中的节点已不存在或重复", ErrBadInput)
	}
	_, err = tx.ExecContext(ctx, `UPDATE site_gateway_nodes SET deleted_at=now() WHERE site_id=$1 AND deleted_at IS NULL
		AND NOT(node_id=ANY($2::bigint[]))`, siteID, ids)
	return err
}
