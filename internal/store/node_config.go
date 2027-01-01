package store

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/l4"
)

// NodeReport contains only non-secret capabilities. On legacy connections
// AllowUpgrade means effective capability, not the unknown TOML preference.
type NodeReport struct {
	L4           *l4.Policy `json:"-"` // only stored in the administrator-only listener policy
	Version      string     `json:"version"`
	OS           string     `json:"os"`
	Arch         string     `json:"arch"`
	AllowUpgrade bool       `json:"allow_upgrade"`
	UpgradeIssue string     `json:"upgrade_issue"`
	CanRestart   bool       `json:"can_restart"`
	Legacy       bool       `json:"legacy"`
}

var nodePlatform = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// Valid keeps arbitrary peer-provided error text, addresses and credentials
// out of the report. Older peers may omit their platform entirely.
func (r NodeReport) Valid() bool {
	if r.L4 != nil {
		if _, err := r.L4.Ports(); err != nil {
			return false
		}
	}
	if len(r.Version) > 32 {
		return false
	}
	parts := strings.Split(r.Version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		v, err := strconv.ParseUint(part, 10, 64)
		if err != nil || strconv.FormatUint(v, 10) != part {
			return false
		}
	}
	for _, value := range []string{r.OS, r.Arch} {
		if !nodePlatform.MatchString(value) && !(r.Legacy && value == "") {
			return false
		}
	}
	switch r.UpgradeIssue {
	case "", "transport", "permissions", "readonly", "capabilities", "unsupported", "installer":
		return true
	case "local_disabled":
		return !r.Legacy && !r.AllowUpgrade
	case "legacy_disabled":
		return r.Legacy && !r.AllowUpgrade
	}
	return false
}

type NodeConfig struct {
	Report     *NodeReport
	ReportedAt *time.Time
}

const nodeConfigColumns = "reported_config, config_reported_at"

func (c *NodeConfig) scan(row rowScanner, prefix ...any) error {
	var raw []byte
	if err := row.Scan(append(prefix, &raw, &c.ReportedAt)...); err != nil {
		return err
	}
	if len(raw) == 0 {
		c.Report = nil
		return nil
	}
	return json.Unmarshal(raw, &c.Report)
}

func (s *Store) NodeConfig(ctx context.Context, id int64) (NodeConfig, error) {
	var c NodeConfig
	err := c.scan(s.DB.QueryRowContext(ctx, "SELECT "+nodeConfigColumns+" FROM gateway_nodes WHERE id=$1 AND deleted_at IS NULL", id))
	return c, err
}

// Recheck the authenticated credential in the write. A pending report from
// a retired device must never repopulate the row after a token rotation.
func (s *Store) ReportNodeConfig(ctx context.Context, id int64, report NodeReport, tokenHash [32]byte) error {
	if !report.Valid() {
		return ErrBadInput
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	var policy []byte
	if report.L4 != nil {
		policy, err = json.Marshal(report.L4)
		if err != nil {
			return err
		}
	}
	var found int64
	return s.DB.QueryRowContext(ctx, `UPDATE gateway_nodes
		SET l4_policy=$4,reported_config=$2,config_reported_at=clock_timestamp()
		WHERE id=$1 AND token_hash=$3 AND deleted_at IS NULL RETURNING id`, id, raw, tokenHash[:], policy).Scan(&found)
}
