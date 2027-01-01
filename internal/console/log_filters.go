package console

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/l4log"
	"homelab-gateway/internal/logquery"
	"homelab-gateway/internal/store"
)

// Repeated GET fields are alternatives within one dimension. In particular,
// do not split on commas: a failed login can record arbitrary input.
func logValues(q url.Values, key string) []string {
	values := make([]string, 0, len(q[key]))
	seen := make(map[string]bool)
	for _, raw := range q[key] {
		value := strings.TrimSpace(raw)
		if key == "site" {
			value = strings.ToLower(value)
		}
		if value != "" && !seen[value] {
			seen[value] = true
			values = append(values, value)
		}
	}
	return values
}

func logSelection(q url.Values) (logquery.Selection, error) {
	s := logquery.Selection{Sites: logValues(q, "site"), Usernames: logValues(q, "username")}
	for _, values := range [][]string{s.Sites, s.Usernames} {
		for _, v := range values {
			if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
				return s, errors.New("域名或用户名包含无效字符。")
			}
		}
	}
	for _, field := range []struct {
		key string
		ids *[]int64
	}{
		{"site_id", &s.SiteIDs}, {"site_group_id", &s.SiteGroupIDs},
		{"user_group_id", &s.UserGroupIDs}, {"node_id", &s.NodeIDs},
	} {
		for _, raw := range logValues(q, field.key) {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id < 1 {
				return s, errors.New("站点、网站组、用户组和网关节点 ID 须为正整数。")
			}
			*field.ids = append(*field.ids, id)
		}
	}
	return s, nil
}

func parseLogPage(q url.Values, f *audit.Filter) error {
	if raw := q.Get("page_size"); raw != "" {
		size, err := strconv.Atoi(raw)
		if err != nil || !logquery.ValidPageSize(size) {
			return errors.New("每页条数无效。")
		}
		f.PageSize = size
	}
	if raw := q.Get("page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000000 {
			return errors.New("页码无效")
		}
		f.Page = n
	}
	for _, anchor := range []struct {
		key string
		id  *int64
	}{
		{"through", &f.ThroughID}, {"before", &f.BeforeID}, {"after", &f.AfterID},
	} {
		if !q.Has(anchor.key) {
			continue
		}
		id, err := strconv.ParseInt(q.Get(anchor.key), 10, 64)
		if err != nil || id < 0 || id == 0 && anchor.key != "through" {
			return errors.New("日志列表游标无效。")
		}
		*anchor.id = id
	}
	if (f.BeforeID > 0 && f.AfterID > 0) || f.BeforeID > f.ThroughID || f.AfterID > f.ThroughID ||
		(f.Page == 1 && (f.BeforeID > 0 || f.AfterID > 0)) {
		return errors.New("日志列表游标与页码或查询范围不符。")
	}
	return nil
}

// Links carry both the high-water mark and a row boundary, so following
// next/previous never needs to scan the pages we just read.
func logPages(data map[string]any, path string, q url.Values, page, count int, newest, oldest int64, more bool) {
	backwards := q.Has("after")
	q.Del("page")
	q.Del("before")
	q.Del("after")
	data["page_count"] = count
	if page == 1 && !more && !backwards {
		data["single_page"] = true
	} else {
		countURL := path + "/count?" + q.Encode()
		data["count_url"] = countURL
		// Identify one user's filtered window without copying search terms
		// or session references into browser storage.
		user, _ := data["user"].(store.User)
		data["count_key"] = fmt.Sprintf("%x", sha256.Sum256([]byte(strconv.FormatInt(user.ID, 10)+countURL)))
	}
	if page > 1 {
		data["first"] = path + "?" + q.Encode() + "#records"
		q.Set("page", strconv.Itoa(page-1))
		if newest > 0 && page > 2 && q.Has("through") {
			q.Set("after", strconv.FormatInt(newest, 10))
		}
		data["prev"] = path + "?" + q.Encode() + "#records"
		q.Del("after")
	}
	if oldest > 0 && (more || backwards) {
		q.Set("page", strconv.Itoa(page+1))
		if q.Has("through") {
			q.Set("before", strconv.FormatInt(oldest, 10))
		}
		data["next"] = path + "?" + q.Encode() + "#records"
	}
}

func logQueryError(err error) bool {
	return errors.Is(err, logquery.ErrInvalidRegex) || errors.Is(err, logquery.ErrRegexTimeout)
}

// Count off the rendering path, with a short budget even on unfiltered logs.
// Both counts use the same upper bound and predicates as their respective list.
func (c console) logCount(w http.ResponseWriter, r *http.Request, _ store.User) {
	q := r.URL.Query()
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	var total int64
	var err error
	switch r.URL.Path {
	case "/audit/count":
		f, e := auditFilters(q)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		if !q.Has("through") {
			f.ThroughID, err = audit.LatestID(ctx, c.store.DB)
		}
		if err == nil {
			total, err = audit.Count(ctx, c.store.DB, f)
		}
	case "/l4-logs/count":
		f, e := l4LogFilters(q)
		if e != nil {
			http.Error(w, e.Error(), http.StatusBadRequest)
			return
		}
		total, err = l4log.Count(ctx, c.store.DB, f)
	case "/access-logs/count":
		f, e := requestFilters(q)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		total, err = accesslog.Count(ctx, c.store.DB, f)
	}
	if logQueryError(err) {
		http.Error(w, err.Error(), 400)
		return
	}
	if ctx.Err() != nil {
		http.Error(w, "统计超时", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, total)
}

type logChoice struct {
	Value, Label, Detail string
	Checked              bool
}

type logPicker struct {
	Name, Label, Summary string
	Choices              []logChoice
}

// Load just display names and identifiers from the control directory. A
// DISTINCT over either log would make a simple page turn depend on log size.
func (c console) logOptions(ctx context.Context, q url.Values, data map[string]any, access bool) error {
	fields := []logPicker{
		{Name: "site_group_id", Label: "网站组"},
		{Name: "site_id", Label: "站点"},
		{Name: "site", Label: "入口域名"},
		{Name: "user_group_id", Label: "用户组"},
		{Name: "username", Label: "用户名"},
	}
	if access {
		fields = append(fields, logPicker{Name: "node_id", Label: "网关节点"})
	}
	choices := map[string][]logChoice{}
	if c.store != nil && c.store.DB != nil {
		query := `SELECT 'site_group_id' AS field,id::text AS value,name AS label,'' AS detail FROM site_groups WHERE deleted_at IS NULL
            UNION ALL SELECT 'site_id',id::text,name,domain FROM sites WHERE deleted_at IS NULL
            UNION ALL SELECT 'site',o.domain,o.domain,s.name FROM site_origins o JOIN sites s ON s.id=o.site_id WHERE o.deleted_at IS NULL AND s.deleted_at IS NULL
            UNION ALL SELECT 'user_group_id',id::text,name,'' FROM user_groups WHERE deleted_at IS NULL
            UNION ALL SELECT 'username',username,username,nickname FROM users WHERE deleted_at IS NULL`
		if access {
			query += " UNION ALL SELECT 'node_id',id::text,name,'' FROM gateway_nodes WHERE deleted_at IS NULL"
		} else {
			query += " UNION ALL SELECT 'app',client_id,name,'' FROM external_apps WHERE deleted_at IS NULL"
		}
		rows, err := c.store.DB.QueryContext(ctx, query+" ORDER BY field,label,value")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var field string
			var choice logChoice
			if err := rows.Scan(&field, &choice.Value, &choice.Label, &choice.Detail); err != nil {
				return err
			}
			choices[field] = append(choices[field], choice)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for i := range fields {
		picker := &fields[i]
		picker.Choices = choices[picker.Name]
		selected := logValues(q, picker.Name)
		missing := make(map[string]bool, len(selected))
		for _, v := range selected {
			missing[v] = true
		}
		var labels []string
		for j := range picker.Choices {
			item := &picker.Choices[j]
			if missing[item.Value] {
				item.Checked = true
				delete(missing, item.Value)
				labels = append(labels, item.Label)
			}
		}
		// Preserve a manually entered historical domain/username or removed
		// object on every submission, including when another filter is invalid.
		for _, v := range selected {
			if missing[v] {
				picker.Choices = append(picker.Choices, logChoice{Value: v, Label: v, Checked: true})
				labels = append(labels, v)
			}
		}
		picker.Summary = strings.Join(labels, "、")
	}
	data["pickers"] = fields[:5]
	if access {
		data["nodes"] = fields[5]
	}
	data["apps"] = choices["app"]
	data["page_sizes"] = logquery.PageSizes
	return nil
}
