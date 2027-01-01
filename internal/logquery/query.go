// Package logquery shares filters and pagination across log tables.
package logquery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const DefaultPageSize = 50

var PageSizes = []int{20, DefaultPageSize, 100, 200}

func ValidPageSize(n int) bool { return slices.Contains(PageSizes, n) }

type Selection struct {
	Sites, Usernames                             []string
	SiteIDs, SiteGroupIDs, UserGroupIDs, NodeIDs []int64
}

type Query struct {
	table      string
	predicates []string
	args       []any
	regex      string
	err        error
}

// Add binds a single parameter. The SQL format is always a constant or a
// composition of constants; $%[1]d reuses the parameter in a subquery.
func (q *Query) Add(format string, value any) {
	q.args = append(q.args, value)
	q.predicates = append(q.predicates, fmt.Sprintf(format, len(q.args)))
}

// A simple equality lets PostgreSQL use (column, id DESC) to satisfy
// ORDER BY id directly for a single choice, including legacy filters.
func matchValues[T string | int64](q *Query, column, typ string, values []T, single T) {
	var zero T
	switch {
	case len(values) > 1:
		q.Add(column+" = ANY($%d::"+typ+"[])", values)
	case len(values) == 1:
		q.Add(column+" = $%d", values[0])
	case single != zero:
		q.Add(column+" = $%d", single)
	}
}

func Access(s Selection, site, username string, siteID, nodeID int64) Query {
	q := Query{table: "access_logs"}
	if username != "" || len(s.Usernames) > 0 || len(s.UserGroupIDs) > 0 {
		q.predicates = append(q.predicates, "username <> ''")
	}
	matchValues(&q, "node_id", "bigint", s.NodeIDs, max(nodeID, 0))
	q.selectMembers(s, site, username, max(siteID, 0))
	return q
}

func L4(nodeID int64) Query {
	q := Query{table: "l4_logs"}
	if nodeID > 0 {
		q.Add("node_id=$%d", nodeID)
	}
	return q
}

func Audit(s Selection, site, username string) Query {
	q := Query{table: "audit_events"}
	if len(s.SiteIDs) > 0 || len(s.SiteGroupIDs) > 0 {
		q.predicates = append(q.predicates, "site_id IS NOT NULL")
	}
	q.selectMembers(s, site, username, 0)
	return q
}

func (q *Query) selectMembers(s Selection, site, username string, siteID int64) {
	matchValues(q, "site_domain", "text", s.Sites, site)
	matchValues(q, "username", "text", s.Usernames, username)
	matchValues(q, "site_id", "bigint", s.SiteIDs, siteID)
	if len(s.SiteGroupIDs) > 0 {
		q.Add(`site_id IN (SELECT s.id FROM sites s JOIN site_groups g ON g.id=s.site_group_id
			WHERE g.id=ANY($%d::bigint[]) AND g.deleted_at IS NULL AND s.deleted_at IS NULL)`, s.SiteGroupIDs)
	}
	if len(s.UserGroupIDs) > 0 {
		// Membership is current. Use immutable actor IDs where recorded, so
		// reusing a deleted username cannot reassign that actor's events.
		const members = ` FROM user_group_members m JOIN users u ON u.id=m.user_id
			JOIN user_groups g ON g.id=m.user_group_id
			WHERE g.id=ANY($%[1]d::bigint[]) AND g.deleted_at IS NULL AND u.deleted_at IS NULL)`
		const byName = "username IN (SELECT u.username" + members
		if q.table == "audit_events" {
			q.Add("(actor_id IN (SELECT u.id"+members+" OR (actor_id IS NULL AND "+byName+"))", s.UserGroupIDs)
		} else {
			q.Add(byName, s.UserGroupIDs)
		}
	}
}

func (q Query) statement(columns string) string {
	stmt := "SELECT " + columns + " FROM " + q.table
	if len(q.predicates) != 0 {
		stmt += " WHERE " + strings.Join(q.predicates, " AND ")
	}
	return stmt
}

var (
	ErrInvalidRegex = errors.New("路径正则表达式无效，请检查 PostgreSQL 正则语法。")
	ErrRegexTimeout = errors.New("路径正则查询超时，请缩小查询范围或简化表达式。")
)

// All non-regex modes treat %, _ and backslash literally.
var pathPredicates = map[string]string{
	"contains": "strpos(request_path,$%d)>0",
	"prefix":   "starts_with(request_path,$%d)",
	"suffix":   "right(request_path,char_length($%[1]d))=$%[1]d",
	"exact":    "request_path=$%d",
	"regex":    "request_path ~ $%d",
}

func ValidatePath(mode, path string) error {
	if mode != "" && pathPredicates[mode] == "" {
		return errors.New("路径匹配方式无效。")
	}
	if !utf8.ValidString(path) || strings.ContainsRune(path, 0) {
		return errors.New("请求路径包含无效字符。")
	}
	if mode == "regex" && utf8.RuneCountInString(path) > 512 {
		return errors.New("路径正则表达式最多 512 个字符。")
	}
	return nil
}

func (q *Query) Path(mode, path string) {
	if q.err = ValidatePath(mode, path); q.err != nil || path == "" {
		return
	}
	if mode == "" {
		mode = "contains"
	}
	if mode == "regex" {
		q.regex = path
	}
	q.Add(pathPredicates[mode], path)
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func regexError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "2201B":
			return ErrInvalidRegex
		case "57014":
			return ErrRegexTimeout
		}
	}
	return err
}

func (q Query) run(ctx context.Context, db *sql.DB, stmt string, scan func(*sql.Rows) error) (err error) {
	if q.err != nil {
		return q.err
	}
	var source queryer = db
	if q.regex != "" {
		// Limit server-side work, without changing the pooled connection's
		// settings. Ask PostgreSQL to check its syntax even on an empty table.
		defer func() { err = regexError(err) }()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = '3s'"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "SELECT '' ~ $1", q.regex); err != nil {
			return err
		}
		source = tx
	}
	rows, err := source.QueryContext(ctx, stmt, q.args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (q Query) Count(ctx context.Context, db *sql.DB) (int64, error) {
	var total int64
	err := q.run(ctx, db, q.statement("count(*)"), func(rows *sql.Rows) error { return rows.Scan(&total) })
	return total, err
}

type Page struct {
	Number, Size      int
	BeforeID, AfterID int64
}

// Seek from the last or first visible ID while stepping through a stable
// window. Only old links and direct jumps without a boundary need OFFSET.
func (q *Query) pageSQL(columns string, p Page) string {
	order := " DESC"
	if p.BeforeID > 0 {
		q.Add("id < $%d", p.BeforeID)
	} else if p.AfterID > 0 {
		q.Add("id > $%d", p.AfterID)
		order = " ASC"
	}
	stmt := q.statement(columns) + " ORDER BY id" + order + fmt.Sprintf(" LIMIT %d", p.Size+1)
	if p.Number > 1 && p.BeforeID == 0 && p.AfterID == 0 {
		q.args = append(q.args, int64(p.Number-1)*int64(p.Size))
		stmt += fmt.Sprintf(" OFFSET $%d", len(q.args))
	}
	return stmt
}

// List always returns descending IDs. The extra row indicates another page
// in the direction requested, i.e. newer when AfterID was supplied.
func List[T any](ctx context.Context, db *sql.DB, q Query, columns string, p Page, scan func(*sql.Rows) (T, error)) ([]T, bool, error) {
	if p.Size == 0 {
		p.Size = DefaultPageSize
	}
	if !ValidPageSize(p.Size) || p.AfterID < 0 || p.BeforeID < 0 || (p.AfterID > 0 && p.BeforeID > 0) {
		return nil, false, errors.New("分页参数无效。")
	}
	stmt := q.pageSQL(columns, p)
	var results []T
	var more bool
	err := q.run(ctx, db, stmt, func(rows *sql.Rows) error {
		if len(results) == p.Size {
			more = true
			return nil
		}
		row, err := scan(rows)
		if err != nil {
			return err
		}
		results = append(results, row)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if p.AfterID > 0 {
		slices.Reverse(results)
	}
	return results, more, nil
}
