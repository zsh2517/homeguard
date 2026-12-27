package logquery

import (
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPathModes(t *testing.T) {
	const path = `/照片/%2F_\'quoted`
	for mode, predicate := range map[string]string{
		"": "strpos(request_path,$2)>0", "contains": "strpos(request_path,$2)>0",
		"prefix": "starts_with(request_path,$2)", "suffix": "right(request_path,char_length($2))=$2",
		"exact": "request_path=$2", "regex": "request_path ~ $2",
	} {
		q := Audit(Selection{}, "example.test", "")
		q.Path(mode, path)
		stmt := q.statement("id")
		if q.err != nil || !strings.HasSuffix(stmt, predicate) || strings.Contains(stmt, path) ||
			len(q.args) != 2 || q.args[1] != path || (q.regex != "") != (mode == "regex") {
			t.Errorf("unexpected %q path match: %+v", mode, q)
		}
	}
	if ValidatePath("regex", strings.Repeat("字", 512)) != nil {
		t.Error("regex limit should count characters")
	}
	for _, tc := range []struct{ mode, path string }{
		{"unknown", ""}, {"regex", strings.Repeat("字", 513)}, {"prefix", "\x00"}, {"", "\xff"},
	} {
		q := Access(Selection{}, "", "", 0, 0)
		q.Path(tc.mode, tc.path)
		if _, err := q.Count(t.Context(), nil); err == nil {
			t.Errorf("invalid path reached the database: %q", tc)
		}
	}
	if !errors.Is(regexError(&pgconn.PgError{Code: "2201B"}), ErrInvalidRegex) ||
		!errors.Is(regexError(&pgconn.PgError{Code: "57014"}), ErrRegexTimeout) ||
		!errors.Is(regexError(sql.ErrConnDone), sql.ErrConnDone) {
		t.Fatal("incorrect regex error translation")
	}
}

func TestSelectionAndGroups(t *testing.T) {
	s := Selection{
		Sites: []string{"one.test", "two.test"}, Usernames: []string{"one", "two"},
		SiteIDs: []int64{4, 5}, NodeIDs: []int64{1, 2}, SiteGroupIDs: []int64{6, 7}, UserGroupIDs: []int64{8, 9},
	}
	access := Access(s, "old.test", "old", 3, 10)
	audit := Audit(s, "old.test", "old")
	if !reflect.DeepEqual(access.args, []any{s.NodeIDs, s.Sites, s.Usernames, s.SiteIDs, s.SiteGroupIDs, s.UserGroupIDs}) ||
		!reflect.DeepEqual(audit.args, access.args[1:]) {
		t.Fatalf("multi-selection should replace single values: %v, %v", access.args, audit.args)
	}
	for _, q := range []Query{access, audit} {
		stmt := q.statement("count(*)")
		for _, part := range []string{"site_domain = ANY(", "username = ANY(", "site_id = ANY(",
			"site_id IN (SELECT s.id", "username IN (SELECT u.username", "g.deleted_at IS NULL AND s.deleted_at IS NULL",
			"g.deleted_at IS NULL AND u.deleted_at IS NULL"} {
			if !strings.Contains(stmt, part) {
				t.Errorf("missing %q in %s", part, stmt)
			}
		}
	}
	if stmt := access.statement("id"); strings.Contains(stmt, "actor_id") || !strings.Contains(stmt, "username <> ''") {
		t.Errorf("unexpected access filter: %s", stmt)
	}
	if stmt := audit.statement("id"); strings.Contains(stmt, "node_id") || !strings.Contains(stmt, "actor_id IN (SELECT u.id") ||
		!strings.Contains(stmt, "actor_id IS NULL AND username IN") || strings.Count(stmt, "$5::bigint[]") != 2 {
		t.Errorf("unexpected audit filter: %s", stmt)
	}
	legacy := Access(Selection{}, "one.test", "one", 4, 1)
	if !reflect.DeepEqual(legacy.args, []any{int64(1), "one.test", "one", int64(4)}) {
		t.Fatalf("single-value filters lost: %v", legacy.args)
	}
	single := Access(Selection{NodeIDs: s.NodeIDs[:1], Sites: s.Sites[:1], Usernames: s.Usernames[:1], SiteIDs: s.SiteIDs[:1]}, "", "", 0, 0)
	if !reflect.DeepEqual(legacy, single) || strings.Contains(single.statement("id"), "ANY(") {
		t.Errorf("single-choice filters should use equality: %+v", single)
	}
}

func TestPageBoundaries(t *testing.T) {
	for _, tc := range []struct {
		page Page
		want string
		arg  int64
	}{
		{Page{Number: 500, Size: 100, BeforeID: 41}, "id < $2 ORDER BY id DESC LIMIT 101", 41},
		{Page{Number: 498, Size: 20, AfterID: 61}, "id > $2 ORDER BY id ASC LIMIT 21", 61},
		{Page{Number: 5, Size: 200}, "ORDER BY id DESC LIMIT 201 OFFSET $2", 800},
	} {
		q := Audit(Selection{}, "", "")
		q.Add("id <= $%d", int64(10000))
		stmt := q.pageSQL("id", tc.page)
		if !strings.HasSuffix(stmt, tc.want) || !strings.Contains(stmt, "id <= $1") ||
			len(q.args) != 2 || q.args[1] != tc.arg {
			t.Errorf("unexpected page query: %s %v", stmt, q.args)
		}
	}
	for _, page := range []Page{{Size: -1}, {Size: 201}, {BeforeID: 7, AfterID: 9}, {AfterID: -1}} {
		if _, _, err := List(t.Context(), nil, Query{}, "id", page, func(*sql.Rows) (int, error) { return 0, nil }); err == nil {
			t.Errorf("accepted invalid pagination %+v", page)
		}
	}
}
