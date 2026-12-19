package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
)

func TestCertificateIssuancePageBounds(t *testing.T) {
	for _, arg := range []struct{ id, page, size int }{
		{-1, 1, 10}, {0, 0, 10}, {1, 1, 0}, {0, 1, 101},
	} {
		_, _, err := new(CertificateStore).CertificateIssuances(t.Context(), int64(arg.id), arg.page, arg.size)
		if !errors.Is(err, ErrBadInput) {
			t.Errorf("invalid page accepted: %+v", arg)
		}
	}
}

func TestCertificateIssuanceHistory(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated migrated database without an active controller")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	db, err := sql.Open("pgx", dsn)
	check(err)
	defer db.Close()
	key := []byte("0123456789abcdef0123456789abcdef")
	repo, err := NewCertificateStore(ctx, db, key, true)
	check(err)
	prod, err := NewCertificateStore(ctx, db, key, false)
	check(err)
	var writable bool
	check(db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,'certificate_issuances','INSERT, UPDATE, DELETE, TRUNCATE')
        OR has_any_column_privilege(current_user,'certificate_issuances','INSERT, UPDATE')`).Scan(&writable))
	if writable {
		t.Fatal("runtime role can directly change issuance history")
	}
	request := Certificate{Name: fmt.Sprintf("history-%d", time.Now().UnixNano()), Kind: "wildcard",
		Method: "dns-01", Domains: []string{"*.example.test", "example.test"}}
	id, err := repo.CreateCertificate(ctx, request, nil)
	check(err)
	page := func(number, size int, want int64) []CertificateIssuance {
		t.Helper()
		rows, count, err := repo.CertificateIssuances(ctx, id, number, size)
		check(err)
		if count != want {
			t.Fatalf("expected %d attempts, got %d", want, count)
		}
		return rows
	}
	due := func() {
		t.Helper()
		_, err := db.ExecContext(ctx, "UPDATE certificates SET next_attempt=now()-interval '1 minute' WHERE id=$1", id)
		check(err)
	}
	claim := func(want int64) Certificate {
		t.Helper()
		order, err := repo.ClaimOrder(ctx)
		check(err)
		if order.ID != id || order.Attempt != want {
			t.Fatalf("unexpected attempt %d for certificate %d", order.Attempt, order.ID)
		}
		return order
	}
	page(1, 5, 0) // Enqueuing alone is not an issuance attempt.
	first := claim(1)
	open := page(1, 1, 1)[0]
	if open.Status != "issuing" || open.Reason != "initial" || open.FinishedAt != nil || open.Deleted || open.StartedAt.IsZero() {
		t.Fatalf("bad in-progress snapshot: %+v", open)
	}
	check(repo.FailOrder(ctx, first, "DNS 检查未通过"))
	due()
	chain, private, expiry := mockCertificate(t, request.Domains)
	check(repo.CompleteOrder(ctx, claim(2), chain, private, expiry))
	due()
	check(repo.FailOrder(ctx, claim(3), "验证超时"))
	check(repo.RetryCertificate(ctx, id))
	expired := claim(4)
	due()
	claim(5)
	if err = repo.CompleteOrder(ctx, expired, chain, private, expiry); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("late worker altered the recovered attempt: %v", err)
	}
	due()
	check(repo.RetryCertificate(ctx, id))
	claim(6)
	due()
	check(repo.DeleteCertificate(ctx, id))
	rows := page(1, 10, 6)
	want := []struct{ reason, status string }{
		{"manual", "interrupted"}, {"recovered", "interrupted"}, {"manual", "interrupted"},
		{"renewal", "failed"}, {"retry", "success"}, {"initial", "failed"},
	}
	if len(rows) != len(want) {
		t.Fatal("missing attempts after certificate deletion")
	}
	for n, row := range rows {
		if row.Attempt != int64(len(want)-n) || row.CertificateID != id || !row.Deleted || !row.Staging ||
			row.Name != request.Name || row.Kind != request.Kind || row.Method != request.Method ||
			!slices.Equal(row.Domains, request.Domains) || row.Reason != want[n].reason || row.Status != want[n].status ||
			row.FinishedAt == nil || row.FinishedAt.Before(row.StartedAt) {
			t.Fatalf("bad history snapshot #%d: %+v", n, row)
		}
		if row.Status == "success" {
			if row.LastError != "" || row.NotAfter == nil || !row.NotAfter.Equal(expiry) {
				t.Fatal("missing expiry for successful issuance")
			}
		} else if row.NotAfter != nil || row.LastError == "" {
			t.Fatal("failed attempt inherited an older expiry or lost its summary")
		}
	}
	if rows[3].LastError != "验证超时" || rows[5].LastError != "DNS 检查未通过" ||
		page(2, 2, 6)[0].ID != rows[2].ID || len(page(4, 2, 6)) != 0 {
		t.Fatal("lost original error or incorrect history pagination")
	}

	// A legacy job already running at migration has no reliable start time.
	// Its completion must not invent a historical snapshot or reset attempt.
	var legacy int64
	check(db.QueryRowContext(ctx, `INSERT INTO certificates(name,kind,method,staging,domains,status,attempt,next_attempt)
        VALUES ($1,'fixed','http-01',false,ARRAY['legacy.test'],'issuing',8,now()+interval '1 minute') RETURNING id`, request.Name).Scan(&legacy))
	check(prod.FailOrder(ctx, Certificate{ID: legacy, Attempt: 8}, "旧任务失败"))
	_, count, err := prod.CertificateIssuances(ctx, legacy, 1, 10)
	check(err)
	if count != 0 {
		t.Fatal("invented a record for a pre-migration attempt")
	}
	check(prod.RetryCertificate(ctx, legacy))
	manual, err := prod.ClaimOrder(ctx)
	check(err)
	check(prod.FailOrder(ctx, manual, "公开错误摘要"))
	defer prod.DeleteCertificate(ctx, legacy)
	all, total, err := repo.CertificateIssuances(ctx, 0, 1, 2)
	check(err)
	if total < 7 || len(all) != 2 || all[0].CertificateID != legacy || all[0].Staging || all[0].Attempt != 9 ||
		all[0].Deleted || all[0].Reason != "manual" || all[0].Method != "http-01" || all[1].ID != rows[0].ID {
		t.Fatalf("global history should include both environments, newest first: %+v", all)
	}
}
