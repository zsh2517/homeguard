package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"homelab-gateway/internal/l4"
)

func TestL4NodePublication(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	reject := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrBadInput) {
			t.Fatalf("expected rejection, got %v", err)
		}
	}
	db, err := sql.Open("pgx", dsn)
	check(err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	repo, err := NewCertificateStore(ctx, db, []byte("0123456789abcdef0123456789abcdef"), true)
	check(err)
	s := &Store{DB: db, Certificates: repo}
	tag := fmt.Sprintf("l4-%d", time.Now().UnixNano())
	root, err := repo.PKIIssue(ctx, PKIRequest{Name: tag + "-ca", Kind: "ca", CommonName: tag, Days: 8})
	check(err)
	defer func() { check(repo.DeleteCertificate(ctx, root)) }()
	domain := tag + ".example.org"
	leaf, err := repo.PKIIssue(ctx, PKIRequest{Name: tag + "-tls", Kind: "server", CommonName: domain, Hosts: []string{domain}, Days: 3, CAID: root})
	check(err)
	defer func() { check(repo.DeleteCertificate(ctx, leaf)) }()
	client, err := repo.PKIIssue(ctx, PKIRequest{Name: tag + "-client", Kind: "client", CommonName: tag, Days: 3, CAID: root})
	check(err)
	defer func() { check(repo.DeleteCertificate(ctx, client)) }()
	node, token, err := s.CreateNode(ctx, tag)
	check(err)
	defer func() { check(s.DeleteNode(ctx, node.ID)) }()
	hash := sha256.Sum256([]byte(token))
	policy := l4.Policy{HTTP: "127.0.0.1:80", AllowedPorts: "8080-8081", MoreHTTP: true, Secure: true}
	base := policy.Defaults()
	reject(s.SaveL4(ctx, node.ID, 0, base))
	report := func(p l4.Policy) {
		check(s.ReportNodeConfig(ctx, node.ID, NodeReport{Version: "0.13.0", OS: "linux", Arch: "amd64", L4: &p}, hash))
	}
	report(policy)
	read := func() L4Node {
		all, e := s.L4Nodes(ctx)
		check(e)
		for _, n := range all {
			if n.ID == node.ID {
				return n
			}
		}
		t.Fatal("node absent")
		return L4Node{}
	}
	n := read()
	if len(n.Config.Listeners) != 1 || n.Config.Listeners[0].Rules[0].Action != "homeguard-http" || n.Policy != policy {
		t.Fatal("startup report missing")
	}
	fs, v, err := s.L4Features(ctx)
	check(err)
	updated := append(fs, l4.Feature{ID: tag, Name: "Test", Kind: "hex", Value: "deadbeef"})
	check(s.SaveL4Features(ctx, v, updated))
	reject(s.SaveL4Features(ctx, v, fs))
	dst := &l4.Target{Address: "[::1]:9080", TLS: true, Trust: strconv.FormatInt(root, 10), ClientCert: strconv.FormatInt(client, 10)}
	cfg := policy.Defaults()
	cfg.Listeners[0].Rules = append([]l4.Rule{{Action: "forward", Feature: tag, Target: &l4.Target{Address: "localhost:7070"}}}, cfg.Listeners[0].Rules...)
	cfg.Listeners = append(cfg.Listeners, l4.Listener{Kind: "extra", Address: "127.0.0.1:8080", TLS: []l4.Rule{{Action: "terminate", Certificate: strconv.FormatInt(leaf, 10), SNI: domain, Target: dst}}})
	check(s.SaveL4(ctx, node.ID, 0, cfg))
	reject(s.SaveL4(ctx, node.ID, 0, base))
	reject(s.SaveL4Features(ctx, v+1, fs))
	reject(repo.DeleteCertificate(ctx, leaf))
	check(s.AckL4(ctx, node.ID, 1, "", [32]byte{}))
	if n = read(); n.Revision != 1 || n.Applied == 1 {
		t.Fatalf("unexpected saved revision %+v", n)
	}
	check(s.AckL4(ctx, node.ID, 1, "address conflict", hash))
	if n = read(); n.Applied != -1 || n.Issue == "" {
		t.Fatal("lost rejection")
	}
	check(s.AckL4(ctx, node.ID, 1, "", hash))
	if n = read(); n.Applied != 1 || n.Issue != "" {
		t.Fatal("not applied")
	}
	snapshot := func(p l4.Policy) *L4Snapshot {
		snap, e := s.NodeL4(ctx, node.ID, p)
		check(e)
		return snap
	}
	plan := snapshot(policy)
	if plan.Issue != "" || len(plan.Materials) != 3 || len(plan.Features) != 1 || plan.Config.Listeners[0].Rules[0].Feature != tag {
		t.Fatalf("incorrect delivery %q", plan.Issue)
	}
	for _, m := range plan.Materials {
		if (m.ID == root) != (len(m.Key) == 0) {
			t.Fatal("wrong certificate key scope")
		}
		clear(m.Key)
	}
	other, err := s.NodeL4(ctx, SelfNodeID, policy)
	check(err)
	if len(other.Materials) != 0 {
		t.Fatal("node leaked material")
	}
	locked := policy
	locked.AllowedPorts = ""
	locked.MoreHTTP = false
	report(locked)
	if reduced := snapshot(locked); reduced.Issue == "" || len(reduced.Materials) != 0 || len(reduced.Config.Listeners) != 1 || len(reduced.Config.Listeners[0].Rules) != 1 {
		t.Fatal("local authority not enforced")
	}
	reject(s.SaveL4(ctx, node.ID, 1, cfg))
	check(s.SaveL4(ctx, node.ID, 1, locked.Defaults()))
	if n = read(); len(n.Paused) != 2 || len(n.Config.Listeners) != 1 {
		t.Fatal("missing suspended listener references")
	}
	report(policy)
	if n = read(); len(n.Config.Listeners) != 2 || n.Config.Listeners[0].Rules[0].Feature != tag {
		t.Fatal("lost temporarily paused settings")
	}
	report(locked)
	check(s.SaveL4WithOptions(ctx, node.ID, 2, locked.Defaults(), true))
	if n = read(); len(n.Paused) != 0 {
		t.Fatal("discard failed")
	}
	report(policy)
	if n = read(); len(n.Config.Listeners) != 1 || len(n.Config.Listeners[0].Rules) != 1 {
		t.Fatal("discarded settings revived")
	}
	check(s.SaveL4Features(ctx, v+1, fs))
	if len(snapshot(policy).Materials) > 0 {
		t.Fatal("unreferenced keys sent")
	}
}
