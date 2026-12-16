package nodelink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestNodeUpgradeAndRestart(t *testing.T) {
	executable := bytes.Repeat([]byte("controller-fixture"), 40_000)
	digest := sha256.Sum256(executable)
	for _, scenario := range []struct {
		name  string
		build Build
		allow bool
		want  string
	}{
		{"legacy", Build{}, false, "disabled"},
		{"disabled", Build{"0.2.0", "linux", "amd64"}, false, "disabled"},
		{"current", Build{"0.10.0", "linux", "amd64"}, true, "current"},
		{"different platform", Build{"0.2.0", "linux", "arm64"}, true, "platform"},
		{"older", Build{"0.2.0", "linux", "amd64"}, true, "available"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			nodes := &testNodes{token: "fixture-token", auth: json.RawMessage("1")}
			hub := NewServer(nodes, nodes.revision, nil)
			if err := hub.ConfigureUpgrade(Build{"0.10.0", "linux", "amd64"}, bytes.NewReader(executable), int64(len(executable))); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			srv := &http.Server{Protocols: protocols, Handler: hub.Handler()}
			go srv.Serve(l)
			t.Cleanup(func() { hub.Stop(); srv.Close() })

			node, err := NewClient("http://"+l.Addr().String(), nodes.token)
			if err != nil {
				t.Fatal(err)
			}
			restarted := make(chan struct{}, 1)
			var install func(context.Context, Upgrade, io.Reader) error
			if scenario.allow {
				install = func(ctx context.Context, offer Upgrade, r io.Reader) error {
					b, err := io.ReadAll(r)
					if err != nil {
						return err
					}
					if offer.SHA256 != hex.EncodeToString(digest[:]) || offer.Size != int64(len(executable)) ||
						offer.Version != "0.10.0" || !bytes.Equal(b, executable) {
						return errors.New("wrong controller executable")
					}
					return nil
				}
			}
			node.ConfigureUpgrade(scenario.build, LocalPermissions{AllowUpgrade: scenario.allow, AllowRestart: true}, install, func() { restarted <- struct{}{} })
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			go node.Run(ctx)
			if err := node.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			for {
				if _, online := hub.LastSeen(1); online {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(5 * time.Millisecond):
				}
			}
			got := hub.UpgradeStatus(1)
			version := scenario.build.Version
			if version == "" {
				version = "0.1.0"
			}
			if got.State != scenario.want || got.Version != version || got.Allowed != scenario.allow {
				t.Fatalf("status: %+v", got)
			}
			if scenario.want == "available" {
				declined := errors.New("audit failed")
				if err := hub.RequestUpgrade(1, func() error { return declined }); !errors.Is(err, declined) {
					t.Fatalf("expected audit error, got %v", err)
				}
				if hub.UpgradeStatus(1).State != "available" {
					t.Fatal("an unaudited update was queued")
				}
				if err := hub.RequestUpgrade(1); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := hub.RequestUpgrade(1); err == nil {
					t.Fatal("an ineligible update was queued")
				}
				if scenario.name == "legacy" {
					if got.CanRestart || hub.RequestRestart(1) == nil {
						t.Fatal("a legacy node should not accept restart")
					}
					return
				}
				if scenario.name != "disabled" {
					return
				}
				if !got.CanRestart {
					t.Fatal("restart should be available independently of upgrades")
				}
				if err := hub.RequestRestart(1); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-restarted:
			}
			got = hub.UpgradeStatus(1)
			if got.CanRestart || (scenario.allow && got.State != "restarting") || (!scenario.allow && !got.Restarting) {
				t.Fatalf("status after restart: %+v", got)
			}
			if hub.RequestRestart(1) == nil {
				t.Fatal("duplicate restart was queued")
			}
		})
	}
}
