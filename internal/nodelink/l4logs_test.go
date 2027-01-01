package nodelink

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/l4log"
)

func TestReportL4RequiresLiveNodeAndStrictBatch(t *testing.T) {
	d := &testNodes{token: "test", auth: json.RawMessage("1")}
	s := NewServer(d, d.revision, nil)
	defer s.Stop()
	sessionCtx := func(token, proof string) context.Context {
		return metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+token, "node-session", proof))
	}
	ctx := sessionCtx("test", "proof")
	now := time.Now()
	e := l4log.Entry{ConnectionID: "821798a9-96a9-42ba-a88b-17a719f5330b", Seq: 1, At: now, Started: now, Event: "connect", Stage: "tcp", Protocol: "tcp", Result: "unmatched", Reason: "no_match", Listener: ":443", Peer: "127.0.0.1:1222", Source: "127.0.0.1:1222"}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	one := "[" + string(raw) + "]"
	expect := func(ctx context.Context, body string, want codes.Code) {
		t.Helper()
		_, err := s.reportL4(ctx, wrapperspb.Bytes([]byte(body)))
		if status.Code(err) != want {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	expect(ctx, one, codes.PermissionDenied)
	s.active[1] = &session{proof: "proof"}
	expect(ctx, one, codes.Unimplemented)
	var writes int
	var fail error
	s.ConfigureL4Logs(func(_ context.Context, id int64, batch []l4log.Entry) error {
		writes++
		if id != 1 || len(batch) != 1 || batch[0].ConnectionID != e.ConnectionID {
			t.Fatalf("unexpected write %#v via node %d", batch, id)
		}
		return fail
	})
	expect(sessionCtx("wrong", "proof"), one, codes.Unauthenticated)
	expect(sessionCtx("test", "old"), one, codes.PermissionDenied)
	s.active[1].revoked = true
	expect(ctx, one, codes.PermissionDenied)
	s.active[1].revoked = false
	for _, body := range []string{"[]", "null", one + " []", one + "x", strings.Replace(one, "{", `{"node_id":42,`, 1), strings.Replace(one, e.ConnectionID, "bad", 1), "[" + string(raw) + ",{}]", "[" + strings.Repeat(string(raw)+",", l4log.BatchLimit) + string(raw) + "]", strings.Repeat(" ", 3<<20) + one} {
		expect(ctx, body, codes.InvalidArgument)
	}
	if writes != 0 {
		t.Fatal("invalid batch reached storage")
	}
	expect(ctx, one, codes.OK)
	fail = errors.New("unavailable")
	expect(ctx, one, codes.Unavailable)
	if writes != 2 {
		t.Fatal("accepted requests did not reach storage")
	}
}
