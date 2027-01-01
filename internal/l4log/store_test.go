package l4log

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBatchSourceAndValidation(t *testing.T) {
	now := time.Now()
	first := Entry{
		ConnectionID: uuid.NewString(), Seq: 1, Started: now, At: now, Listener: ":443",
		Event: "connect", Stage: "tls", Result: "unmatched", Peer: "127.0.0.1:1234", Source: "[::ffff:192.0.2.5]:31234",
	}
	last := first
	last.Source = "[fe80::1%eth0]:32100"
	last.Event = "close"
	last.ClosedBy = "client"
	last.Seq = 2
	raw, err := batchJSON([]Entry{first, last})
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		SourceIP     string `json:"source_ip"`
		Source       string `json:"source"`
		ConnectionID string `json:"connection_id"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ConnectionID != first.ConnectionID || rows[0].SourceIP != "192.0.2.5" ||
		rows[1].SourceIP != "fe80::1" || rows[1].Source != last.Source {
		t.Fatalf("incorrect source mapping: %+v", rows)
	}
	for _, batch := range [][]Entry{nil, make([]Entry, BatchLimit+1), {first, {}}} {
		if _, err := batchJSON(batch); err == nil {
			t.Error("accepted malformed batch")
		}
	}
	if err := Append(t.Context(), nil, 0, []Entry{first}); err == nil {
		t.Fatal("accepted missing node ID")
	}
}
