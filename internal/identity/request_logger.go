package identity

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"homelab-gateway/internal/accesslog"
)

type logOrigin struct {
	siteID int64
	host   string
}

type completedRequest struct {
	logOrigin
	entry accesslog.Entry
}

// RequestLogger keeps log delivery off the proxy's request path. A slow
// controller cannot grow the queue without bound or stall visitor traffic.
// Entries are grouped by origin for assignment and policy checks on receipt.
func (a *NodeAdmission) RequestLogger(ctx context.Context) func(int64, string, accesslog.Entry) {
	queue := make(chan completedRequest, 1024)
	var dropped atomic.Uint64
	go func() {
		warnings := time.NewTicker(time.Minute)
		defer warnings.Stop()
		failed := 0
		report := func() {
			if overflow := dropped.Swap(0); overflow != 0 || failed != 0 {
				log.Printf("gateway request log losses: %d queue overflow, %d delivery failed", overflow, failed)
				failed = 0
			}
		}
		defer report()
		for {
			select {
			case <-ctx.Done():
				return
			case <-warnings.C:
				report()
			case first := <-queue:
				batches := map[logOrigin][]accesslog.Entry{first.logOrigin: {first.entry}}
				window := time.After(10 * time.Millisecond)
			collect:
				for range accesslog.BatchLimit - 1 {
					select {
					case <-ctx.Done():
						return
					case <-window:
						break collect
					case r := <-queue:
						batches[r.logOrigin] = append(batches[r.logOrigin], r.entry)
					}
				}
				for key, entries := range batches {
					failed += a.sendRequests(ctx, key, entries)
				}
			}
		}
	}()
	return func(siteID int64, host string, e accesslog.Entry) {
		if len(host) > maxLogHost {
			return
		}
		select {
		case queue <- completedRequest{logOrigin{siteID, host}, e}:
		default:
			dropped.Add(1)
		}
	}
}

// Return the number of undelivered entries. Count failures without logging
// request data or letting repeated transport errors flood process logs.
func (a *NodeAdmission) sendRequests(ctx context.Context, key logOrigin, entries []accesslog.Entry) int {
	msg := nodeRequest{Action: "request_log", SiteID: key.siteID, Host: key.host, Requests: entries}
	data, err := json.Marshal(msg)
	if err == nil && len(data) > maxNodeRequest && len(entries) > 1 {
		mid := len(entries) / 2
		return a.sendRequests(ctx, key, entries[:mid]) + a.sendRequests(ctx, key, entries[mid:])
	}
	if err == nil && len(data) <= maxNodeRequest {
		callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		var res []byte
		res, err = a.link.Call(callCtx, data)
		var reply nodeReply
		if err == nil && json.Unmarshal(res, &reply) == nil && reply.Status == http.StatusNoContent {
			return 0
		}
	}
	return len(entries)
}
