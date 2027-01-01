package l4log

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// A connection never waits on a control RPC. Events are queued at the time
// they happen, not retained until the tunnel closes. Keep a single sender
// so even a retry with a lost response preserves per-connection ordering.
type Queue struct {
	mu     sync.RWMutex
	closed bool
	events chan Entry
	done   chan struct{}
	cancel context.CancelFunc
	lost   atomic.Uint64
}

type Sender func(context.Context, []Entry) error

func NewQueue(send Sender) *Queue {
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{events: make(chan Entry, 4096), done: make(chan struct{}), cancel: cancel}
	go q.run(ctx, send)
	return q
}

func (q *Queue) Record(e Entry) {
	e = e.Normalized()
	if e.Validate() != nil {
		q.lost.Add(1)
		return
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if !q.closed {
		select {
		case q.events <- e:
			return
		default:
		}
	}
	q.lost.Add(1)
}

// Close allows a bounded drain before the node disconnects. Late calls from
// a hijacked web connection must never panic or block.
func (q *Queue) Close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.events)
	}
	q.mu.Unlock()
	timer := time.AfterFunc(3*time.Second, q.cancel)
	<-q.done
	timer.Stop()
	q.cancel()
}

func (q *Queue) run(ctx context.Context, send Sender) {
	defer close(q.done)
	warn := func() {
		if n := q.lost.Swap(0); n > 0 {
			log.Printf("four-layer connection logs: %d events lost (invalid, full queue or delivery failure)", n)
		}
	}
	defer warn()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			q.lost.Add(uint64(len(q.events)))
			return
		case <-ticker.C:
			warn()
		case first, ok := <-q.events:
			if !ok {
				return
			}
			batch := make([]Entry, 1, BatchLimit)
			batch[0] = first
			timer := time.NewTimer(8 * time.Millisecond)
		collect:
			for len(batch) < BatchLimit {
				select {
				case next, ok := <-q.events:
					if !ok {
						break collect
					}
					batch = append(batch, next)
				case <-timer.C:
					break collect
				case <-ctx.Done():
					break collect
				}
			}
			timer.Stop()
			if !deliver(ctx, send, batch) {
				q.lost.Add(uint64(len(batch)))
			}
		}
	}
}

func deliver(ctx context.Context, send Sender, batch []Entry) bool {
	// Give a disconnected node a lease interval to renew its session.
	deadline, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	for delay := 100 * time.Millisecond; deadline.Err() == nil; delay = min(delay*2, time.Second) {
		attempt, cancel := context.WithTimeout(deadline, 3*time.Second)
		err := send(attempt, batch)
		cancel()
		if err == nil {
			return true
		}
		select {
		case <-deadline.Done():
			return false
		case <-time.After(delay):
		}
	}
	return false
}
