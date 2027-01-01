package l4log

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestQueueReportsOpenConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sent []Entry
		q := NewQueue(func(_ context.Context, batch []Entry) error {
			sent = append(sent, batch...)
			return nil
		})
		defer q.Close()
		q.Record(Entry{})
		e := testEntry()
		e.SNI, e.OfferedALPN = "bad\x00name", []string{"h2"}
		q.Record(e)
		e.OfferedALPN[0] = "changed"

		// The connection is still open and has no subsequent events.
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		if len(sent) != 1 || sent[0].Event != "connect" || sent[0].SNI != "bad?name" ||
			len(sent[0].OfferedALPN) != 1 || sent[0].OfferedALPN[0] != "h2" || q.lost.Load() != 1 {
			t.Fatalf("unexpected delivery %+v, lost %d", sent, q.lost.Load())
		}
	})
}

func TestQueueRetriesBeforeLaterEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts [][]Entry
		firstAttempt := make(chan struct{})
		q := NewQueue(func(_ context.Context, batch []Entry) error {
			attempts = append(attempts, batch)
			if len(attempts) == 1 {
				close(firstAttempt)
				return errors.New("lost acknowledgement")
			}
			return nil
		})
		open := testEntry()
		open.Stage, open.Result, open.Reason = "tcp", "empty", "timeout"
		q.Record(open)
		select {
		case <-firstAttempt:
		case <-time.After(20 * time.Millisecond):
			q.Close()
			t.Fatal("expected one attempt before later events")
		}
		fallback := open
		fallback.Seq, fallback.Event = 2, "fallback"
		end := fallback
		end.Seq, end.Event, end.Result, end.ClosedBy = 3, "close", "closed", "upstream"
		q.Record(fallback)
		q.Record(end)
		q.Close()

		want := [][]Entry{{open}, {open}, {fallback, end}}
		if !reflect.DeepEqual(attempts, want) {
			t.Fatalf("unexpected retry order: %+v", attempts)
		}
	})
}

func TestQueueSaturationDoesNotBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var delivered, largest int
		q := NewQueue(func(ctx context.Context, batch []Entry) error {
			select {
			case <-release:
				delivered += len(batch)
				largest = max(largest, len(batch))
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})

		e := testEntry()
		q.Record(e)
		time.Sleep(20 * time.Millisecond)
		synctest.Wait() // One event is now held by the blocked sender.
		start := time.Now()
		for i := 0; i <= cap(q.events); i++ {
			q.Record(e)
		}
		if elapsed := time.Since(start); elapsed != 0 || q.lost.Load() != 1 {
			t.Errorf("saturated Record waited %v or lost %d events", elapsed, q.lost.Load())
		}
		close(release)
		q.Close()
		if delivered != cap(q.events)+1 || largest > BatchLimit {
			t.Fatalf("delivered %d, largest batch %d", delivered, largest)
		}
	})
}

func TestQueueDeliveryExpiresAndResumes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var delivered, failures int
		q := NewQueue(func(ctx context.Context, batch []Entry) error {
			if batch[0].Seq == 1 {
				failures++
				<-ctx.Done()
				return ctx.Err()
			}
			delivered += len(batch)
			return nil
		})
		defer q.Close()
		e := testEntry()
		q.Record(e)
		time.Sleep(20 * time.Millisecond)
		e.Seq, e.Event = 2, "detected"
		q.Record(e)
		time.Sleep(16 * time.Second)
		synctest.Wait()
		if failures < 2 || delivered != 1 || q.lost.Load() != 1 {
			t.Fatalf("failures %d, delivered %d, lost %d", failures, delivered, q.lost.Load())
		}
	})
}

func TestQueueConcurrentClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewQueue(func(ctx context.Context, _ []Entry) error {
			<-ctx.Done()
			return ctx.Err()
		})
		e := testEntry()
		q.Record(e)
		time.Sleep(20 * time.Millisecond)

		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				<-start
				for range 64 {
					q.Record(e)
				}
			})
			wg.Go(func() {
				<-start
				q.Close()
			})
		}
		before := time.Now()
		close(start)
		wg.Wait()
		if elapsed := time.Since(before); elapsed > 3*time.Second {
			t.Errorf("shutdown failed to cancel blocked sender after %v", elapsed)
		}
		lost := q.lost.Load()
		q.Record(e)
		q.Close()
		if q.lost.Load() != lost+1 {
			t.Fatal("late event not counted as lost")
		}
	})
}
