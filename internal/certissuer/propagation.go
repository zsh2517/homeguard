package certissuer

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"
)

const propagationInterval = 5 * time.Second

type txtResolver struct {
	servers func(ctx context.Context, zone string) []string
	query   func(ctx context.Context, server, name string) ([]string, bool)
	system  func(ctx context.Context, name string) ([]string, error)
}

type txtGroup struct {
	name    string
	want    []string
	servers func() []string
	log     *slog.Logger
}

// Share discovery between owners in the same zone, but don't pin a transient
// NS lookup failure (and the recursive resolver's cache) for the whole order.
func (r txtResolver) zoneServers(ctx context.Context, zone string) func() []string {
	var mu sync.Mutex
	var servers []string
	var retry time.Time
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		if len(servers) == 0 && !time.Now().Before(retry) {
			servers = r.servers(ctx, zone)
			retry = time.Now().Add(30 * time.Second)
		}
		return servers
	}
}

// acmez presents all pending challenges before calling Wait for each one.
// Check the entire order before it can notify the CA about even the first
// challenge. Previously validated authorizations have no write to wait for.
func (s *dnsSolver) Wait(ctx context.Context, ch acme.Challenge) error {
	if _, ok := s.writes[challengeID(ch)]; !ok {
		return safeError("DNS-01 找不到本次挑战的 TXT 写入记录。")
	}
	if s.propagated {
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	zones := make(map[string]func() []string)
	groups := make(map[string]*txtGroup)
	for _, write := range s.writes {
		rr := write.record.RR()
		name := libdns.AbsoluteName(rr.Name, write.zone)
		if zones[write.zone] == nil {
			zones[write.zone] = s.dns.zoneServers(ctx, write.zone)
		}
		if groups[name] == nil {
			groups[name] = &txtGroup{name: name, servers: zones[write.zone], log: write.log}
		}
		groups[name].want = append(groups[name].want, rr.Data)
	}

	// Limit concurrent lookups, not whole polling loops. A slow name must
	// not prevent the other names from getting their first check.
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, group := range groups {
		wg.Go(func() { s.dns.wait(ctx, group, slots) })
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return explained{describe(err, "propagation_failed"), "DNS-01 等待 TXT 记录传播超时，请检查公网解析与授权区域。"}
	}
	s.propagated = true
	return nil
}

func (r txtResolver) wait(ctx context.Context, group *txtGroup, slots chan struct{}) {
	start := time.Now()
	l := group.log.With("expected_values", len(group.want))
	l.Info("certificate.dns.wait")
	for poll := 1; ; poll++ {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		matched, replies, err := r.check(ctx, group, start)
		<-slots
		source := "authoritative"
		if replies == 0 {
			source = "system"
		}
		result := l.With("source", source, "authoritative_replies", replies, "matched_values", matched, "polls", poll)
		if err == nil && matched == len(group.want) {
			result.Info("certificate.dns.propagated", "elapsed_ms", time.Since(start).Milliseconds())
			return
		}
		last := describe(err, "txt_not_visible")
		if poll == 1 || poll%12 == 0 {
			last.fields(result).Info("certificate.dns.pending")
		}
		select {
		case <-ctx.Done():
			d := describe(ctx.Err(), "propagation_failed")
			d.fields(result).Error("certificate.dns.wait_failed", "last_result", last.reason, "elapsed_ms", time.Since(start).Milliseconds())
			return
		case <-time.After(propagationInterval):
		}
	}
}

func (r txtResolver) check(ctx context.Context, group *txtGroup, start time.Time) (matched, replies int, err error) {
	servers := group.servers()
	answers := make(chan int, len(servers))
	for _, server := range servers {
		go func() {
			values, ok := r.query(ctx, server, group.name)
			if !ok {
				answers <- -1
				return
			}
			answers <- countMatches(values, group.want)
		}()
	}
	// Every responding authority must have all values in one answer.
	// Never combine partial answers across servers or polling rounds.
	matched = len(group.want)
	for range servers {
		if n := <-answers; n >= 0 {
			matched = min(matched, n)
			replies++
		}
	}
	if replies > 0 {
		return matched, replies, nil
	}
	// Some networks only permit the system resolver. Give multi-value
	// writes a moment to settle before populating its recursive cache.
	if delay := propagationInterval - time.Since(start); len(group.want) > 1 && delay > 0 {
		select {
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		case <-time.After(delay):
		}
	}
	values, err := r.system(ctx, group.name)
	return countMatches(values, group.want), 0, err
}

func countMatches(values, want []string) int {
	n := 0
	for _, value := range want {
		if slices.Contains(values, value) {
			n++
		}
	}
	return n
}
