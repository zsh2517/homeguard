package certissuer

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"homelab-gateway/internal/store"
)

func presentChallenges(t *testing.T, domains ...string) (*dnsSolver, []acme.Challenge) {
	t.Helper()
	s := &dnsSolver{issuer: newIssuer(&testStore{}, nil), writes: map[string]dnsWrite{}}
	provider := &mockDNS{values: map[string][]string{}}
	s.provider = func(store.DNSProvider) dnsRecords { return provider }
	var challenges []acme.Challenge
	for i, domain := range domains {
		ch := acme.Challenge{Identifier: acme.Identifier{Type: "dns", Value: domain}, KeyAuthorization: "token." + strconv.Itoa(i)}
		if err := s.Present(t.Context(), ch); err != nil {
			t.Fatal(err)
		}
		challenges = append(challenges, ch)
	}
	return s, challenges
}

func TestPropagationRequiresCompleteAuthoritativeAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		buf := captureDiagnostics(t)
		// ACME presents the same identifier for the apex and its wildcard.
		s, ch := presentChallenges(t, "example.org", "example.org")
		a, b := ch[0].DNS01KeyAuthorization(), ch[1].DNS01KeyAuthorization()
		var first, second atomic.Int32
		s.dns = txtResolver{
			servers: func(context.Context, string) []string { return []string{"one", "two"} },
			query: func(_ context.Context, server, name string) ([]string, bool) {
				if name != "_acme-challenge.example.org." {
					t.Errorf("unexpected owner %q", name)
				}
				if server == "one" && first.Add(1) == 1 {
					return []string{a, "unrelated"}, true
				}
				if server == "two" {
					switch second.Add(1) {
					case 1:
						return []string{b}, true
					case 2:
						return []string{a}, true
					}
				}
				return []string{b, "unrelated", a}, true
			},
			system: func(context.Context, string) ([]string, error) {
				t.Error("must not query the recursive resolver when authorities answer")
				return []string{a}, nil
			},
		}
		start := time.Now()
		for _, c := range ch {
			if err := s.Wait(t.Context(), c); err != nil {
				t.Fatal(err)
			}
		}
		if first.Load() != 3 || second.Load() != 3 || time.Since(start) != 2*propagationInterval {
			t.Fatal("must wait for both servers, then reuse the successful check")
		}
		pending := event(t, buf, "certificate.dns.pending")
		ready := event(t, buf, "certificate.dns.propagated")
		if pending["source"] != "authoritative" || pending["matched_values"] != float64(1) ||
			pending["expected_values"] != float64(2) || ready["matched_values"] != float64(2) {
			t.Fatal("missing grouped propagation diagnostics")
		}
		checkRedacted(t, buf.String(), a, b, "unrelated", ch[0].KeyAuthorization, ch[1].KeyAuthorization)
	})
}

func TestPropagationChecksOwnersConcurrently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, ch := presentChallenges(t, "example.org", "web.example.org")
		var discoveries atomic.Int32
		started := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
		s.dns = txtResolver{
			servers: func(_ context.Context, zone string) []string {
				discoveries.Add(1)
				return []string{zone}
			},
			query: func(ctx context.Context, server, name string) ([]string, bool) {
				if server != "example.org." {
					t.Error("incorrect zone")
				}
				i := 0
				if name == "_acme-challenge.web.example.org." {
					i = 1
				}
				close(started[i])
				select {
				case <-started[1-i]:
				case <-ctx.Done():
					t.Error("the other owner was blocked")
				}
				return []string{ch[i].DNS01KeyAuthorization()}, true
			},
		}
		if err := s.Wait(t.Context(), ch[0]); err != nil || discoveries.Load() != 1 {
			t.Fatal("expected concurrent owner checks sharing NS discovery", err)
		}
	})
}

func TestPropagationSystemFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		buf := captureDiagnostics(t)
		s, ch := presentChallenges(t, "example.org", "example.org")
		a, b := ch[0].DNS01KeyAuthorization(), ch[1].DNS01KeyAuthorization()
		start := time.Now()
		calls := 0
		s.dns = txtResolver{
			servers: func(context.Context, string) []string { return []string{"blocked"} },
			query:   func(context.Context, string, string) ([]string, bool) { return nil, false },
			system: func(context.Context, string) ([]string, error) {
				calls++
				if time.Since(start) < propagationInterval {
					t.Error("queried recursive cache immediately after multi-value write")
				}
				if calls == 1 {
					return []string{a}, nil
				}
				return []string{a, b}, nil
			},
		}
		if err := s.Wait(t.Context(), ch[0]); err != nil || calls != 2 {
			t.Fatal("fallback must also wait for the entire set", err)
		}
		if event(t, buf, "certificate.dns.propagated")["source"] != "system" {
			t.Fatal("fallback was not visible in diagnostics")
		}
	})
}

func TestPropagationRecoversFromStaleSystemCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		buf := captureDiagnostics(t)
		s, ch := presentChallenges(t, "example.org", "example.org")
		a, b := ch[0].DNS01KeyAuthorization(), ch[1].DNS01KeyAuthorization()
		start := time.Now()
		discoveries := 0
		s.dns = txtResolver{
			servers: func(context.Context, string) []string {
				discoveries++
				if discoveries == 1 {
					return nil
				}
				return []string{"ns"}
			},
			query:  func(context.Context, string, string) ([]string, bool) { return []string{a, b}, true },
			system: func(context.Context, string) ([]string, error) { return []string{a}, nil },
		}
		if err := s.Wait(t.Context(), ch[0]); err != nil || discoveries != 2 || time.Since(start) != 30*time.Second {
			t.Fatal("authority discovery should recover without flushing the recursive resolver", err)
		}
		if event(t, buf, "certificate.dns.pending")["source"] != "system" ||
			event(t, buf, "certificate.dns.propagated")["source"] != "authoritative" {
			t.Fatal("expected a switch from recursive to authoritative DNS")
		}
	})
}

func TestPropagationDeadlineAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, ch := presentChallenges(t, "example.org", "example.org", "web.example.org")
		s.dns = txtResolver{
			servers: func(context.Context, string) []string { return []string{"ns"} },
			query:   func(context.Context, string, string) ([]string, bool) { return nil, true },
			system: func(context.Context, string) ([]string, error) {
				t.Error("authoritative negative answer must not trigger fallback")
				return nil, nil
			},
		}
		start := time.Now()
		err := s.Wait(t.Context(), ch[0])
		if err == nil || describe(err, "").reason != "timeout" || time.Since(start) != 12*time.Minute {
			t.Fatal("expected one propagation deadline for all owners", err)
		}
		for _, c := range ch {
			if err := s.CleanUp(t.Context(), c); err != nil {
				t.Fatal(err)
			}
		}
		if len(s.writes) != 0 || s.propagated || strings.Contains(publicError(err), ch[0].DNS01KeyAuthorization()) {
			t.Fatal("unexpected state after timeout")
		}
	})
}
