package audit

import "testing"

func TestFingerprintScope(t *testing.T) {
	key := []byte("test-key")
	event := Event{Kind: "site_password", SiteID: 1, Attempt: "fixture"}
	tag := fingerprint(key, event)
	if len(tag) != 64 || fingerprint(key, event) != tag {
		t.Fatal("inconsistent audit fingerprint")
	}
	for _, changed := range []Event{{Kind: event.Kind, SiteID: 2, Attempt: event.Attempt}, {Kind: "account_login", Username: "admin", Attempt: event.Attempt}, {Kind: event.Kind, SiteID: event.SiteID, Attempt: "other"}} {
		if fingerprint(key, changed) == tag {
			t.Fatal("fingerprint must be scoped to the same credential context and input")
		}
	}
}
