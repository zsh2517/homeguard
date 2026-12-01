package audit

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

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

func TestManagementRevealRequiresWritableAudit(t *testing.T) {
	// A closed pool gives a deterministic database error without a server.
	db, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	h := Manage(db, "console", "password.reveal", func(w http.ResponseWriter, r *http.Request) {
		ManagementActor(r, 1, "owner")
		ManagementTarget(r, 2, 3, "")
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "example-credential")
	})
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest("POST", "/sites/3/passwords/2/reveal", nil))
	if w.Code != 503 || strings.Contains(w.Body.String(), "example-credential") {
		t.Error("a successful credential response escaped before its audit record was written")
	}
}
