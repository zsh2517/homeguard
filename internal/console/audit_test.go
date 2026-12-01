package console

import (
	"net/url"
	"testing"
	"time"
)

func TestAuditFilterTimeAndSource(t *testing.T) {
	filters, err := auditFilters(url.Values{"from": {"2026-12-01T08:00"}, "until": {"2026-12-01T08:00"}, "ip": {"192.168.1.0/24"}, "site": {" APP.TEST "}, "page": {"2"}})
	if err != nil || filters.Site != "app.test" || filters.Page != 2 || filters.From.UTC().Hour() != 0 || filters.Until.Sub(filters.From) != time.Minute {
		t.Fatalf("unexpected filters: %+v, %v", filters, err)
	}
	for _, q := range []url.Values{{"page": {"0"}}, {"ip": {"office"}}, {"from": {"invalid"}}, {"from": {"2026-12-02T08:00"}, "until": {"2026-12-01T08:00"}}} {
		if _, err := auditFilters(q); err == nil {
			t.Errorf("accepted invalid filters: %v", q)
		}
	}
}
