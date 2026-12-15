package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/clientip"
)

type Event struct {
	SessionRef                               string
	Kind, Result, Method                     string
	SiteID, PasswordID                       int64
	ActorID, TargetID                        int64
	TargetName                               string
	Site, Username, Reason                   string
	RequestMethod, RequestPath, RequestQuery string
	// Attempt is transient and is never inserted into the database or application log.
	Attempt string
}

func fingerprint(key []byte, event Event) string {
	h := hmac.New(sha256.New, key)
	for _, s := range []string{event.Kind, strconv.FormatInt(event.SiteID, 10), event.Username, event.Attempt} {
		h.Write([]byte(strconv.Itoa(len(s)) + ":"))
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func Write(db *sql.DB, r *http.Request, e Event) {
	// Finish an audit event even if the browser closes the request.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := record(ctx, db, clientip.FromRequest(r), e); err != nil {
		log.Printf("audit write failed (event %s, database error %T)", e.Kind, err)
	}
}

func record(ctx context.Context, db *sql.DB, remote netip.Addr, e Event) error {
	var tag any
	e.Username = strings.ToValidUTF8(strings.ReplaceAll(e.Username, "\x00", ""), "?")
	if runes := []rune(e.Username); len(runes) > 128 {
		e.Username = string(runes[:128])
	}
	if e.Result == "failure" && e.Attempt != "" {
		var key []byte
		if err := db.QueryRowContext(ctx, "SELECT secret FROM audit_fingerprint_key WHERE singleton").Scan(&key); err != nil {
			return err
		}
		tag = fingerprint(key, e)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO audit_events(kind,result,method,site_id,site_domain,username,source_ip,reason,attempt_tag,password_id,request_method,request_path,request_query,actor_id,target_id,target_name,session_ref)
        VALUES($1,$2,$3,NULLIF($4::bigint,0),$5,$6,$7,$8,$9,NULLIF($10::bigint,0),$11,$12,$13,NULLIF($14::bigint,0),NULLIF($15::bigint,0),$16,NULLIF($17,''))`, e.Kind, e.Result, e.Method, e.SiteID, e.Site, e.Username, sourceIP(remote), e.Reason, tag, e.PasswordID, e.RequestMethod, e.RequestPath, strings.ToValidUTF8(e.RequestQuery, "�"), e.ActorID, e.TargetID, e.TargetName, e.SessionRef)
	return err
}

func sourceIP(addr netip.Addr) any {
	if addr.IsValid() {
		return addr.String()
	}
	return nil
}
