package store

import (
	"context"
	"time"
)

type DNSProvider struct {
	ID         int64
	Name, Kind string // cloudflare, alidns, tencentcloud, dynadot
	AccessKey  string `json:"-"` // empty when listed for Dynadot (bearer) and Cloudflare (unused)
	Secret     string `json:"-"` // empty when listed
}

type DNSZone struct {
	ID, ProviderID int64
	Domain         string
}

type Certificate struct {
	ID                 int64
	Name, Kind, Method string // fixed/wildcard, dns-01/http-01
	Domains            []string
	NodeIDs            []int64
	Status, LastError  string // pending, issuing, ready, failed
	NotAfter           *time.Time
	Staging            bool
	PublicOnly         bool  // imported for inspection, never usable as an identity
	Attempt            int64 `json:"-"` // fencing token for the worker's current lease
}

type SiteHTTPS struct {
	SiteID, CertificateID int64
	ForceHTTPS            bool
	PendingCertificateID  int64 // on write, require this pending switch if nonzero
	PendingForceHTTPS     bool
}

type NodeCertificate struct {
	ID         int64
	Hosts      []string
	Chain, Key []byte
}

type CertificateRepository interface {
	IsStaging() bool
	Providers(context.Context) ([]DNSProvider, error)
	SaveProvider(context.Context, DNSProvider) (int64, error)
	DeleteProvider(context.Context, int64) error
	Zones(context.Context) ([]DNSZone, error)
	SaveZone(context.Context, DNSZone) (int64, error)
	DeleteZone(context.Context, int64) error
	ResolveDNS(context.Context, string) (DNSZone, DNSProvider, error)
	Certificates(context.Context) ([]Certificate, error)
	// CreateCertificate optionally schedules a site switch on successful issuance.
	CreateCertificate(context.Context, Certificate, *SiteHTTPS) (int64, error)
	SetCertificateNodes(context.Context, int64, []int64) error
	RetryCertificate(context.Context, int64) error
	DeleteCertificate(context.Context, int64) error
	BindSite(context.Context, SiteHTTPS) error
	SiteBindings(context.Context) ([]SiteHTTPS, error)
	NodeCertificates(context.Context, int64) ([]NodeCertificate, error)
	ForcedSites(context.Context, int64) ([]int64, error)
	// Worker methods. AccountKey accepts a PKCS8 DER candidate, returning the saved key.
	AccountKey(context.Context, []byte) ([]byte, error)
	ClaimOrder(context.Context) (Certificate, error) // sql.ErrNoRows if idle
	CompleteOrder(ctx context.Context, order Certificate, chainPEM, keyPEM []byte, expires time.Time) error
	FailOrder(ctx context.Context, order Certificate, safeMessage string) error
}
