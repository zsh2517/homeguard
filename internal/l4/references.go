package l4

func (c Config) NeedsWebTLS() bool {
	for _, l := range c.Listeners {
		if l.Disabled {
			continue
		}
		for _, r := range l.TLS {
			if r.Action == "homeguard-https" && !r.Disabled {
				return true
			}
		}
	}
	return false
}

// StoredReferences enumerates the references of an already validated document,
// including temporarily disabled paths. Never use this to authorize delivery.
func (c Config) StoredReferences() References {
	refs := References{Features: map[string]bool{}, Certificates: map[Reference]bool{}}
	target := func(t *Target) {
		if t == nil {
			return
		}
		if t.ClientCert != "" {
			_ = refs.cert(t.ClientCert, "client", false)
		}
		if t.Trust != "" {
			_ = refs.cert(t.Trust, "trust", false)
		}
	}
	var rules func([]Rule)
	rules = func(rs []Rule) {
		for _, r := range rs {
			if r.Feature != "" {
				refs.Features[r.Feature] = true
			}
			if r.Certificate != "" {
				_ = refs.cert(r.Certificate, "server", false)
			}
			target(r.Target)
			target(r.Unknown)
			target(r.Empty)
			rules(r.Inner)
		}
	}
	for _, l := range c.Listeners {
		target(l.Direct)
		target(l.Unknown)
		target(l.Empty)
		rules(l.Rules)
		rules(l.TLS)
	}
	return refs
}
