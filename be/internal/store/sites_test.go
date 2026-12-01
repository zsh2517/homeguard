package store

import "testing"

func TestNormalizeSite(t *testing.T) {
	base := Site{Name: "NAS", PublicURL: "http://NAS.Home.:8080/", UpstreamURL: "https://192.168.1.1/files", InsecureSkipVerify: true}
	site := base
	if err := site.Normalize("gateway.home"); err != nil || site.Domain != "nas.home" || site.PublicURL != "http://nas.home:8080" || site.Policy != "allowlist" {
		t.Fatalf("normalization: %+v, %v", site, err)
	}
	for _, bad := range []string{"https://nas.home", "http://nas.home/files", "http://gateway.home.:8080", "http://user@nas.home", "http://nas.home:99999", "http://invalid..domain", "http://nas.home?x"} {
		t.Run(bad, func(t *testing.T) {
			v := base
			v.PublicURL = bad
			if v.Normalize("gateway.home") == nil {
				t.Fatal("accepted invalid public URL")
			}
		})
	}
	for _, bad := range []string{"file:///etc/hosts", "https://user:pw@nas.home", "http://nas.home", "https://nas.home/file?q=1"} {
		t.Run(bad, func(t *testing.T) {
			v := base
			v.UpstreamURL = bad
			if v.Normalize("gateway.home") == nil {
				t.Fatal("accepted invalid upstream/TLS combination")
			}
		})
	}
}
