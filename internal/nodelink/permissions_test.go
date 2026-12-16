package nodelink

import (
	"context"
	"io"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"
)

func TestLocalCommandPermissions(t *testing.T) {
	build := Build{"0.5.0", "linux", "amd64"}
	offer := Upgrade{Build: Build{"0.6.0", "linux", "amd64"}, ID: "fixture", Size: 1, SHA256: strings.Repeat("0", 64)}
	for _, tc := range []struct {
		name              string
		local             LocalPermissions
		secure, available bool
		issue             string
	}{
		{"all off", LocalPermissions{}, true, false, "local_disabled"},
		{"restart only", LocalPermissions{AllowRestart: true}, true, false, "local_disabled"},
		{"upgrade only", LocalPermissions{AllowUpgrade: true}, true, true, ""},
		{"insecure", LocalPermissions{AllowUpgrade: true, AllowRestart: true}, false, false, "transport"},
		{"installer", LocalPermissions{AllowUpgrade: true, UpgradeIssue: "permissions"}, true, false, "permissions"},
		{"enabled", LocalPermissions{AllowUpgrade: true, AllowRestart: true}, true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := Client{upgradeTransport: tc.secure}
			// Having a callback does not authorize the controller to invoke it.
			node.ConfigureUpgrade(build, tc.local, func(context.Context, Upgrade, io.Reader) error { return nil }, func() {})
			m, _ := metadata.FromOutgoingContext(node.upgradeMetadata(t.Context()))
			remote := connectedBuild(metadata.NewIncomingContext(t.Context(), m))
			if !remote.report.Valid() || remote.report.Legacy || remote.report.UpgradeIssue != tc.issue ||
				remote.report.AllowUpgrade != tc.local.AllowUpgrade || remote.allowed != tc.available ||
				remote.canRestart != tc.local.AllowRestart || node.allowsRestart() != tc.local.AllowRestart ||
				node.acceptUpgrade(offer) != tc.available {
				t.Fatalf("gateway and controller disagree about permissions: %+v", remote)
			}
		})
	}
}

func TestUpgradeMetadataCompatibility(t *testing.T) {
	m := metadata.Pairs("homeguard-version", "0.2.0", "homeguard-goos", "linux", "homeguard-goarch", "amd64",
		"homeguard-allow-upgrade", "true", "homeguard-allow-restart", "true")
	read := func() nodeBuild { return connectedBuild(metadata.NewIncomingContext(t.Context(), m)) }
	if b := read(); !b.report.Legacy || !b.allowed || !b.canRestart {
		t.Fatalf("lost legacy capability: %+v", b)
	}
	m.Set("homeguard-allow-upgrade", "false")
	if b := read(); b.allowed || b.report.UpgradeIssue != "legacy_disabled" {
		t.Fatalf("inferred legacy setting: %+v", b)
	}
	m.Set("homeguard-upgrade-configured", "true")
	m.Set("homeguard-upgrade-issue", "raw log /private/path")
	if b := read(); b.allowed || b.report.UpgradeIssue != "installer" || !b.report.Valid() {
		t.Fatalf("untrusted error retained: %+v", b)
	}
	m.Set("homeguard-allow-upgrade", "true")
	m.Set("homeguard-upgrade-configured", "false")
	if b := read(); b.allowed || b.report.UpgradeIssue != "local_disabled" {
		t.Fatalf("contradictory report granted capability: %+v", b)
	}
	m.Set("homeguard-upgrade-configured", "true")
	m.Set("homeguard-upgrade-issue", "readonly")
	if b := read(); b.allowed || b.report.UpgradeIssue != "readonly" {
		t.Fatalf("ignored restriction: %+v", b)
	}
}
