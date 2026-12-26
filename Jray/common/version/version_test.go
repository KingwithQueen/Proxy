package version_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/version"
	"github.com/xtls/xray-core/core"
)

func TestJrayAndUpstreamVersions(t *testing.T) {
	if got := version.JrayString(); got != "1.0.0" {
		t.Fatalf("version.JrayString() = %q, want 1.0.0", got)
	}
	if got := version.UpstreamString(); got != "26.12.22" {
		t.Fatalf("version.UpstreamString() = %q, want 26.12.22", got)
	}
	if got := core.JrayVersion(); got != "1.0.0" {
		t.Fatalf("core.JrayVersion() = %q, want 1.0.0", got)
	}
	if got := core.UpstreamVersion(); got != "26.12.22" {
		t.Fatalf("core.UpstreamVersion() = %q, want 26.12.22", got)
	}

	stmt := core.VersionStatement()
	if len(stmt) == 0 {
		t.Fatal("core.VersionStatement() returned empty slice")
	}
	if !strings.HasPrefix(stmt[0], "Jray 1.0.0 (based on Xray 26.12.22)") {
		t.Fatalf("unexpected VersionStatement[0]: %q", stmt[0])
	}
}
