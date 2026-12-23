package web

import (
	"strings"
	"testing"
)

func TestMonitorLayout(t *testing.T) {
	h, j := asset(t, "index.html"), asset(t, "app.js")
	for _, bad := range []string{"dcasset-link", "saveDCA", "togOpen", "muteFold", `data-sec="https"`, `data-sec="sources"`} {
		if strings.Contains(h+j, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	if hi := strings.Index(h, `id="hosts"`); hi < 0 || hi > strings.Index(h, `id="alerts"`) {
		t.Error("missing top hosts above alerts")
	}
	for _, v := range []string{`id="sys-webtls" data-sec="system"`, `id="sys-src" data-sec="archive"`, `id="muteTbl"`} {
		if !strings.Contains(h, v) {
			t.Errorf("missing %s", v)
		}
	}
}
