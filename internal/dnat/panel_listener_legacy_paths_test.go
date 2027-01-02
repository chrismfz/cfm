package dnat

import (
	"os"
	"strings"
	"testing"
)

func TestPanelListenerTemplate_DoesNotUseLegacyLuaPaths(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	s := string(b)
	for _, legacy := range []string{"/etc/angie/lua/", "/usr/local/openresty/nginx/lua/"} {
		if strings.Contains(s, legacy) {
			t.Fatalf("template contains legacy Lua path %q", legacy)
		}
	}
	// cfm-edge decides; of CFM's Lua there are the way back from a challenge that did not come, and the transfers'
	if strings.Contains(s, "access_by_lua") || strings.Contains(s, "cfm_panel.lua") {
		t.Fatalf("template has Lua in the way of a request")
	}
	// the certificates are cfm-edge's own (cfm_certs_shadow, http level)
	if strings.Contains(s, "ssl_certificate_by_lua") || strings.Contains(s, "sslcollector") {
		t.Fatalf("template has a Lua certificate callback")
	}
}
