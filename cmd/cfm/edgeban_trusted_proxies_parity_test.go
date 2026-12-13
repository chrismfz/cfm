package main

import (
	"reflect"
	"testing"
)

// The first readable file wins, so the order is behaviour: pin the list it
// held as a literal before the edge registry (less Angie and OpenResty, both removed 2026-12-13).
func TestEdgeBanTrustedProxyFilesUnchangedByTheEdgeRegistry(t *testing.T) {
	want := []string{
		"/etc/cfm-edge/trusted_proxies.conf",
		"/usr/share/cfm/configs/trusted_proxies.conf",
	}
	if !reflect.DeepEqual(edgeBanTrustedProxyFiles, want) {
		t.Fatalf("edgeBanTrustedProxyFiles = %v, want %v", edgeBanTrustedProxyFiles, want)
	}
}
