//go:build linux

package nftlib

import (
	"strings"
	"testing"

	"cfm/internal/proxyipfilter"
)

// The flood / port-scan autoblock skips an address on the ignore list, before it
// reads any set.
func TestAutoBlockSkipsANoBanFeed(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	proxyipfilter.PrepareNoBanFeed("MYNOBAN", []string{"192.0.2.0/24"}, nil).Publish()
	b := &Backend{}
	if skip, why := b.shouldSkipAutoBlock("192.0.2.10"); !skip || !strings.Contains(why, "feed:MYNOBAN") {
		t.Fatalf("skip=%v why=%q", skip, why)
	}
}
