package nftlib

import (
	"net/netip"
	"slices"
	"testing"

	"cfm/internal/edgealone"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// The edge gets the node's own addresses whatever the kernel makes of them.
func TestWriteSelfSetsTellsTheEdge(t *testing.T) {
	edgealone.Reset()
	t.Cleanup(edgealone.Reset)
	edgealone.SetIgnore(nil)
	b := nlBackend(t, func(req []netlink.Message) ([]netlink.Message, error) { return nltest.Error(int(unix.EBUSY), req) })
	if b.writeSelfSets([]string{"192.0.2.20"}) {
		t.Error("the kernel refused, and it says otherwise")
	}
	if own, ok := edgealone.Alone(); !ok || !slices.Contains(own, netip.MustParsePrefix("192.0.2.20/32")) {
		t.Errorf("the edge was told %v %v", own, ok)
	}
}
