package nft

import (
	"net/netip"
	"slices"
	"testing"

	"cfm/internal/edgealone"
)

// The edge gets the node's own addresses whatever nft makes of them: without them
// its own requests are checked like a visitor's.
func TestWriteSelfSetsTellsTheEdge(t *testing.T) {
	edgealone.Reset()
	t.Cleanup(edgealone.Reset)
	edgealone.SetIgnore(nil)
	fakeNFTBinaryFailing(t, "", "-f -")
	New().writeSelfSets([]string{"192.0.2.20"})
	if own, ok := edgealone.Alone(); !ok || !slices.Contains(own, netip.MustParsePrefix("192.0.2.20/32")) {
		t.Errorf("the edge was told %v %v", own, ok)
	}
}
