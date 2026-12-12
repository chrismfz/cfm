package mailqueue

import "testing"

func TestBuildEximReport_Bounces(t *testing.T) {
	bp := ` 2d  3.1K 1xbAAA-0000000AAAA-0001 <>
          root@h-server.shop

 5h  2.0K 1xbBBB-0000000BBBB-0002 <>
          x@bboyz.com

22h  3.2K 1xbCCC-0000000CCCC-0003 <> *** frozen ***
          y@bboyz.com

10m  1.0K 1xbDDD-0000000DDDD-0004 <>
          z@qcqfzx.com

 3h  4.0K 1xbEEE-0000000EEEE-0005 <shop@vol2.gr>
          a@gmail.com
`
	r := BuildEximReport(bp, 5, 1, 10)
	b := r.Bounces
	if b.Total != 4 || b.Frozen != 1 || b.Stuck != 2 {
		t.Fatalf("bounces: %+v", b)
	}
	if len(b.TopDomains) == 0 || b.TopDomains[0].Domain != "bboyz.com" || b.TopDomains[0].Count != 2 {
		t.Fatalf("top domains: %+v", b.TopDomains)
	}
}
