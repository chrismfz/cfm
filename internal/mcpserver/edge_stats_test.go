package mcpserver

import "testing"

func TestEdgeStatsRouting(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edge_stats","arguments":{"window":"6h"}}}`)
	if fd.lastPath != "/api/v1/system/edge-stats" || fd.lastQuery.Get("window") != "6h" || fd.lastQuery.Get("points") != "12" {
		t.Errorf("edge_stats routed to %q with %v", fd.lastPath, fd.lastQuery)
	}
}
