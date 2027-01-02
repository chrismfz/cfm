package mcpserver

import "testing"

func TestWPSweepRouting(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wp_sweep","arguments":{"plugin":" wp-rocket ","below":"3.24.2","limit":50}}}`)
	if fd.lastPath != "/api/v1/system/wp-sweep" {
		t.Fatalf("wp_sweep routed to %q", fd.lastPath)
	}
	for k, want := range map[string]string{"plugin": "wp-rocket", "below": "3.24.2", "limit": "50", "plugins": ""} {
		if got := fd.lastQuery.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}
