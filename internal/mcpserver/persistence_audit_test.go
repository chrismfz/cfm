package mcpserver

import "testing"

func TestPersistenceAuditRouting(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"persistence_audit","arguments":{"account":" bob ","flagged":true,"changes_only":true,"changes":50}}}`)
	if fd.lastPath != "/api/v1/audit/persistence" {
		t.Fatalf("persistence_audit routed to %q", fd.lastPath)
	}
	for k, want := range map[string]string{"account": "bob", "flagged": "1", "inventory": "0", "changes": "50"} {
		if got := fd.lastQuery.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	fd2 := &fakeDispatch{}
	ts2 := newTestServer(t, fd2)
	mcpPost(t, ts2, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"persistence_audit","arguments":{}}}`)
	if fd2.lastPath != "/api/v1/audit/persistence" || len(fd2.lastQuery) != 0 {
		t.Fatalf("no arguments: %q %v", fd2.lastPath, fd2.lastQuery)
	}
}
