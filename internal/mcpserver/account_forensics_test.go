package mcpserver

import "testing"

func TestAccountForensicsRouting(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"account_forensics","arguments":{"user":" example1 ","days":30}}}`)
	if fd.lastPath != "/api/v1/system/account-forensics" {
		t.Fatalf("account_forensics routed to %q", fd.lastPath)
	}
	if got := fd.lastQuery.Get("user"); got != "example1" {
		t.Errorf("user = %q, want example1", got)
	}
	if got := fd.lastQuery.Get("days"); got != "30" {
		t.Errorf("days = %q, want 30", got)
	}
}

func TestAccountForensicsRequiresUser(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"account_forensics","arguments":{}}}`)
	if fd.lastPath != "" {
		t.Fatalf("a call without user must not dispatch (got %q)", fd.lastPath)
	}
}
