package mcpserver

import "testing"

func TestWPChecksumsRouting(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wp_checksums","arguments":{"user":" example1 ","install":"public_html","plugins":false}}}`)
	if fd.lastPath != "/api/v1/system/wp-checksums" {
		t.Fatalf("wp_checksums routed to %q", fd.lastPath)
	}
	if fd.lastQuery.Get("user") != "example1" || fd.lastQuery.Get("install") != "public_html" || fd.lastQuery.Get("plugins") != "false" {
		t.Errorf("query = %v", fd.lastQuery)
	}
	fd2 := &fakeDispatch{}
	ts2 := newTestServer(t, fd2)
	mcpPost(t, ts2, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wp_checksums","arguments":{"user":"example1"}}}`)
	if fd2.lastQuery.Has("plugins") || fd2.lastQuery.Has("install") {
		t.Errorf("defaults must not be sent: %v", fd2.lastQuery)
	}
}

func TestWPChecksumsRequiresUser(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wp_checksums","arguments":{}}}`)
	if fd.lastPath != "" {
		t.Fatalf("a call without user must not dispatch (got %q)", fd.lastPath)
	}
}
