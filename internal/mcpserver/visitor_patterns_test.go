package mcpserver

import (
	"reflect"
	"testing"
)

func TestVisitorPatternsRouting(t *testing.T) {
	fd := &fakeDispatch{}
	ts := newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"visitor_patterns","arguments":{"by":"JA4, asn","where":["host=a.gr","ua=x, y"],"minutes":90,"top":5,"sort":"people"}}}`)
	if fd.lastPath != "/api/v1/system/visitors" {
		t.Fatalf("routed to %q", fd.lastPath)
	}
	q := fd.lastQuery
	if q.Get("by") != "ja4,asn" || !reflect.DeepEqual(q["where"], []string{"host=a.gr", "ua=x, y"}) || q.Get("minutes") != "90" || q.Get("top") != "5" || q.Get("sort") != "people" {
		t.Errorf("query = %v", q)
	}

	fd = &fakeDispatch{}
	ts = newTestServer(t, fd)
	mcpPost(t, ts, testAdminToken, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"visitor_patterns","arguments":{}}}`)
	if fd.lastPath != "" {
		t.Fatalf("a call without by must not dispatch (got %q)", fd.lastPath)
	}
}
