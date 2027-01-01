package edgenative

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchLive(t *testing.T) {
	SetToken("tok")
	code, native := 200, "1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cfm-admin/edge-stats" || r.URL.RawQuery != "doing" || r.Header.Get("X-CFM-Token") != "tok" {
			t.Errorf("asked %s", r.URL)
		}
		if native != "" {
			w.Header().Set("X-CFM-Native", native)
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"v":1,"now":5,"since":2,"conn":{"active":3,"accepted":9},"tls":{"counted":true,"idle":4},
			"tls_clients":[{"ip":"203.0.113.9","idle":4}],"workers":[{"pid":7,"conn":3,"conn_max":512}],"doing":[{"ip":"203.0.113.9","path":"/a","state":"origin"}],
			"flow":{"static":true,"passed":5,"went_on":10,"get_site":4,"get_challenge":1,"left":2,"left_body":3,"left_form":0,"front":true},"ask":{"asked":8},"zones":[]}`))
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	l, err := FetchLive(context.Background(), port, true)
	if err != nil || l.Conn.Active != 3 || l.TLS.Idle != 4 || len(l.Doing) != 1 || l.Workers[0].ConnMax != 512 || l.Ask.Asked != 8 {
		t.Fatalf("%+v %v", l, err)
	}
	if n, lua := l.Flow.Share(); n != 10 || lua != 7 {
		t.Errorf("share %d %d", n, lua)
	}
	if why := l.Flow.LuaWhy(); len(why) != 1 || why["body"] != 3 {
		t.Errorf("why %v", why)
	}
	code = 403
	if _, err := FetchLive(context.Background(), port, true); err == nil || errors.Is(err, ErrNoLive) {
		t.Errorf("403: %v", err)
	}
	native = ""
	if _, err := FetchLive(context.Background(), port, true); !errors.Is(err, ErrNoLive) {
		t.Errorf("an older config: %v", err)
	}
}
