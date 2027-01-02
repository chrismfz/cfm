package webdetector

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"cfm/internal/unblock"
)

// An unblock reaches both memories of the edge, whatever becomes of either, and says what went wrong.
func TestPurgeSharedAsksBoth(t *testing.T) {
	const (
		own  = `{"ip":"192.0.2.1","deleted":{"wafpush":1}}`
		live = `{"v":1,"conn":{"active":1},"workers":[],"zones":[]}` // an older cfm-edge's answer there
		dict = `{"ip":"192.0.2.1","deleted":{"decision_cache":2,"wafpush":0,"panel":0,"ok_touch":0},"scanned":9}`
	)
	hit := unblock.WAFFinding{Plane: "wafpush", Detail: "a WAF hit lately"}
	kept := unblock.WAFFinding{Plane: "decision_cache", Detail: "2 keys"}
	type reply struct {
		code   int
		native bool
		body   string
	}
	for _, x := range []struct {
		name      string
		edge, lua reply
		want      []unblock.WAFFinding
		errs      []string
	}{
		{"both", reply{200, true, own}, reply{200, false, dict}, []unblock.WAFFinding{kept, hit}, nil},
		{"an older cfm-edge, told by the Lua", reply{200, true, live}, reply{200, false, `{"deleted":{"wafpush":1}}`}, []unblock.WAFFinding{hit}, nil},
		{"an older config", reply{302, false, ""}, reply{200, false, dict}, []unblock.WAFFinding{kept}, nil},
		{"cfm-edge refuses", reply{403, true, "no"}, reply{200, false, dict}, []unblock.WAFFinding{kept}, []string{"edge-stats http 403"}},
		{"the Lua does not run", reply{200, true, own}, reply{500, false, "x"}, []unblock.WAFFinding{hit}, []string{"purge-ip http 500"}},
		{"neither", reply{503, true, ""}, reply{403, false, ""}, []unblock.WAFFinding{}, []string{"edge-stats http 503", "purge-ip http 403"}},
	} {
		var asked []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = append(asked, strings.Join([]string{r.Method, r.URL.Path, r.Header.Get("X-CFM-Token"), r.Header.Get("X-CFM-Purge-IP")}, " "))
			a := x.lua
			if r.URL.Path == "/cfm-admin/edge-stats" {
				a = x.edge
			}
			if a.native {
				w.Header().Set("X-CFM-Native", "1")
			}
			if a.code == 302 {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(a.code)
			_, _ = w.Write([]byte(a.body))
		}))
		u, _ := url.Parse(srv.URL)
		t.Setenv("HTTP_PORT", u.Port())
		b := &NginxBridge{}
		b.cfg.Token = "tok"
		got, err := b.purgeShared("192.0.2.1")
		srv.Close()
		if !reflect.DeepEqual(got, x.want) {
			t.Errorf("%s: %+v, want %+v", x.name, got, x.want)
		}
		if (err == nil) != (len(x.errs) == 0) {
			t.Errorf("%s: %v", x.name, err)
		}
		for _, e := range x.errs {
			if err == nil || !strings.Contains(err.Error(), e) {
				t.Errorf("%s: %v, want %q", x.name, err, e)
			}
		}
		if want := []string{"POST /cfm-admin/edge-stats tok 192.0.2.1", "POST /cfm-admin/purge-ip tok 192.0.2.1"}; !reflect.DeepEqual(asked, want) {
			t.Errorf("%s: asked %q", x.name, asked)
		}
	}
	if _, err := (&NginxBridge{}).purgeShared("no address"); err == nil {
		t.Error("no address")
	}
}
