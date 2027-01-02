package wpsweep

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func quiet(t *testing.T) {
	t.Helper()
	old := os.Stdout
	os.Stdout, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	t.Cleanup(func() { os.Stdout = old })
}

// Every `cfm wp` command line answers -h, --help and help with its usage and
// makes no API call (`cfm wp sweep help` must not start one).
func TestCLIHelpWordsMakeNoAPICall(t *testing.T) {
	quiet(t)
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer ts.Close()
	for _, h := range []string{"-h", "--help", "help"} {
		for _, s := range []string{"", "plugins", "plugin", "plugin wp-rocket", "plugin x --below 1", "sites", "sweep", "--json", "sites --account bob"} {
			if err := RunCLI(ts.URL, append(strings.Fields(s), h)); err != nil {
				t.Errorf("%s %s: %v", s, h, err)
			}
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("%d API call(s) on help words", n)
	}
}

func TestCLIAsksTheAPI(t *testing.T) {
	quiet(t)
	var got string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Method + " " + r.URL.String()
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"off"}`))
			return
		}
		_, _ = w.Write([]byte(`{"enabled":true,"swept_at":"2027-01-03T05:10:00Z","findings":[{"severity":"critical","text":"x"}],
			"sites":[{"account":"bob","admins":[{"id":1,"login":"a"}]}],"plugin_sites":[{"account":"bob","version":"","active":null}]}`))
	}))
	defer ts.Close()
	for args, want := range map[string]string{
		"":                           "GET /api/v1/system/wp-sweep?limit=0",
		"plugin wp-rocket --below 3": "GET /api/v1/system/wp-sweep?below=3&limit=0&plugin=wp-rocket",
		"plugins":                    "GET /api/v1/system/wp-sweep?limit=0&plugins=1",
		"sites --account bob":        "GET /api/v1/system/wp-sweep?account=bob&limit=0&sites=1",
	} {
		if err := RunCLI(ts.URL+"/", strings.Fields(args)); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		if got != want {
			t.Errorf("%q asked %s, want %s", args, got, want)
		}
	}
	if err := RunCLI(ts.URL, []string{"sweep"}); err == nil || got != "POST /api/v1/system/wp-sweep/run" {
		t.Errorf("sweep: %v %s", err, got)
	}
	got = ""
	for _, bad := range []string{"bogus", "plugin", "--below 3", "plugins --account bob", "sites plugins", "--account"} {
		if err := RunCLI(ts.URL, strings.Fields(bad)); err == nil || got != "" {
			t.Errorf("%q accepted (%s)", bad, got)
		}
	}
}
