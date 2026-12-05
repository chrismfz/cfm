package persistaudit

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// Every `cfm audit` command line answers -h, --help and help with its usage
// and makes no API call.
func TestCLIHelpWordsMakeNoAPICall(t *testing.T) {
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		t.Errorf("API call on a help word: %s %s", r.Method, r.URL)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	old := os.Stdout
	os.Stdout, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	defer func() { os.Stdout = old }()
	for _, h := range []string{"-h", "--help", "help"} {
		for _, s := range [][]string{{}, {"keys"}, {"cron"}, {"changes"}, {"changes", "5"}, {"--json"}, {"--account", "bob"}, {"keys", "--flagged"}} {
			args := append(append([]string{}, s...), h)
			if err := RunCLI(ts.URL, args); err != nil {
				t.Errorf("%s: %v", strings.Join(args, " "), err)
			}
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("%d API call(s) on help words", n)
	}
}

func TestCLIAsksTheAPI(t *testing.T) {
	var got string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.String()
		_, _ = w.Write([]byte(`{"enabled":true,"scanned_at":"2026-12-04T10:00:00Z","baseline_at":"2026-12-04T09:00:00Z",
			"changes":[{"at":"2026-12-04T10:00:00Z","action":"added","subject":"ssh_key","account":"bob","key_type":"ssh-ed25519","fingerprint":"SHA256:x","flags":["known_bad_comment"]}]}`))
	}))
	defer ts.Close()
	old := os.Stdout
	os.Stdout, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	defer func() { os.Stdout = old }()
	for args, want := range map[string]string{
		"":                        "changes=20",
		"changes 7 --account bob": "account=bob&changes=7",
		"keys --flagged":          "changes=0",
	} {
		if err := RunCLI(ts.URL, strings.Fields(args)); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		if !strings.HasSuffix(got, "?"+want) {
			t.Errorf("%q asked %s, want ?%s", args, got, want)
		}
	}
	for _, bad := range [][]string{{"bogus"}, {"--account"}, {"changes", "0"}} {
		if err := RunCLI(ts.URL, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
