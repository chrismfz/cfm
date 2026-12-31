package webdetector

// cf_worker: the CF-Worker header (the Cloudflare zone whose Worker made the
// request) the edge attaches to an ip_push when WAF rule 337 matched. The
// bridge keeps it only as a hostname, the trigger hook gets it, and the
// history payload stores it. Record-only.

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestSanitizeCFWorker(t *testing.T) {
	cases := map[string]string{
		"":                                 "",
		"  my-worker.example.workers.dev ": "my-worker.example.workers.dev",
		"Shop.Example.GR":                  "shop.example.gr",
		"under_score.example":              "under_score.example",
		`a" peer=1.2.3.4`:                  "",
		"a b":                              "",
		"zone.example\n":                   "zone.example",
		"zone\x00.example":                 "",
		"ζώνη.gr":                          "",
	}
	long := make([]byte, 254)
	for i := range long {
		long[i] = 'a'
	}
	cases[string(long)] = ""
	cases[string(long[:253])] = string(long[:253])
	for in, want := range cases {
		if got := sanitizeCFWorker(in); got != want {
			t.Errorf("sanitizeCFWorker(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWAFPushCarriesCFWorkerToTheHook(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test-cfw.sock", "tok", time.Minute, time.Minute)
	var got string
	called := false
	b.SetTriggerHook(func(_, _, _ string, _ time.Duration, _, _, _ string, _ int, _, _, _, _ string, _ []int, cfw string, _ []string) {
		called, got = true, cfw
	})
	code := postIPPush(t, b, `{"ip":"2a06:98c0:3600::103","action":"logonly","host":"shop.example","uri":"/.git/HEAD","method":"get",`+
		`"reason":"WAF_CF_NOCLIENT:WORKER:CFW","waf_rule_id":337,"ttl_sec":600,"cf_worker":"Evil.Example.Workers.Dev"}`)
	if code != http.StatusOK || !called || got != "evil.example.workers.dev" {
		t.Fatalf("push: code=%d called=%v cf_worker=%q, want 200, true, evil.example.workers.dev", code, called, got)
	}

	// Header bytes that are not a hostname are dropped, never passed on.
	called, got = false, "x"
	code = postIPPush(t, b, `{"ip":"198.51.100.9","action":"logonly","host":"shop.example","uri":"/","method":"get",`+
		`"reason":"WAF_CF_NOCLIENT:NOCLIENT:CFW","waf_rule_id":337,"ttl_sec":600,"cf_worker":"a\" b=c"}`)
	if code != http.StatusOK || !called || got != "" {
		t.Fatalf("bad cf_worker: code=%d called=%v cf_worker=%q, want 200, true, empty", code, called, got)
	}
}

func TestRecordWAFTriggerStoresCFWorker(t *testing.T) {
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.jsonl"), 30, time.Hour, 0)
	if err != nil {
		t.Fatalf("NewHistoryStore: %v", err)
	}
	e := &Engine{history: hs}
	e.RecordWAFTrigger("198.51.100.20", "shop.example", "/.git/HEAD", "get", "block",
		"WAF_SECRET_FILE:GIT", time.Minute, 0, "", "", "", 104, "ua", "", "", "", []int{337}, "zone.example", nil)
	e.RecordWAFTrigger("198.51.100.21", "shop.example", "/", "get", "logonly",
		"WAF_CF_NOCLIENT:NOCLIENT", time.Minute, 0, "", "", "", 337, "ua", "", "", "", nil, "", nil)

	evs, err := hs.QueryEvents("", "", "waf_trigger", 10)
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	var with, without int
	for _, ev := range evs {
		if v, ok := ev.Payload["cf_worker"]; ok {
			if v != "zone.example" {
				t.Fatalf("stored cf_worker = %v, want zone.example", v)
			}
			with++
		} else {
			without++
		}
	}
	if with != 1 || without != 1 {
		t.Fatalf("history rows with/without cf_worker = %d/%d, want 1/1", with, without)
	}
}
