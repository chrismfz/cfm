package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func TestNativeFlowFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	is := func(more string) string {
		return `{"native":{"flow":{"static":true,"refused":1,"would_refuse":0,"writes":0,"front":true,"passed":3,"bans":5,"went_on":4,"ua":1,"fp":2,"left":0,"same":9` + more + `}}}`
	}
	for _, x := range []struct {
		name, engine, stats, sev, text, not string
		askErr                              error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{}}`, sev: "ok", text: "does not have cfm_flow front"},
		{name: "not in the config", stats: `{"native":{"flow":{"static":true}}}`, sev: "ok", text: "does not have cfm_flow front"},
		{name: "good", stats: is(`,"differ":0,"front_failed":0,"failed":7`), sev: "ok", text: "first steps of 15 requests (to the site 3, refused by a ban 5, by a user agent's rule 1, by a fingerprint's 2, on to the later steps 4), cfm.lua did with the same result as cfm-edge's for 9"},
		{name: "a difference", stats: is(`,"differ":2,"front_failed":1`), sev: "warn", text: "something else than cfm.lua with 2 requests"},
		{name: "a failure", stats: is(`,"differ":0,"front_failed":1`), sev: "warn", text: "failed on 1 requests"},
		{name: "the middle", stats: is(`,"middle":true,"middle_same":9000,"middle_fact":4`), sev: "ok", text: "9000 had the same end and 4 not"},
		{name: "the middle differs", stats: is(`,"middle":true,"middle_same":4000,"middle_differ":3,"middle_fact":1,"middle_short":2,"middle_at":1799999000`), sev: "warn", text: "sent 6 requests elsewhere than cfm.lua did (another end 3, another fact 1, another question 2)"},
		{name: "one end in ten million", stats: is(`,"middle":true,"middle_same":10000000,"middle_differ":1,"middle_at":1799999000`), sev: "warn", text: "sent 1 requests elsewhere"},
		{name: "another end yesterday", stats: is(`,"middle":true,"middle_same":4000,"middle_differ":3,"middle_at":1799900000`), sev: "ok", text: "4000 had the same end and 3 not"},
		{name: "another fact too often", stats: is(`,"middle":true,"middle_same":4000,"middle_fact":5`), sev: "warn", text: "sent 5 requests elsewhere"},
		{name: "all the way", stats: is(`,"middle":true,"get_site":7,"get_page":3,"get_challenge":2,"get_refused":1,"left_body":4,"left_hit":3,"left_pages":5,"left_waf_settings":6`), sev: "ok",
			text: "it had 10 itself (to the site 7, of them by the page cache 3, to the challenge 2, refused 1), and left cfm.lua those with a body (4), a hit of the WAF (3) or a site with kept pages (5)"},
		{name: "all the way, failed", stats: is(`,"middle":true,"get_site":7,"get_failed":2,"get_failed_refused":1,"get_failed_at":1799999000`), sev: "warn", text: "failed on 2 requests of its own, which passed, but for 1 that were already to be refused"},
		{name: "all the way, failed yesterday", stats: is(`,"middle":true,"get_site":7,"get_failed":2,"get_failed_at":1799900000`), sev: "ok", text: "it had 7 itself"},
		{name: "all the way, without the lists", stats: is(`,"middle":true,"get_site":10000000,"left_lists":150,"lacked":150,"lacked_at":1799999900`), sev: "warn", text: "left 150 requests to cfm.lua because it does not have what it needs (switches 0, lists 150,"},
		{name: "all the way, too many questions", stats: is(`,"middle":true,"get_site":1000,"left_busy":150,"lacked":150,"lacked_at":1799999900`), sev: "warn", text: "too many challenges waiting for this daemon to hear of them (150)"},
		{name: "all the way, no policies", stats: is(`,"middle":true,"left_policies":1500`), sev: "ok", text: "and 1500 while FP_POLICY is 0"},
		{name: "all the way, without them at the start", stats: is(`,"middle":true,"get_site":100000,"left_lists":150,"lacked":150,"lacked_at":1799990000`), sev: "ok", text: "it had 100000 itself"},
		{name: "hits", stats: is(`,"middle":true,"hit_done":9,"hit_told":4,"hit_quiet":5,"hit_untold":3,"hit_untold_at":1799999900,"hit_same":130000,"hit_differ":1,"hit_differ_at":1799990000`), sev: "ok",
			text: "it did 9 hits of the WAF itself (told this daemon of 4, and not of 5 whose client it had heard of lately); of cfm.lua's hits it would have told and done the same with 130000, and something else with 1"},
		{name: "a hit that differs", stats: is(`,"middle":true,"hit_same":130000,"hit_differ":1,"hit_differ_at":1799999000`), sev: "warn", text: "something else than cfm.lua with 1 hits"},
		{name: "hits that nobody heard of", stats: is(`,"middle":true,"hit_done":90,"hit_untold":11,"hit_untold_at":1799999000`), sev: "warn", text: "could not tell this daemon of 11 hits"},
		{name: "bodies", stats: is(`,"middle":true,"body_read":9,"body_kept":4,"body_back":2,"body_same":130000,"body_differ":1,"body_differ_at":1799990000,"scan_asked":100,"scan_found":1,"scan_none":11,"scan_none_at":1799990000`), sev: "ok",
			text: "it read 9 bodies itself, kept 4 forms for after the challenge and had 2 of them back; the visitors of 100 uploads waited for ClamAV (1 refused, 11 passed without an answer); of cfm.lua's requests with a body it would have read and asked the same for 130000, and something else for 1"},
		{name: "a body that differs", stats: is(`,"middle":true,"body_same":130000,"body_differ":1,"body_differ_at":1799999000`), sev: "warn", text: "something else than cfm.lua for 1 requests with a body"},
		{name: "scans without an answer", stats: is(`,"middle":true,"scan_asked":100,"scan_none":11,"scan_none_at":1799999000`), sev: "warn", text: "11 of 100 uploads whose visitor waited"},
		{name: "a form lost", stats: is(`,"middle":true,"body_lost":1,"gone_wrong_at":1799999000`), sev: "warn", text: "1 challenged forms could not be kept: their visitors had to fill them in again; since", not: "worker_connections"},
		{name: "a form passed unread", stats: is(`,"middle":true,"back_unread":2,"gone_wrong_at":1799999000`), sev: "warn", text: "2 forms came back from their challenge and passed without all that the WAF has to say of them; since", not: "worker_connections"},
		{name: "requests without the daemon's word", stats: is(`,"middle":true,"unasked":3,"gone_wrong_at":1799999000`), sev: "warn", text: "3 requests passed without this daemon's word, for nginx had no connection or no memory to ask for it; since", not: "whole"},
		{name: "a form lost yesterday", stats: is(`,"middle":true,"body_lost":1,"gone_wrong_at":1799900000`), sev: "ok", text: "15 requests"},
		{name: "a few scans without an answer", stats: is(`,"middle":true,"scan_asked":1000,"scan_none":11,"scan_none_at":1799999000`), sev: "ok", text: "15 requests"},
		{name: "a list it does not have", stats: is(`,"differ":0,"none":4,"none_at":1799999000`), sev: "warn", text: "was asked 4 times about bans"},
		{name: "one it did not have yesterday", stats: is(`,"differ":0,"none":4,"none_at":1799900000`), sev: "ok", text: "15 requests"},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.askErr
		}
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeFlowFinding(context.Background(), x.engine, now, &severityTracker{})
		all, _ := json.Marshal(f)
		if x.not != "" && strings.Contains(string(all), x.not) {
			t.Errorf("%s: %s has %q", x.name, all, x.not)
		}
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
