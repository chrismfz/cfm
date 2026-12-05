package webdetector

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestVhostProfileArmOf(t *testing.T) {
	ev := HistoryEvent{TsUnix: 1_800_000_000, Type: "challenge_vhost_arm_outcome", Host: "shop.gr", Reason: "cooled",
		Payload: map[string]interface{}{
			"trigger": "uniqip_on", "off_reason": "cooled", "dur_sec": float64(1500),
			"challenged": float64(320), "challenged_bot": float64(20), "solved": float64(4), "rejects": float64(9),
			"on_ctx": "ua_top=12 contra=- ref_int=3/200 anomaly=oneshot+cc_spread",
			"shadow": map[string]interface{}{"would_lift_humans_sec": float64(300), "humans_aud": "US:31/40", "humans_aud_ok": false, "aud": "US:30/80"},
		}}
	a := vhostProfileArmOf(ev)
	if a.Trigger != "uniqip_on" || a.DurSec != 1500 || a.Challenged != 320 || a.Solved != 4 || a.Rejects != 9 {
		t.Fatalf("numbers: %+v", a)
	}
	if !a.Humans || a.HumansAud != "US:31/40" || a.HumansAudOK || a.Aud != "US:30/80" {
		t.Fatalf("readings: %+v", a)
	}
	if len(a.Tells) != 2 || a.Tells[0] != "oneshot" || a.Tells[1] != "cc_spread" {
		t.Fatalf("tells: %v", a.Tells)
	}
	// An arm from before the badge: no tells; a lost arm.
	b := vhostProfileArmOf(HistoryEvent{TsUnix: 1, Reason: "daemon_restart",
		Payload: map[string]interface{}{"lost": true, "on_ctx": "ua_top=12 contra=-"}})
	if b.Tells != nil || !b.Lost || b.OffReason != "daemon_restart" {
		t.Fatalf("old arm: %+v", b)
	}
}

// The block from real ingests and the history store: measured readings are
// present, unmeasured ones absent (never a fabricated zero), and the host's
// arms are listed newest first.
func TestVhostProfileCrowd(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	e.history = hs

	// Nothing seen yet: not measured, no reading.
	c := e.vhostProfileCrowd("news.example.gr")
	if c.Measured || c.OneshotPct != nil || len(c.Tells) != 0 || len(c.Arms) != 0 {
		t.Fatalf("empty: %+v", c)
	}

	now := float64(time.Now().Unix())
	for i, ref := range []string{"https://news.example.gr/", "https://www.google.com/", ""} {
		e.ingest(LogRec{TS: now + float64(i)*0.01, IP: "10.0.0.1", Host: "news.example.gr", Method: "get",
			URI: "/a" + itoaTest(i), Proto: "http/2.0", UA: "mozilla/5.0 (windows nt 10.0) chrome/131.0", Ref: ref,
			Status: 200, Upstream: true, UpstreamName: "cfm_apache", URT: 0.1, RT: 0.1}, "raw")
	}
	hs.Append(HistoryEvent{TsUnix: time.Now().Add(-2 * time.Hour).Unix(), Type: "challenge_vhost_arm_outcome", Host: "news.example.gr",
		Payload: map[string]interface{}{"trigger": "uniqip_on", "off_reason": "cooled"}})
	hs.Append(HistoryEvent{TsUnix: time.Now().Add(-time.Hour).Unix(), Type: "challenge_vhost_arm_outcome", Host: "news.example.gr",
		Payload: map[string]interface{}{"trigger": "score_on", "off_reason": "cooled"}})
	hs.Append(HistoryEvent{TsUnix: time.Now().Add(-30 * time.Minute).Unix(), Type: "challenge_vhost_arm_outcome", Host: "www.news.example.gr",
		Payload: map[string]interface{}{"trigger": "uniqip_max", "off_reason": "cooled"}})
	hs.Append(HistoryEvent{TsUnix: time.Now().Unix(), Type: "challenge_vhost_arm_outcome", Host: "other.gr",
		Payload: map[string]interface{}{"trigger": "score_on"}})

	c = e.vhostProfileCrowd("news.example.gr")
	if !c.Measured || c.IPs != 1 || c.RefIntPct == nil || *c.RefIntPct != 50 || c.RefIntN != 2 {
		t.Fatalf("measured: %+v", c)
	}
	if c.ASNTopPct != nil || c.CCTopPct != nil {
		t.Fatalf("geo readings without the databases must be absent: %+v", c)
	}
	// This host's arms and its www. twin's, newest first; never another host's.
	if len(c.Arms) != 3 || c.Arms[0].Host != "www.news.example.gr" || c.Arms[1].Trigger != "score_on" {
		t.Fatalf("arms: %+v", c.Arms)
	}
	if vhostTwin("www.a.gr") != "a.gr" || vhostTwin("a.gr") != "www.a.gr" || vhostTwin("192.0.2.1") != "" || vhostTwin("::1") != "" {
		t.Fatal("vhostTwin")
	}
	// The JSON leaves an unmeasured reading out.
	b, _ := json.Marshal(c)
	var m map[string]interface{}
	_ = json.Unmarshal(b, &m)
	if _, ok := m["asn_top_pct"]; ok {
		t.Fatalf("asn_top_pct present while not measured: %s", b)
	}
}
