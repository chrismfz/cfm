package apiserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
	"cfm/internal/webdetector"
)

func TestWAFSettingsFinding(t *testing.T) {
	oAsk, oPorts, oOwn, oFile, oOld, oStart := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthWAFSettings, edgeHealthNodeFile, edgeHealthOldWAFConfig, edgeHealthDaemonStart
	t.Cleanup(func() {
		edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthWAFSettings, edgeHealthNodeFile, edgeHealthOldWAFConfig, edgeHealthDaemonStart = oAsk, oPorts, oOwn, oFile, oOld, oStart
	})
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	type own = []webdetector.WAFSetting
	for _, x := range []struct {
		name, engine, stats, sev, text string
		own                            own
		refused                        []webdetector.WAFSettingRefused
		unknown                        bool
		age                            int64
		askErr                         error
		old, behind, young             bool
		fileErr                        error
		seq                            string
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no configuration", unknown: true, sev: "ok", text: "no [webdetector]"},
		{name: "nothing of its own, as the edge's Lua writes it", stats: `{"enabled":true,"own":0,"refused":{}}`, sev: "ok", text: "as it ships"},
		{name: "nothing of its own, an older edge", stats: `null`, sev: "ok", text: "as it ships"},
		{name: "its own", own: own{{Name: "402", Value: "logonly"}, {Name: "xmlrpc_jetpack_nets", Value: ","}}, stats: `{"enabled":true,"own":2,"refused":[]}`, sev: "ok", text: "RULE_402 = logonly, XMLRPC_JETPACK_NETS = "},
		{name: "its own, an older edge", own: own{{Name: "402", Value: "logonly"}}, stats: `null`, sev: "warn", text: "does not go by"},
		{name: "off", own: own{{Name: "enabled", Value: "0"}}, stats: `{"enabled":false,"own":1,"refused":[]}`, sev: "warn", text: "the WAF is OFF"},
		{name: "off, and a line that is none", own: own{{Name: "enabled", Value: "0"}}, refused: []webdetector.WAFSettingRefused{{Key: "RULE_X", Why: "no"}}, stats: `{"enabled":false,"own":1,"refused":[]}`, sev: "warn", text: "the WAF is OFF"},
		{name: "a line that is none", refused: []webdetector.WAFSettingRefused{{Key: "RULE_X", Why: "no"}}, stats: `{"enabled":true,"own":0,"refused":[]}`, sev: "warn", text: "1 lines of [waf] in detectors.conf change nothing: RULE_X (no)"},
		{name: "one the edge does not know", own: own{{Name: "402", Value: "logonly"}}, stats: `{"enabled":true,"own":0,"refused":["402"]}`, sev: "warn", text: "does not know some"},
		{name: "not there yet", own: own{{Name: "402", Value: "block"}}, stats: `{"enabled":true,"own":1,"refused":[]}`, seq: "1", age: 5, sev: "ok", text: "RULE_402"},
		{name: "not there: as many, and another value", own: own{{Name: "402", Value: "block"}}, stats: `{"enabled":true,"own":1,"refused":[]}`, seq: "1", age: 60, sev: "warn", text: "last file"},
		{name: "not written", behind: true, stats: `{"enabled":true,"own":0,"refused":[]}`, sev: "warn", text: "could not hand"},
		{name: "not written, a daemon that just started", young: true, behind: true, stats: `{"enabled":true,"own":0,"refused":[]}`, sev: "ok", text: "as it ships"},
		{name: "no file", fileErr: errors.New("gone"), stats: `{"enabled":true,"own":0,"refused":[]}`, sev: "warn", text: "could not hand"},
		{name: "a file from a clock that was ahead", seq: "1", age: -4000, stats: `{"enabled":true,"own":0,"refused":[]}`, sev: "warn", text: "last file"},
		{name: "off, an older edge, where it runs", own: own{{Name: "enabled", Value: "0"}}, stats: `null`, sev: "warn", text: "does not go by"},
		{name: "the old file", old: true, stats: `{"enabled":true,"own":0,"refused":[]}`, sev: "warn", text: "nothing reads it any more"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
	} {
		edgeHealthWAFSettings = func() ([]webdetector.WAFSetting, []webdetector.WAFSettingRefused, bool) {
			return x.own, x.refused, !x.unknown
		}
		edgeHealthOldWAFConfig = filepath.Join(t.TempDir(), "old.lua")
		if x.old {
			if err := os.WriteFile(edgeHealthOldWAFConfig, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		edgeHealthNodeFile = func(time.Time) (uint64, int64, bool, error) { return 2, now.Unix() - x.age, x.behind, x.fileErr }
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(`{"native":{"waf_settings":`+x.stats+`,"node":{"state":"on","loaded":{"seq":`+cmp.Or(x.seq, "2")+`}}}}`), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.askErr
		}
		edgeHealthDaemonStart = now.Add(-time.Hour)
		if x.young {
			edgeHealthDaemonStart = now.Add(-20 * time.Second)
		}
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := wafSettingsFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
