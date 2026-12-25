package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgegeo"
	"cfm/internal/edgenative"
)

func TestNativeGeoFinding(t *testing.T) {
	dir := t.TempDir()
	oDrop, oAsk, oTable, oASN, oPorts, oPath := edgeHealthGeoDropIn, edgeHealthGeoAsk, edgeHealthGeoTable, edgeHealthGeoASN, edgeHealthCertPorts, edgegeo.Path
	oStatus, oBehind := edgeHealthGeoStatus, edgeHealthGeoBehind
	t.Cleanup(func() {
		edgeHealthGeoStatus, edgeHealthGeoBehind = oStatus, oBehind
		edgeHealthGeoDropIn, edgeHealthGeoAsk, edgeHealthGeoTable, edgeHealthGeoASN, edgeHealthCertPorts, edgegeo.Path = oDrop, oAsk, oTable, oASN, oPorts, oPath
	})
	edgeHealthGeoDropIn, edgegeo.Path = filepath.Join(dir, "cfm-geo.conf"), filepath.Join(dir, "edge-geo.bin")
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }

	now := time.Unix(1766620800, 0)
	var build edgegeo.Status
	behind := ""
	edgeHealthGeoStatus = func() (edgegeo.Status, error) { return build, nil }
	edgeHealthGeoBehind = func(*edgegeo.Table, time.Time) string { return behind }
	day := int64(86400)
	old := now.Add(-time.Hour)
	if err := os.WriteFile(edgegeo.Path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(edgegeo.Path, old, old); err != nil {
		t.Fatal(err)
	}
	country, asn := now.Unix()-day, now.Unix()-2*day
	file := &edgegeo.Table{Country: edgegeo.DB{Build: uint64(country)}, ASN: edgegeo.DB{Build: uint64(asn)}}
	table := func(c, a int64) string {
		b, _ := json.Marshal(map[string]any{"gen": 3, "country": map[string]any{"from": "MaxMind", "build": c}, "asn": map[string]any{"from": "MaxMind", "build": a}})
		return string(b)
	}
	good := table(country, asn)
	stats := func(state, table, trouble, compare string) string {
		return `{"native":{"v":1,"geo":{"state":"` + state + `","reader_slot":true,"table":` + table + `,"trouble":` + trouble + `}},"geo_compare":` + compare + `}`
	}
	const agree = `{"since":1,"v4":{"agree":100,"agree_none":2},"v6":{"agree":5}}`
	asnOK := edgenative.Compared{Since: 1, V4: edgenative.Counts{Agree: 40}, V6: edgenative.Counts{Agree: 3, NotReported: 1}}
	asnBad := asnOK
	asnBad.V6.Differ = 1

	asnUnsure, asnWaits := asnOK, asnOK
	asnUnsure.Unsure, asnUnsure.UnsureSince, asnUnsure.UnsureLast = 5000, now.Unix()-3600, now.Unix()-60
	// a new database, then nobody for an hour
	asnWaits.Unsure, asnWaits.UnsureSince, asnWaits.UnsureLast = 5000, now.Unix()-3700, now.Unix()-3600

	// where the table decides
	const nat = "cfm_geo_table /x;\nmap 1 $cfm_geo_native { default on; }\n"
	by := func(stats, who string, native, lua, ago int64) string {
		return strings.TrimSuffix(stats, "}") + fmt.Sprintf(`,"geo_decides":{"by":%q,"native":%d,"lua":%d,"lua_at":%d}}`, who, native, lua, now.Unix()-ago)
	}
	sh := stats("shadow", good, "null", agree)

	const natAlone = nat + edgenative.GeoAloneLine + "\n"
	alone := func(native, none, ago int64) string {
		return strings.TrimSuffix(sh, "}") + fmt.Sprintf(`,"geo_decides":{"by":"native","alone":true,"native":%d,"none":%d,"none_at":%d}}`, native, none, now.Unix()-ago)
	}
	for _, x := range []struct {
		name, engine, drop, stats string
		askErr                    error
		asn                       edgenative.Compared
		sev, text                 string
		buildErr, behind          string
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "a failed build", drop: natAlone, stats: alone(1600, 3, 60), asn: asnOK, buildErr: "refused: only 10", behind: "not made from", sev: "warn", text: "last build failed: refused: only 10"},
		{name: "one that failed next to a current table", drop: natAlone, stats: alone(1600, 3, 60), asn: asnOK, buildErr: "no space", sev: "ok", text: "agrees with CFM"},
		{name: "not renewed", drop: natAlone, stats: alone(1600, 3, 60), asn: asnOK, behind: "not made from", sev: "warn", text: "is not renewed, while the daemon's own lookups use the new databases: not made from"},
		{name: "ASNs of another database for an hour", drop: natAlone, stats: alone(1600, 3, 60), asn: asnUnsure, sev: "warn", text: "not compared any more: the last 5000"},
		{name: "for a minute, an hour ago", drop: natAlone, stats: alone(1600, 3, 60), asn: asnWaits, sev: "ok", text: "agrees with CFM"},
		{name: "nobody decided", drop: "-", stats: by(stats("off", "null", "null", "null"), "lua", 0, 0, 0), sev: "warn", text: "nothing turned it on or off"},
		{name: "off", drop: "-", sev: "ok", text: "does not read"},
		{name: "commented out", drop: "# cfm_geo_table /x;", sev: "ok", text: "does not read"},
		{name: "old config", askErr: edgenative.ErrOldEdge, sev: "unknown", text: "cannot ask"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "old binary running", stats: `{"not_reported":"no function"}`, sev: "warn", text: "no function"},
		{name: "off in the worker", stats: stats("off", "null", "null", "null"), sev: "warn", text: "the table is off"},
		{name: "failed", stats: stats("failed", "null", "null", "null"), sev: "warn", text: "the table is failed"},
		{name: "nothing loaded", stats: stats("shadow", "null", `{"at":1,"refused":true,"now":true,"why":"bad magic"}`, agree), sev: "warn", text: "bad magic"},
		{name: "an earlier table", stats: stats("shadow", good, `{"at":1,"refused":true,"now":true,"why":"bad magic"}`, agree), asn: asnOK, sev: "warn", text: "earlier"},
		{name: "a trouble that passed", stats: stats("shadow", good, `{"at":1,"refused":false,"now":false,"why":"gone"}`, agree), asn: asnOK, sev: "ok", text: "agrees with CFM"},
		{name: "not the daemon's", stats: stats("shadow", table(country-day, asn), "null", agree), asn: asnOK, sev: "warn", text: "not the daemon's current one"},
		{name: "agrees", stats: stats("shadow", good, "null", agree), asn: asnOK, sev: "ok", text: "country IPv4 100 agree, IPv6 5 agree; ASN IPv4 40 agree, IPv6 3 agree / 1 not reported"},
		{name: "not compared", stats: stats("shadow", good, "null", "{}"), asn: asnOK, sev: "ok", text: "not compared enough yet"},
		{name: "a country differs", stats: stats("shadow", good, "null", `{"since":1,"v4":{"agree":100,"differ":2}}`), asn: asnOK, sev: "warn", text: "differ on 2 countries and 0 ASNs"},
		{name: "decides", drop: nat, stats: by(sh, "native", 1600, 3, 60), asn: asnOK, sev: "ok", text: "table decides, and agrees with CFM: country IPv4 100 agree"},
		{name: "decides: the counts", drop: nat, stats: by(sh, "native", 1600, 3, 60), asn: asnOK, sev: "ok", text: "; 1600 countries from the table, 3 asked of the Lua"},
		{name: "decides, not compared", drop: nat, stats: by(stats("shadow", good, "null", "{}"), "native", 0, 0, 0), asn: asnOK, sev: "ok", text: "table decides, not compared enough yet"},
		{name: "decides, and differs", drop: nat, stats: by(stats("shadow", good, "null", `{"since":1,"v6":{"agree":1,"differ":1}}`), "native", 1600, 0, 0), asn: asnOK, sev: "warn", text: "differ on 1 countries"},
		{name: "off, not reloaded: decides", drop: "-", stats: by(sh, "native", 1600, 0, 0), sev: "warn", text: "still decides by"},
		{name: "off, not reloaded: shadow", drop: "-", stats: sh, sev: "warn", text: "still reads"},
		{name: "off, and so it says", drop: "# Written by `cfm edge geo off`\n", stats: by(stats("off", "null", "null", "null"), "lua", 0, 0, 0), sev: "ok", text: "does not read"},
		{name: "off, no answer", drop: "-", askErr: errors.New("refused"), sev: "ok", text: "does not read"},
		{name: "often without an answer", drop: nat, stats: by(sh, "native", 1600, 20, 60), asn: asnOK, sev: "warn", text: "often has no answer"},
		{name: "often, an hour ago", drop: nat, stats: by(sh, "native", 1600, 20, 3600), asn: asnOK, sev: "ok", text: "agrees with CFM"},
		{name: "decides, nothing loaded", drop: nat, stats: by(stats("shadow", "null", "null", agree), "native", 0, 9, 1), sev: "warn", text: "the Lua and the daemon answer"},
		{name: "alone", drop: natAlone, stats: alone(1600, 3, 60), asn: asnOK, sev: "ok", text: "without the Lua's, and agrees with CFM: country not compared (the Lua's lookup is not loaded); ASN IPv4 40 agree"},
		{name: "alone: the counts", drop: natAlone, stats: alone(1600, 3, 60), asn: asnOK, sev: "ok", text: "; 1600 countries from the table, 3 left to the daemon"},
		{name: "alone, no ASN compared", drop: natAlone, stats: alone(1600, 0, 0), sev: "ok", text: "not compared enough yet"},
		{name: "alone, an ASN differs", drop: natAlone, stats: alone(1600, 0, 0), asn: asnBad, sev: "warn", text: "0 countries and 1 ASNs"},
		{name: "alone, often without an answer", drop: natAlone, stats: alone(1600, 20, 60), asn: asnOK, sev: "warn", text: "often has no answer"},
		{name: "alone, often, an hour ago", drop: natAlone, stats: alone(1600, 20, 3600), asn: asnOK, sev: "ok", text: "agrees with CFM"},
		{name: "alone, nothing loaded", drop: natAlone, stats: strings.Replace(alone(0, 9, 1), good, "null", 1), sev: "warn", text: "only the daemon answers"},
		{name: "not reloaded into alone", drop: natAlone, stats: by(sh, "native", 1600, 0, 0), asn: asnOK, sev: "warn", text: "still loads it"},
		{name: "not reloaded out of alone", drop: nat, stats: alone(1600, 0, 0), asn: asnOK, sev: "warn", text: "leaves the Lua's country lookup out, but"},
		{name: "alone, off and not reloaded", drop: "-", stats: alone(1600, 0, 0), sev: "warn", text: "still decides by"},
		{name: "not reloaded into it", drop: nat, stats: by(sh, "lua", 0, 0, 0), asn: asnOK, sev: "warn", text: "Lua decides itself"},
		{name: "an older Lua", drop: nat, stats: sh, asn: asnOK, sev: "warn", text: "Lua decides itself"},
		{name: "not reloaded out of it", stats: by(sh, "native", 1600, 0, 0), asn: asnOK, sev: "warn", text: "still decides"},
		{name: "shadow, and says so", stats: by(sh, "lua", 0, 0, 0), asn: asnOK, sev: "ok", text: "table agrees with CFM"},
		{name: "an ASN differs", stats: stats("shadow", good, "null", agree), asn: asnBad, sev: "warn", text: "0 countries and 1 ASNs"},
	} {
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		if x.drop == "" {
			x.drop = "cfm_geo_table /x;\n"
		}
		_ = os.Remove(edgeHealthGeoDropIn)
		if x.drop != "-" {
			if err := os.WriteFile(edgeHealthGeoDropIn, []byte(x.drop), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		edgeHealthGeoAsk = func(_ context.Context, port int) (st edgenative.Stats, err error) {
			if port != 9080 {
				t.Errorf("%s: port %d", x.name, port)
			}
			if x.stats != "" {
				err = json.Unmarshal([]byte(x.stats), &st)
			}
			return st, errors.Join(err, x.askErr)
		}
		build.Error, behind = x.buildErr, x.behind
		edgeHealthGeoTable = func() (*edgegeo.Table, error) { return file, nil }
		edgeHealthGeoASN = func() edgenative.Compared { return x.asn }
		f := nativeGeoFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["check"] != "native-geo" || f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %q, want %s %q", x.name, f["severity"], f["summary"], x.sev, x.text)
		}
	}

	// databases nobody renewed, on both sides
	edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
		return st, json.Unmarshal([]byte(stats("shadow", good, "null", agree)), &st)
	}
	edgeHealthGeoASN = func() edgenative.Compared { return asnOK }
	late := now.Add(20 * 24 * time.Hour)
	if f := nativeGeoFinding(context.Background(), "cfm-edge", late, &severityTracker{}); f["severity"] != "warn" || !strings.Contains(f["summary"].(string), "21 days old") {
		t.Errorf("old: %v %v", f["severity"], f["summary"])
	}
	// a table written a minute ago is not late yet
	fresh := now.Add(-time.Minute)
	_ = os.Chtimes(edgegeo.Path, fresh, fresh)
	file = &edgegeo.Table{Country: edgegeo.DB{Build: uint64(now.Unix())}, ASN: file.ASN}
	if f := nativeGeoFinding(context.Background(), "cfm-edge", now, &severityTracker{}); f["severity"] != "ok" {
		t.Errorf("just written: %v %v", f["severity"], f["summary"])
	}
}
