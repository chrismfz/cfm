package apiserver

// Check N: does the edge read the country and ASN table, and does it answer
// as CFM does (`native-geo`)?
//
// `cfm edge geo on`, and by default the package deploy, makes cfm-edge load
// the daemon's table (/var/lib/cfm/edge-geo.bin, cfm-edge NATIVE-GEO.md) and
// lets it decide, with only the daemon behind it: the country is not compared
// then, the ASN, which comes from the same table, is, by the daemon at each
// decision. `cfm edge geo alone off` puts the Lua behind the table too, asked
// where the table says nothing and once in 16 answers to compare; `native off`
// is shadow, compared and counted. This check reads the counts, IPv4 and IPv6
// apart, next to which databases the edge's table is from, who decides, and
// whether the daemon still renews the table.
//
// "Not reported" is never "agrees": zero comparisons is said as such, and an
// answer that did not come is `unknown`.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"cfm/internal/edgegeo"
	"cfm/internal/edgenative"
	"cfm/internal/enrich"
)

var (
	edgeHealthGeoDropIn = edgenative.GeoDropIn
	edgeHealthGeoAsk    = edgenative.Fetch
	edgeHealthGeoTable  = edgegeo.Load
	edgeHealthGeoASN    = edgenative.ASN.Read
	edgeHealthGeoStatus = edgegeo.LoadStatus
	edgeHealthGeoBehind = func(t *edgegeo.Table, now time.Time) string {
		return edgegeo.Behind(t, enrich.DefaultDirs(), now)
	}
)

// edgeHealthGeoOld is when a database is too old: MaxMind makes one twice a
// week, IPLocate one a day.
const edgeHealthGeoOld = 14 * 24 * time.Hour

// Where the table decides, the Lua is asked for the first moments after an
// edge restart. More than one answer in edgeHealthGeoLuaShare, and at least
// edgeHealthGeoLuaMin of them, the last one recent, is not that.
const (
	edgeHealthGeoLuaShare = 100
	edgeHealthGeoLuaMin   = 20
)

func nativeGeoFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-geo"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here: no native country and ASN table", map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"drop_in": edgeHealthGeoDropIn}
	conf, readErr := os.ReadFile(edgeHealthGeoDropIn)
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		ev["error"] = readErr.Error()
		return sev.add(check, "unknown", "cannot read the native geo table's drop-in: "+readErr.Error(), ev, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	if !edgenative.GeoOn(conf) {
		ev["measured"] = false
		// off, unless the reload that was to end it failed. An edge that
		// cannot be asked has other checks.
		if st, err := edgeHealthGeoAsk(ctx, httpPort); err == nil {
			decides := st.Decides != nil && st.Decides.By == "native"
			if decides || st.Native != nil && st.Native.Geo != nil && st.Native.Geo.State == "shadow" {
				ev["edge"] = st
				does := "still reads"
				if decides {
					does = "still decides by"
				}
				return sev.add(check, "warn", "the running edge "+does+" the country and ASN table, but there is no "+edgenative.GeoDirective+" in "+edgeHealthGeoDropIn+": it was not reloaded", ev, "`cfm edge geo off` tests and reloads")
			}
			if errors.Is(readErr, fs.ErrNotExist) && st.Native != nil && st.Native.Geo != nil {
				return sev.add(check, "warn", "the edge can read the country and ASN table and does not: nothing turned it on or off on this node (no "+edgeHealthGeoDropIn+")", ev, "`cfm edge geo on`; the next package deploy turns it on too")
			}
		}
		return sev.add(check, "ok", "the edge does not read the country and ASN table (no "+edgenative.GeoDirective+" in "+edgeHealthGeoDropIn+"): the Lua and the daemon look both up", ev, "")
	}
	native, alone := edgenative.GeoNative(conf), edgenative.GeoAlone(conf)
	ev["native"], ev["alone"] = native, alone
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		next := "check that the edge answers on 127.0.0.1:" + itoa(httpPort)
		if errors.Is(err, edgenative.ErrOldEdge) {
			next = "deploy CFM's edge config (the package's deploy) and reload the edge"
		}
		return sev.add(check, "unknown", "cannot ask the edge about its country and ASN table: "+err.Error(), ev, next)
	}
	ev["edge"] = st
	asn := edgeHealthGeoASN()
	ev["asn_compare"] = asn
	if st.Native == nil || st.Native.Geo == nil {
		why := st.NotReported
		if why == "" {
			why = "no geo part in the native module's status"
		}
		return sev.add(check, "warn", edgeHealthGeoDropIn+" is there, but the running edge does not report the table: "+why, ev,
			"restart the edge into the installed binary out of the path (`cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`), or `cfm edge geo off`")
	}
	g := st.Native.Geo
	if g.State == "off" || g.State == "failed" {
		return sev.add(check, "warn", edgeHealthGeoDropIn+" is there, but in the running worker the table is "+safeToken(g.State, 16), ev,
			"`cfm edge geo on` tests and reloads; edge_error_tail with `cfm_geo_table` says why a part did not start")
	}
	by := "lua"
	if st.Decides != nil {
		by = st.Decides.By
	}
	if native != (by == "native") {
		if native {
			return sev.add(check, "warn", edgeHealthGeoDropIn+" lets the edge's country and ASN table decide, but the running edge's Lua decides itself: it was not reloaded, or is older than the drop-in", ev, "`systemctl reload cfm-edge`")
		}
		return sev.add(check, "warn", "the edge's country and ASN table still decides, but "+edgeHealthGeoDropIn+" no longer says so: the edge was not reloaded", ev, "`systemctl reload cfm-edge`")
	}
	if runs := st.Decides != nil && st.Decides.Alone; alone != runs {
		if alone {
			return sev.add(check, "warn", edgeHealthGeoDropIn+" leaves the Lua's country lookup out, but the running edge still loads it: it was not reloaded, or its Lua is older than the drop-in", ev, "`systemctl reload cfm-edge`")
		}
		return sev.add(check, "warn", "the running edge leaves the Lua's country lookup out, but "+edgeHealthGeoDropIn+" no longer says so: the edge was not reloaded", ev, "`systemctl reload cfm-edge`")
	}
	trouble := ""
	if g.Trouble != nil && g.Trouble.Now {
		trouble = "; the file on disk is not loaded: " + g.Trouble.Why
	}
	if g.Table == nil {
		if !g.Reader && trouble == "" {
			return sev.add(check, "unknown", "the worker that answered has no reader slot, so it cannot say what is loaded", ev, "ask again")
		}
		who := ""
		if native {
			who = ": the Lua and the daemon answer"
		}
		if alone {
			who = ": only the daemon answers, and no WAF exclude by country or ASN matches"
		}
		if b, err := edgeHealthGeoStatus(); err == nil && b.Error != "" {
			trouble += "; the daemon could not make one: " + b.Error
		}
		return sev.add(check, "warn", "the edge has no country and ASN table loaded"+who+trouble, ev, "`cfm edge geo status`; edge_error_tail with `cfm_geo_table`")
	}

	// the daemon's last build: a failed one leaves an old table that the edge
	// and the file agree on, while the daemon's own lookups use the new database
	built, serr := edgeHealthGeoStatus()
	if serr == nil && built.Error != "" {
		ev["build_error"] = built.Error
		return sev.add(check, "warn", "the edge answers from an old country and ASN table: the daemon could not make a new one: "+built.Error+trouble, ev, "`cfm edge geo status`; `cfm edge geo build` tries again and says why not")
	}
	// the table against the daemon's file, once a new one has had time
	tb := g.Table
	file, ferr := edgeHealthGeoTable()
	if ferr != nil {
		ev["table_error"] = ferr.Error()
		return sev.add(check, "warn", "the edge has a country and ASN table, but the daemon's file is not usable, so the edge's next restart has none: "+ferr.Error(), ev, "`cfm edge geo build`")
	}
	if fi, serr := os.Stat(edgegeo.Path); serr == nil && now.Sub(fi.ModTime()) > edgeHealthReloadGrace &&
		(int64(file.Country.Build) != tb.Country.Build || int64(file.ASN.Build) != tb.ASN.Build) {
		return sev.add(check, "warn", "the edge's country and ASN table is not the daemon's current one"+trouble, ev, "edge_error_tail with `cfm_geo_table`")
	}
	if trouble != "" {
		return sev.add(check, "warn", "the edge answers from an earlier country and ASN table"+trouble, ev, "`cfm edge geo build`; edge_error_tail with `cfm_geo_table`")
	}
	if why := edgeHealthGeoBehind(file, now); why != "" {
		ev["behind"] = why
		return sev.add(check, "warn", "the country and ASN table is not renewed: "+why, ev, "`cfm edge geo status`; `cfm edge geo build`; CFM's MaxMind updater")
	}
	var cc edgenative.Compared
	if st.Compare != nil {
		cc = *st.Compare
	}
	line := fmt.Sprintf("country IPv4 %s, IPv6 %s; ASN IPv4 %s, IPv6 %s", compared(cc.V4), compared(cc.V6), compared(asn.V4), compared(asn.V6))
	if alone {
		// what was counted before says nothing about the table in use now
		cc = edgenative.Compared{}
		line = fmt.Sprintf("country not compared (the Lua's lookup is not loaded); ASN IPv4 %s, IPv6 %s", compared(asn.V4), compared(asn.V6))
	}
	says := "the edge reads the country and ASN table"
	if native {
		says = "the edge's country and ASN table decides"
		line += fmt.Sprintf("; %d countries from the table, ", st.Decides.Native)
		if alone {
			says += " without the Lua's"
			line += fmt.Sprintf("%d left to the daemon", st.Decides.None)
		} else {
			line += fmt.Sprintf("%d asked of the Lua", st.Decides.Lua)
		}
	}
	if n, m := cc.Differ(), asn.Differ(); n+m > 0 {
		return sev.add(check, "warn", fmt.Sprintf("the edge's table and CFM differ on %d countries and %d ASNs (%s)", n, m, line), ev,
			"kind=native_geo in the edge's error log, kind=native_asn in cfm.log; `cfm edge geo check` compares the table with its databases; its \"inside a /64 the database divides\" are differences by design (IPv6, IPLocate's files)")
	}
	for _, x := range []struct {
		name string
		db   edgenative.DB
	}{{"country", tb.Country}, {"ASN", tb.ASN}} {
		name, db := x.name, x.db
		if db.Build == 0 {
			return sev.add(check, "warn", "the edge's table has no "+name+" database ("+line+")", ev, "`cfm edge geo status`")
		}
		if age := now.Sub(time.Unix(db.Build, 0)); age > edgeHealthGeoOld {
			return sev.add(check, "warn", fmt.Sprintf("the %s database behind the edge's table is %d days old (%s)", name, int(age.Hours()/24), line), ev, "check CFM's MaxMind updater")
		}
	}
	if asn.Unsure >= edgeHealthGeoLuaMin && now.Sub(time.Unix(asn.UnsureSince, 0)) > edgeHealthReloadGrace {
		return sev.add(check, "warn", fmt.Sprintf("the edge's ASNs are not compared any more: the last %d, since %s, met another database or none in the daemon (%s)",
			asn.Unsure, time.Unix(asn.UnsureSince, 0).UTC().Format(time.RFC3339), line), ev, "`cfm edge geo status`; are the databases there, and does [webdetector] read them (ENRICH, ENRICH_DIRS)")
	}
	silent, last := int64(0), int64(0)
	if native {
		silent, last = st.Decides.Lua, st.Decides.LuaAt
		if alone {
			silent, last = st.Decides.None, st.Decides.NoneAt
		}
	}
	if silent >= edgeHealthGeoLuaMin && silent*edgeHealthGeoLuaShare > st.Decides.Native && now.Sub(time.Unix(last, 0)) < edgeHealthReloadGrace {
		return sev.add(check, "warn", "the edge's country and ASN table decides, but often has no answer: "+line, ev, "edge_error_tail with `cfm_geo_table`; a table loaded only now passes in 15 min")
	}
	if !alone && cc.V4.Agree+cc.V6.Agree == 0 || asn.V4.Agree+asn.V6.Agree == 0 {
		ev["measured"] = false
		return sev.add(check, "ok", says+", not compared enough yet: "+line, ev, "")
	}
	if native {
		return sev.add(check, "ok", says+", and agrees with CFM: "+line, ev, "")
	}
	return sev.add(check, "ok", "the edge's country and ASN table agrees with CFM: "+line, ev, "")
}

func compared(c edgenative.Counts) string {
	s := fmt.Sprintf("%d agree", c.Agree)
	for _, x := range []struct {
		n    int64
		what string
	}{{c.Differ, "differ"}, {c.OtherVersion, "of another version"}, {c.NotReported, "not reported"}, {c.Failed, "not looked up by CFM"}} {
		if x.n > 0 {
			s += fmt.Sprintf(" / %d %s", x.n, x.what)
		}
	}
	return s
}
