package apiserver

// Check N: does the edge read the country and ASN table, and does it answer
// as CFM does (`native-geo`)?
//
// `cfm edge geo on`, and by default the package deploy, makes cfm-edge load
// the daemon's table (/var/lib/cfm/edge-geo.bin, cfm-edge NATIVE-GEO.md) and
// lets it decide, with only the daemon behind it; `native off` is shadow. The
// daemon compares the ASN of each decision request with its own read. The
// country, which comes from the same table, is not compared since the edge's
// Lua has no lookup of its own (edge-native/0003-country-lookup): `cfm edge
// geo check` compares every range of both with the databases. This check reads
// the counts, IPv4 and IPv6 apart, next to which databases the edge's table is
// from, who decides, and whether the daemon still renews the table.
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

// Where the table decides, it has no answer in the first moments after an
// edge restart. More than one answer in edgeHealthGeoNoneShare, and at least
// edgeHealthGeoNoneMin of them, the last one recent, is not that.
const (
	edgeHealthGeoNoneShare = 100
	edgeHealthGeoNoneMin   = 20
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
		return sev.add(check, "ok", "the edge does not read the country and ASN table (no "+edgenative.GeoDirective+" in "+edgeHealthGeoDropIn+"): the daemon looks both up", ev, "")
	}
	native := edgenative.GeoNative(conf)
	ev["native"] = native
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		next := "check that the edge answers on 127.0.0.1:" + itoa(httpPort)
		if errors.Is(err, edgenative.ErrOldEdge) {
			next = "deploy CFM's edge config (the package's deploy) and reload the edge"
		} else if errors.Is(err, edgenative.ErrOldBinary) {
			next = "upgrade cfm-edge"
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
	if runs := st.Decides != nil && st.Decides.By == "native"; native != runs {
		if native {
			return sev.add(check, "warn", edgeHealthGeoDropIn+" lets the edge's country and ASN table decide, but in the running edge it does not: it was not reloaded, or its Lua is older than the drop-in", ev, "`systemctl reload cfm-edge`")
		}
		return sev.add(check, "warn", "the edge's country and ASN table still decides, but "+edgeHealthGeoDropIn+" no longer says so: the edge was not reloaded", ev, "`systemctl reload cfm-edge`")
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
			who = ": only the daemon answers, and no WAF exclude by country or ASN matches"
		}
		if b, err := edgeHealthGeoStatus(); err == nil && b.Error != "" {
			trouble += "; the daemon could not make one: " + b.Error
		}
		return sev.add(check, "warn", "the edge has no country and ASN table loaded"+who+trouble, ev, "`cfm edge geo status`; edge_error_tail with `cfm_geo_table`")
	}

	// the daemon's last build, when it failed: the reason below, never a
	// finding by itself, because a build by hand can fail next to a table that
	// is still made from the databases there
	failed := ""
	if built, err := edgeHealthGeoStatus(); err == nil && built.Error != "" {
		ev["build_error"] = built.Error
		failed = "; the daemon's last build failed: " + built.Error
	}
	// the table against the daemon's file, once a new one has had time
	tb := g.Table
	file, ferr := edgeHealthGeoTable()
	if ferr != nil {
		ev["table_error"] = ferr.Error()
		return sev.add(check, "warn", "the edge has a country and ASN table, but the daemon's file is not usable, so the edge's next restart has none: "+ferr.Error()+failed, ev, "`cfm edge geo build`")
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
		return sev.add(check, "warn", "the country and ASN table is not renewed, while the daemon's own lookups use the new databases: "+why+failed, ev, "`cfm edge geo status`; `cfm edge geo build`; CFM's MaxMind updater")
	}
	line := fmt.Sprintf("ASN IPv4 %s, IPv6 %s", compared(asn.V4), compared(asn.V6))
	says := "the edge reads the country and ASN table"
	if native {
		says = "the edge's country and ASN table decides"
		line += fmt.Sprintf("; %d countries from the table, %d left to the daemon", st.Decides.Native, st.Decides.None)
	}
	if n := asn.Differ(); n > 0 {
		return sev.add(check, "warn", fmt.Sprintf("the edge's table and CFM differ on %d ASNs (%s)", n, line), ev,
			"kind=native_asn in cfm.log; `cfm edge geo check` compares the table with its databases; its \"inside a /64 the database divides\" are differences by design (IPv6, IPLocate's files)")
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
	if asn.Unsure >= edgeHealthGeoNoneMin && asn.UnsureLast-asn.UnsureSince > int64(edgeHealthReloadGrace/time.Second) {
		return sev.add(check, "warn", fmt.Sprintf("the edge's ASNs are not compared any more: the last %d, since %s, met another database or none in the daemon (%s)",
			asn.Unsure, time.Unix(asn.UnsureSince, 0).UTC().Format(time.RFC3339), line), ev, "`cfm edge geo status`; are the databases there, and does [webdetector] read them (ENRICH, ENRICH_DIRS)")
	}
	if native && st.Decides.None >= edgeHealthGeoNoneMin && st.Decides.None*edgeHealthGeoNoneShare > st.Decides.Native &&
		now.Sub(time.Unix(st.Decides.NoneAt, 0)) < edgeHealthReloadGrace {
		return sev.add(check, "warn", "the edge's country and ASN table decides, but often has no answer: "+line, ev, "edge_error_tail with `cfm_geo_table`; a table loaded only now passes in 15 min")
	}
	if asn.V4.Agree+asn.V6.Agree == 0 {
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
