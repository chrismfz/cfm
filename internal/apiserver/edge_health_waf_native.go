package apiserver

// Check M: do the edge's workers run the native WAF rules CFM ships
// (`waf-native-rules`)?
//
// `cfm edge waf on` writes /etc/cfm-edge/cfm-waf.conf and refuses when the
// engine leaves a rule out. A CFM upgrade brings a new rules file through the
// deploy's reload, not through `waf on`, so this check asks again: the same
// rule (internal/edgewaf: every rule whose engine_min is at most the engine's
// must be loaded; one for a newer engine is left out as expected), of a
// running worker (its own /__ssl_debug?waf_set=…&waf_ids=…, cfm_waf.lua
// native_state), not of a log line, which says what a load printed and not
// what serves.
//
// A rule that is not loaded does not run: nothing stands behind the engine, of its rules nor of
// its verdict on what they hit. So a WAF that is not there at all (the engine off, none of its
// rules loaded, requests without a verdict) is critical.
//
// And did the engine answer them? What it could not say for a reason of ours (the body
// facts off, a rule given up after three faults, a call that failed, a login that could not
// be counted) is counted by the
// edge and is a warn here. What a request brings about itself is rule 614's hit, and so is
// a rule's fault on one request until the third, which gives the rule up.
//
// An answer that did not come is `unknown`, never `ok`.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cfm/internal/edgewaf"
)

// edgeNativeWAFState is what /__ssl_debug says of the native WAF engine.
type edgeNativeWAFState struct {
	// state: ok, none (the running cfm-edge has no engine), or "" (an edge
	// config or Lua too old to say)
	state  string
	engine int
	loaded map[int]bool
	// other: how many of the rules the worker has, but of another version of the file (0 from an older Lua)
	other int
	// silent: how often the engine had no answer for a reason of ours in this hour and
	// the last one, by kind (cfm_waf.lua native_silent); nil from a Lua too old to count
	silent map[string]int
	// silentBad: the edge reported a count this cannot read
	silentBad bool
}

// wafSilentKinds: cfm_waf.lua's SILENT, what each is, and from how many on it is a finding.
// A few bodies or calls go unanswered around a reload or a binary upgrade.
var wafSilentKinds = []struct {
	kind, what, todo string
	from             int
}{
	{wafNoVerdict, "requests without a verdict, which passed uninspected", "edge_error_tail with `kind=waf_no_answer what=verdict` says why: `older` is a cfm-edge from before engine 21 still running (restart it out of the path)", 20},
	{"judge", "requests on which the engine's judge fell over (each had the strongest action of what hit it)", "edge_error_tail with `panicked`: a bug to report", 1},
	{"rules", "requests with rules it did not report", "`cfm edge body on` if the body facts are off (without them the rules on uploaded files and form fields do not run: 412, 415, 418 to 420, 426, parts of 401 and 402); else edge_error_tail with `panicked` names a rule that failed three times, which an edge reload runs again", 1},
	{"request", "requests it gave no answer for, or could not count (logins, XML-RPC)", "edge_error_tail with `kind=waf_no_answer` says why", 20},
	{"body", "bodies it said nothing of", "edge_error_tail with `kind=waf_no_answer` names some", 20},
}

// wafNoVerdict: no rule ran on that request, nor would anything stop it.
const wafNoVerdict = "verdict"

var (
	edgeHealthWAFDropIn = edgewaf.DropIn
	// edgeHealthEdgeNativeWAF asks a worker which of ids it loaded from the
	// rules file named set (tests stub it).
	edgeHealthEdgeNativeWAF = readEdgeNativeWAFState
)

func readEdgeNativeWAFState(ctx context.Context, httpPort int, set string, ids []int) (edgeNativeWAFState, error) {
	st := edgeNativeWAFState{loaded: map[int]bool{}}
	cctx, cancel := context.WithTimeout(ctx, edgeHealthCertTimeout)
	defer cancel()
	// set is hex and ids digits: written as they are, since the Lua reads the
	// arguments undecoded (an escaped comma would not be one)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/__ssl_debug?waf_set=%s&waf_ids=%s", httpPort, set, edgewaf.IDs(ids)), nil)
	if err != nil {
		return st, err
	}
	// as readEdgeCertVersion: no keep-alive, no redirect
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return st, err
	}
	if !sslDebugAnswered(resp.StatusCode, body) {
		return st, fmt.Errorf("/__ssl_debug answered %s", resp.Status)
	}
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "waf":
			st.state = safeToken(v, 32)
		case "waf_engine":
			st.engine, _ = strconv.Atoi(v)
		case "waf_silent":
			st.silent = map[string]int{}
			if v == "-" {
				break
			}
			for _, s := range strings.Split(v, ",") {
				kind, count, _ := strings.Cut(s, ":")
				n, err := strconv.Atoi(count)
				if kind = safeToken(kind, 32); kind == "-" || err != nil || n < 0 {
					st.silentBad = true
					continue
				}
				st.silent[kind] = n
			}
		case "waf_other":
			st.other, _ = strconv.Atoi(v)
		case "waf_loaded":
			for _, s := range strings.Split(v, ",") {
				if id, err := strconv.Atoi(s); err == nil {
					st.loaded[id] = true
				}
			}
		}
	}
	return st, nil
}

func nativeWAFRulesFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "waf-native-rules"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here: no native WAF engine", map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"drop_in": edgeHealthWAFDropIn}
	conf, err := os.ReadFile(edgeHealthWAFDropIn)
	path, on := edgewaf.DirectivePath(conf)
	switch {
	case err == nil && on && path == "":
		return sev.add(check, "unknown", "cannot tell from "+edgeHealthWAFDropIn+" which rules file the edge reads (a cfm_waf_rules directive CFM cannot read, or an include)", ev, "`cfm edge waf on` writes it anew")
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot read the native WAF engine's drop-in: "+err.Error(), ev, "")
	}
	if !on {
		ev["measured"] = false
		return sev.add(check, "critical", "the native WAF engine is off (no cfm_waf_rules in "+edgeHealthWAFDropIn+"): no WAF rule runs", ev, "`cfm edge waf on`")
	}
	ev["rules_file"] = path
	rules, err := edgewaf.Read(path)
	if err != nil {
		ev["error"] = err.Error()
		if errors.Is(err, fs.ErrPermission) {
			return sev.add(check, "unknown", "cannot read the native WAF rules file: "+err.Error(), ev, "")
		}
		what := "CFM cannot tell which rules the edge must load; one it did not load does not run"
		if errors.Is(err, fs.ErrNotExist) {
			what = "the next reload loads no rule, and then there is no WAF"
		}
		return sev.add(check, "warn", "the native WAF engine is on, but its rules file cannot be used ("+err.Error()+"): "+what, ev,
			"`cfm edge waf on` (writes the packaged file's path, tests, reloads), or `cfm edge waf off`")
	}
	ids := make([]int, 0, len(rules.Rules))
	for _, r := range rules.Rules {
		ids = append(ids, r.ID)
	}
	ev["set"], ev["rules"] = rules.Set(), len(ids)
	if len(ids) == 0 {
		return sev.add(check, "critical", "the native WAF engine is on, and its rules file "+path+" holds no rule", ev, "`cfm edge waf on`, or `cfm edge waf off`")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthEdgeNativeWAF(ctx, httpPort, rules.Set(), ids)
	if err != nil {
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot ask the edge's /__ssl_debug which native WAF rules it runs", ev,
			"check that the edge answers on 127.0.0.1:"+itoa(httpPort))
	}
	switch {
	case st.state == "none":
		return sev.add(check, "critical", edgeHealthWAFDropIn+" is there, but the running cfm-edge has no native WAF engine: no WAF rule runs, and its next reload fails on cfm_waf_rules", ev,
			"`cfm edge waf off`; or restart the edge into the installed binary out of the path (`cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`)")
	case st.state != "ok" || st.engine <= 0:
		return sev.add(check, "unknown", "the edge's /__ssl_debug does not report the native WAF rules (its config or Lua predates the report)", ev,
			"deploy CFM's edge config (the package's deploy) and reload the edge")
	}
	must, newer := rules.For(st.engine)
	var missing, loaded []int
	for _, id := range ids {
		if st.loaded[id] {
			loaded = append(loaded, id)
		}
	}
	for _, id := range must {
		if !st.loaded[id] {
			missing = append(missing, id)
		}
	}
	ev["engine"], ev["loaded"] = st.engine, len(loaded)
	later := ""
	if len(newer) > 0 {
		ev["needs_newer_engine"] = newer
		later = "; for a newer cfm-edge, so its engine does not run them: " + edgewaf.IDs(newer)
	}
	switch {
	case st.silent == nil:
		ev["no_answer"] = "not reported"
	case len(st.silent) > 0:
		ev["no_answer"] = st.silent
	}
	var what, todo, few []string
	for _, k := range wafSilentKinds {
		switch n := st.silent[k.kind]; {
		case n >= k.from:
			what, todo = append(what, fmt.Sprintf("%d %s", n, k.what)), append(todo, k.todo)
		case n > 0:
			few = append(few, fmt.Sprintf("%d %s", n, k.what))
		}
	}
	silent := ""
	if len(what) > 0 {
		// the counts outlive a reload: they are the edge's, by the hour
		silent = "no answer in this hour and the last for " + strings.Join(what, ", and for ") +
			" (those rules did not run there; after the cause is gone this stays for up to two hours)"
	}
	switch {
	case len(must) == 0:
		return sev.add(check, "critical", fmt.Sprintf("no rule of %s is for this cfm-edge (engine %d): the native WAF engine runs nothing", path, st.engine), ev, "upgrade cfm-edge")
	case len(missing) == 0:
		if silent != "" {
			level := "warn"
			if st.silent[wafNoVerdict] >= wafSilentKinds[0].from {
				level = "critical"
			}
			return sev.add(check, level, "the native WAF engine runs, but had "+silent, ev, strings.Join(todo, "; "))
		}
		if st.silentBad {
			return sev.add(check, "unknown", "the edge runs the native WAF rules, but how often its engine had no answer cannot be read", ev, "the edge's Lua and this daemon are of two versions: reload the edge after the deploy")
		}
		if len(few) > 0 {
			later += "; no answer in this hour and the last for " + strings.Join(few, ", and for ") + " (a few are expected around a reload)"
		}
		return sev.add(check, "ok", fmt.Sprintf("the edge runs the native WAF rules of %s (%d of %d)%s", path, len(loaded), len(ids), later), ev, "")
	}
	ev["not_loaded"] = missing
	if silent != "" {
		later += ". It also had " + silent
	}
	todo = append([]string{""}, todo...)
	if len(loaded) == 0 {
		// Another file's rules, or none: a load that has not happened, or that
		// failed. An upgrade installs the file and reloads seconds later.
		if at, ok := ctimeOf(path); ok && now.Sub(at) < edgeHealthReloadGrace {
			ev["measured"] = false
			return sev.add(check, "ok", "not compared yet: "+path+" changed "+now.Sub(at).Truncate(time.Second).String()+" ago and the edge has not loaded it (a finding after "+edgeHealthReloadGrace.String()+")", ev, "")
		}
		level, how := "critical", "the engine refused the file, or read none: no WAF rule runs"
		if st.other > 0 {
			ev["of_another_version"] = st.other
			level, how = "warn", "they still decide by another version of the file (a reload that is pending or failed)"
		}
		return sev.add(check, level, "the edge's workers run none of the rules of "+path+" ("+edgewaf.IDs(missing)+"): "+how+later, ev,
			"`cfm edge waf on` tests the file and reloads the edge; edge_error_tail with `cfm_waf_rules` shows what each load said"+strings.Join(todo, "; "))
	}
	return sev.add(check, "warn", "the native WAF engine left out rules it should run: "+edgewaf.IDs(missing)+" (they do not run)"+later, ev,
		"edge_error_tail with `not_loaded=` says why (cfm_waf_rules' load line)"+strings.Join(todo, "; "))
}

// ctimeOf is when this node installed the file (its mtime is the build
// host's: newestPackagedLua).
func ctimeOf(path string) (time.Time, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)), true
}
