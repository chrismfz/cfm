package apiserver

// Check AB: does cfm.lua run (`edge-lua`)? What cfm-edge does not answer itself goes through it. Two ways it can fail:
//
//   - it does not load, or stops at once: a 500 for each of those requests. /__ssl_debug goes through it too, so it says the
//     same, and the DNAT failsafe takes the edge out of the way;
//   - it stops later, on a visitor's request: cfm.lua lets that one pass to its site without WAF and challenge, and says so
//     in the edge's error log alone. The probe does not hear of it: the node's own requests leave before. Where only its
//     question to the WAF fails, the rest of it still runs (`waf_error`). cfm_panel.lua does the same on the panel ports.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"cfm/internal/edgelog"
)

const (
	edgeHealthLuaTail  = 50_000
	edgeHealthLuaFresh = time.Hour
)

var (
	edgeHealthLuaProbe = askEdgeLua
	edgeHealthLuaScan  = edgelog.ScanError

	// Each up to where the client's own text can begin: its referrer and address are in these lines too.
	edgeLuaPassedRe = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[error\] \d+#\d+: (?:\*\d+ )?\[lua\] (?:\S+ ){1,2}\[(cfm|cfm_panel)\] (request_failure|waf_error|native_missing) `)
	edgeLuaDeadRe   = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[error\] \d+#\d+: (?:\*\d+ )?(?:lua entry thread aborted: |failed to (?:load external Lua file|run access_by_lua))`)
	// where in the Lua, of cfm.lua's own line: "cfm.lua:123: attempt to index ..."
	edgeLuaWhereRe = regexp.MustCompile(` (?:stack|err)=(?:\S*/)?(cfm[a-z_]*\.lua:\d+)`)
)

// askEdgeLua is /__ssl_debug's status, and whether that status is the probe's own.
func askEdgeLua(ctx context.Context, httpPort int) (status int, own bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, edgeHealthCertTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__ssl_debug", httpPort), nil)
	if err != nil {
		return 0, false, err
	}
	// (as readEdgeCertVersion)
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, sslDebugAnswered(resp.StatusCode, body), nil
}

func edgeLuaFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "edge-lua"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	status, own, askErr := edgeHealthLuaProbe(ctx, httpPort)
	ev := map[string]any{"probe_status": status}

	passed, noWAF, panel, dead, missing, last, where := 0, 0, 0, 0, 0, time.Time{}, ""
	_, scanned, logErr := edgeHealthLuaScan(ctx, []string{"request_failure", "waf_error", "native_missing", "lua entry thread aborted", "failed to load external lua file", "failed to run access_by_lua"}, "", edgeHealthLuaTail, func(line string) {
		m, n := edgeLuaPassedRe.FindStringSubmatch(line), &passed
		switch {
		case m == nil:
			m, n = edgeLuaDeadRe.FindStringSubmatch(line), &dead
		case m[2] == "cfm_panel":
			n = &panel
		case m[3] == "waf_error":
			n = &noWAF
		case m[3] == "native_missing":
			n = &missing
		}
		if m == nil {
			return
		}
		at, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], time.Local)
		if err != nil || at.Before(now.Add(-edgeHealthLuaFresh)) {
			return
		}
		*n++
		last = at
		if w := edgeLuaWhereRe.FindStringSubmatch(line); w != nil && n != &dead {
			where = w[1]
		}
	})
	ev["passed_hour"], ev["no_waf_hour"], ev["panel_hour"], ev["failed_hour"], ev["missing_hour"], ev["log_lines"] = passed, noWAF, panel, dead, missing, scanned
	span := "in the last hour (or since the log's rotation)"
	if scanned >= edgeHealthLuaTail {
		span = fmt.Sprintf("in the last %d lines of the log", scanned)
	}
	if !last.IsZero() {
		ev["last"] = last.UTC().Format(time.RFC3339)
	}
	if where != "" {
		ev["where"] = where
	}
	const next = "the edge's error log has why ([cfm] request_failure, [cfm] waf_error, lua entry thread aborted); the package before, or `cfm dnat off` until then"
	in := ""
	if where != "" {
		in = " (at " + where + ")"
	}
	switch {
	case askErr == nil && !own && (status >= 500 || status == http.StatusNotFound):
		return sev.add(check, "critical", fmt.Sprintf("cfm.lua does not run: the edge's own /__ssl_debug is a %d, and so is what needs it on every site. Where the web ports go through the edge, the DNAT failsafe takes it out of the way", status), ev, next)
	case askErr == nil && !own:
		return sev.add(check, "warn", fmt.Sprintf("the edge's own /__ssl_debug is a %d, not its answer: the DNAT failsafe goes by it", status), ev, next)
	case passed > 0:
		return sev.add(check, "critical", fmt.Sprintf("cfm.lua failed on %d requests %s%s: they went to their sites without WAF and challenge", passed, span, in), ev, next)
	case noWAF > 0:
		return sev.add(check, "critical", fmt.Sprintf("the WAF failed on %d requests %s%s: they went on without it", noWAF, span, in), ev, next)
	case panel > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm_panel.lua failed on %d requests %s%s: they went to cPanel unchecked", panel, span, in), ev, next)
	case dead > 0:
		return sev.add(check, "warn", fmt.Sprintf("Lua of the edge stopped %d times %s; each was an error for its visitor, or an answer without that part", dead, span), ev, next)
	case missing > 0:
		// (each worker says it once, when it begins)
		return sev.add(check, "warn", fmt.Sprintf("the edge's Lua does not find functions of cfm-edge's that it asks (%d workers %s): it goes without their answers", missing, span), ev,
			"the edge's error log says which ([cfm] native_missing); is cfm-edge older than this package asks for, or not restarted since?")
	case askErr != nil || logErr != nil:
		ev["error"] = strings.TrimSpace(fmt.Sprint(errors.Join(askErr, logErr)))
		return sev.add(check, "unknown", "cannot tell whether cfm.lua runs: "+ev["error"].(string), ev, "")
	}
	return sev.add(check, "ok", "cfm.lua runs, and failed on no request "+span, ev, "")
}
