package apiserver

// Check AB: does cfm.lua run (`edge-lua`)? What cfm-edge does not answer itself goes through it. Two ways it can fail:
//
//   - it does not load, or stops at once: a 500 for each of those requests. /__ssl_debug goes through it too, so it says the
//     same, and the DNAT failsafe takes the edge out of the way;
//   - it stops later, on a visitor's request: cfm.lua lets that one pass to its site without WAF and challenge, and says so
//     in the edge's error log alone. The probe does not hear of it: the node's own requests leave before.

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
	edgeLuaPassedRe = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[error\] \d+#\d+: (?:\*\d+ )?\[lua\] (?:\S+ ){1,2}\[cfm\] request_failure `)
	edgeLuaDeadRe   = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[error\] \d+#\d+: (?:\*\d+ )?(?:lua entry thread aborted: |failed to (?:load external Lua file|run access_by_lua))`)
	// where in the Lua, of cfm.lua's own line: "cfm.lua:123: attempt to index ..."
	edgeLuaWhereRe = regexp.MustCompile(` stack=(?:\S*/)?(cfm[a-z_]*\.lua:\d+)`)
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

	passed, dead, last, where := 0, 0, time.Time{}, ""
	_, scanned, logErr := edgeHealthLuaScan(ctx, []string{"request_failure", "lua entry thread aborted", "failed to load external lua file", "failed to run access_by_lua"}, "", edgeHealthLuaTail, func(line string) {
		m, n := edgeLuaPassedRe.FindStringSubmatch(line), &passed
		if m == nil {
			m, n = edgeLuaDeadRe.FindStringSubmatch(line), &dead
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
		if w := edgeLuaWhereRe.FindStringSubmatch(line); w != nil && n == &passed {
			where = w[1]
		}
	})
	ev["passed_hour"], ev["failed_hour"], ev["log_lines"] = passed, dead, scanned
	if !last.IsZero() {
		ev["last"] = last.UTC().Format(time.RFC3339)
	}
	if where != "" {
		ev["where"] = where
	}
	const next = "the edge's error log has why ([cfm] request_failure, lua entry thread aborted); the package before, or `cfm dnat off` until then"
	in := ""
	if where != "" {
		in = " (at " + where + ")"
	}
	switch {
	case askErr == nil && !own:
		return sev.add(check, "critical", fmt.Sprintf("cfm.lua does not run: the edge's own /__ssl_debug is a %d, and so is what needs it on every site. The DNAT failsafe takes the edge out of the way", status), ev, next)
	case passed > 0:
		return sev.add(check, "critical", fmt.Sprintf("cfm.lua failed on %d requests in the last hour%s: they went to their sites without WAF and challenge", passed, in), ev, next)
	case dead > 0:
		return sev.add(check, "warn", fmt.Sprintf("Lua of the edge stopped %d times in the last hour; each was an error for its visitor, or an answer without that part", dead), ev, next)
	case askErr != nil || logErr != nil:
		ev["error"] = strings.TrimSpace(fmt.Sprint(errors.Join(askErr, logErr)))
		return sev.add(check, "unknown", "cannot tell whether cfm.lua runs: "+ev["error"].(string), ev, "")
	}
	return sev.add(check, "ok", "cfm.lua runs, and failed on no request in the last hour", ev, "")
}
