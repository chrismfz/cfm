package dnat

// The panel's front door, asked as a visitor asks: does cPanel answer through the edge?
//
// The panel fail-safe (cpanel_failsafe.go) asks whether the listener ports can be connected to and
// whether the web edge is healthy. An edge that accepts every panel connection and refuses each, or
// has a listener that answers 500, passes both, and nobody gets into cPanel. This asks every redirected
// port once a minute:
//
//   - as a browser: sent to the challenge, whose page has to come. This never reaches cPanel.
//   - as a program, through to cPanel: one port a round, in turn (each is a login page for cPanel to
//     make and a line in its log), and every port while something is wrong.
//
// What fails is asked of cPanel directly. cPanel answers there, and not through the edge: the edge's
// fault. cPanel does not answer either: cPanel's own (it restarts at night), and no failure here.
//
// It only reports: a line in the log, and edge_health's `panel-front-door`. Three rounds in a row are
// counted as "would have switched the panel DNAT off" (WouldOff). Whether it may is the operator's to
// decide on that count (decided 2027-01-01: two weeks of reporting first; cfm-edge's NATIVE-PANEL.md).
//
// Its blind side: it comes from this node, which the WAF and the policies leave alone. What real
// visitors get is edge_health's to watch (edge_health_panel.go).

import (
	"cfm/internal/firewall"
	"cfm/internal/logging"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	frontDoorEvery      = time.Minute
	frontDoorAgain      = 10 * time.Second // while a round failed
	frontDoorRounds     = 3
	frontDoorTimeout    = 10 * time.Second
	frontDoorChallenge  = "/__cfm_challenge"
	frontDoorStartDelay = 30 * time.Second
)

// PanelFrontDoor is what the last rounds found.
type PanelFrontDoor struct {
	At        time.Time         `json:"at"`            // the last round; zero: none yet, or the panel DNAT is off
	Ports     int               `json:"ports"`         // asked in it
	Bad       map[string]string `json:"bad,omitempty"` // port: what is wrong
	Rounds    int               `json:"rounds"`        // failed in a row
	WouldOff  int               `json:"would_off"`     // times since the daemon's start that three in a row failed
	WouldLast string            `json:"would_off_last,omitempty"`
	Error     string            `json:"error,omitempty"` // it cannot be known whether the panel DNAT is on
}

var (
	frontDoorMu sync.Mutex
	frontDoor   PanelFrontDoor
)

// GetPanelFrontDoor returns a copy of the state.
func GetPanelFrontDoor() PanelFrontDoor {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	s := frontDoor
	s.Bad = make(map[string]string, len(frontDoor.Bad))
	for k, v := range frontDoor.Bad {
		s.Bad[k] = v
	}
	return s
}

// frontDoorPlain: cPanel's ports without TLS.
func frontDoorPlain(port int) bool { return port == 2082 || port == 2086 || port == 2095 }

type frontDoorAsk func(ctx context.Context, port int, ua, target string) (status int, location string, err error)

var frontDoorClient = &http.Client{ // clihttp-exception: asks the panel's own ports, not the daemon API
	Timeout: frontDoorTimeout,
	Transport: &http.Transport{
		// #nosec G402: this node's own loopback, whose certificate names a site
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func askPanelPort(plain func(int) bool) frontDoorAsk {
	return func(ctx context.Context, port int, ua, target string) (int, string, error) {
		scheme := "https"
		if plain(port) {
			scheme = "http"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, port, target), nil)
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("User-Agent", ua)
		resp, err := frontDoorClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location"), nil
	}
}

// refused: no answer, an error of the server's, or a refusal. cPanel's own "log in first" (401) is an answer.
func refused(status int, err error) string {
	switch {
	case err != nil:
		return "no answer (" + err.Error() + ")"
	case status >= 500 || status == http.StatusForbidden:
		return fmt.Sprintf("status %d", status)
	}
	return ""
}

// checkFrontDoor asks one port of the edge, and cPanel itself only where the edge did not do. "": all well.
func checkFrontDoor(ctx context.Context, m firewall.PanelDNATMapping, program bool, edge, panel frontDoorAsk) string {
	why := askAsBrowser(ctx, m, edge)
	if why == "" && program {
		st, _, err := edge(ctx, m.To, firewall.PanelFrontDoorUA, "/")
		why = refused(st, err)
	}
	if why == "" {
		return ""
	}
	if st, _, err := panel(ctx, m.From, firewall.PanelFrontDoorUA, "/"); refused(st, err) != "" {
		return "" // cPanel's own
	}
	return why + "; cPanel itself answers"
}

func askAsBrowser(ctx context.Context, m firewall.PanelDNATMapping, edge frontDoorAsk) string {
	st, loc, err := edge(ctx, m.To, firewall.PanelFrontDoorBrowserUA, "/")
	if why := refused(st, err); why != "" {
		return "a browser: " + why
	}
	u, err := url.Parse(loc)
	if loc == "" || err != nil || !strings.HasPrefix(u.Path, frontDoorChallenge) {
		return "" // it got the panel's login (the daemon was away, or nothing challenges here)
	}
	st, loc, err = edge(ctx, m.To, firewall.PanelFrontDoorBrowserUA, u.RequestURI())
	switch {
	case refused(st, err) != "":
		return "a browser's challenge page: " + refused(st, err)
	case st == http.StatusTemporaryRedirect && loc != "" && !strings.Contains(loc, frontDoorChallenge):
		return "a browser's challenge page: nobody serves it (browsers reach the login without it)"
	case st != http.StatusOK:
		return fmt.Sprintf("a browser's challenge page: status %d", st)
	}
	return ""
}

// frontDoorRound asks every port, side by side: as a browser, and the one whose turn it is (-1: all) as a program too.
func frontDoorRound(ctx context.Context, maps []firewall.PanelDNATMapping, turn int, edge, panel frontDoorAsk) map[string]string {
	bad := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, m := range maps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if why := checkFrontDoor(ctx, m, turn < 0 || i == turn%len(maps), edge, panel); why != "" {
				mu.Lock()
				bad[fmt.Sprint(m.From)] = why
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return bad
}

// noteFrontDoor folds a round in, and says in the log what changed.
func noteFrontDoor(now time.Time, ports int, bad map[string]string) {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	s := &frontDoor
	s.At, s.Ports, s.Bad, s.Error = now.UTC(), ports, bad, ""
	if len(bad) == 0 {
		if s.Rounds >= frontDoorRounds {
			logging.Logf("[dnat:cpanel] front door: every panel port answers through the edge again")
		}
		s.Rounds = 0
		return
	}
	s.Rounds++
	if s.Rounds != frontDoorRounds {
		return
	}
	var parts []string
	for p, why := range bad {
		parts = append(parts, p+" "+why)
	}
	slices.Sort(parts)
	s.WouldOff++
	s.WouldLast = now.UTC().Format(time.RFC3339) + " " + strings.Join(parts, "; ")
	logging.Logf("[dnat:cpanel] front door: %d rounds in a row failed, and nothing was switched (this only reports): %s. The way in: cfm dnat cpanel off",
		s.Rounds, strings.Join(parts, "; "))
}

// forgetFrontDoor: the panel DNAT is off, so nobody comes through the edge. The counts stay.
func forgetFrontDoor() {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	frontDoor.At, frontDoor.Ports, frontDoor.Bad, frontDoor.Rounds, frontDoor.Error = time.Time{}, 0, nil, 0, ""
}

// unknownFrontDoor: whether the panel DNAT is on cannot be read, so nothing was asked.
func unknownFrontDoor(err error) {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	frontDoor.Error = err.Error()
}

// StartPanelFrontDoor runs the rounds while the panel DNAT is on.
func StartPanelFrontDoor(ctx context.Context, backend firewall.Backend) {
	if backend == nil {
		return
	}
	edge := askPanelPort(func(port int) bool { return frontDoorPlain(port - 10000) })
	panel := askPanelPort(frontDoorPlain)
	go func() {
		t := time.NewTimer(frontDoorStartDelay)
		defer t.Stop()
		for turn := 0; ; turn++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			next := frontDoorEvery
			on, _, err := backend.PanelDNATStatus()
			switch {
			case err != nil:
				unknownFrontDoor(err)
			case !on:
				forgetFrontDoor()
			default:
				maps, who := firewall.ActivePanelDNATMappings(), turn
				if GetPanelFrontDoor().Rounds > 0 {
					who = -1
				}
				rctx, cancel := context.WithTimeout(ctx, 4*frontDoorTimeout)
				bad := frontDoorRound(rctx, maps, who, edge, panel)
				cancel()
				if ctx.Err() != nil {
					return
				}
				noteFrontDoor(time.Now(), len(maps), bad)
				if len(bad) > 0 {
					next = frontDoorAgain
				}
			}
			t.Reset(next)
		}
	}()
}
