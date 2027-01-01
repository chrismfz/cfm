package dnat

// The panel's front door, asked as a visitor asks: does cPanel answer through the edge?
//
// The panel fail-safe (cpanel_failsafe.go) asks whether the listener ports can be connected to and
// whether the web edge is healthy. An edge that accepts every panel connection and refuses each, or
// has a listener that answers 500, passes both, and nobody gets into cPanel. This asks every redirected
// port that a panel stands behind once a minute:
//
//   - as a browser: sent to the challenge, whose page has to come. This never reaches cPanel.
//   - as a program, through to cPanel: one port a round, in turn (each is a login page for cPanel to
//     make and a line in its log), and every port while something is wrong.
//
// What fails is asked of cPanel directly. cPanel answers there, and not through the edge: the edge's
// fault. cPanel does not answer either: cPanel's own (it restarts at night), and no failure here, but
// said (Notes). So is a browser that gets cPanel's login without the challenge: nobody is kept out, and
// it is not how it should be while this daemon is there to ask.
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
	"errors"
	"fmt"
	"io"
	"maps"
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
	Off       bool              `json:"off,omitempty"`   // the panel DNAT is off: nobody comes through the edge

	// port: what is not as it should be and keeps nobody out because of CFM. Counts in no Rounds.
	Notes map[string]string `json:"notes,omitempty"`
}

// The notes.
const (
	PanelNoteNoChallenge = "browsers get the login without the challenge"
	PanelNoteCPanelDown  = "the panel itself does not serve its login"
)

var (
	frontDoorMu sync.Mutex
	frontDoor   PanelFrontDoor
)

// GetPanelFrontDoor returns a copy of the state.
func GetPanelFrontDoor() PanelFrontDoor {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	s := frontDoor
	s.Bad, s.Notes = maps.Clone(frontDoor.Bad), maps.Clone(frontDoor.Notes)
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

// refused: no answer, an error of the server's, a refusal, or no front page at all. cPanel's own "log in first" (401) is an answer.
func refused(status int, err error) string {
	switch {
	case err != nil:
		return "no answer (" + err.Error() + ")"
	case status >= 500 || status == http.StatusForbidden || status == http.StatusNotFound:
		return fmt.Sprintf("status %d", status)
	}
	return ""
}

// checkFrontDoor asks one port of the edge, and cPanel itself only where the edge did not do: what keeps
// people out, and what else is to be said. Both "": all well.
func checkFrontDoor(ctx context.Context, m firewall.PanelDNATMapping, program bool, edge, panel frontDoorAsk) (why, note string) {
	why, note = askAsBrowser(ctx, m, edge)
	if why == "" && program {
		st, _, err := edge(ctx, m.To, firewall.PanelFrontDoorUA, "/")
		why = refused(st, err)
	}
	if why == "" {
		return "", note
	}
	if st, _, err := panel(ctx, m.From, firewall.PanelFrontDoorUA, "/"); refused(st, err) != "" {
		return "", PanelNoteCPanelDown
	}
	return why + "; cPanel itself answers", note
}

func askAsBrowser(ctx context.Context, m firewall.PanelDNATMapping, edge frontDoorAsk) (why, note string) {
	st, loc, err := edge(ctx, m.To, firewall.PanelFrontDoorBrowserUA, "/")
	if why := refused(st, err); why != "" {
		return "a browser: " + why, ""
	}
	u, err := url.Parse(loc)
	if loc == "" || err != nil || !strings.HasPrefix(u.Path, frontDoorChallenge) {
		return "", PanelNoteNoChallenge // the edge takes the daemon for away, or cannot read its secret
	}
	st, loc, err = edge(ctx, m.To, firewall.PanelFrontDoorBrowserUA, u.RequestURI())
	switch {
	case refused(st, err) != "":
		return "a browser's challenge page: " + refused(st, err), ""
	case st == http.StatusTemporaryRedirect && loc != "" && !strings.Contains(loc, frontDoorChallenge):
		return "", PanelNoteNoChallenge // nobody serves the page (@cfm_panel_no_challenge)
	case st != http.StatusOK:
		return fmt.Sprintf("a browser's challenge page: status %d", st), ""
	}
	return "", ""
}

// frontDoorRound asks every port, side by side: as a browser, and the one whose turn it is (-1: all) as a program too.
func frontDoorRound(ctx context.Context, ports []firewall.PanelDNATMapping, turn int, edge, panel frontDoorAsk) (bad, notes map[string]string) {
	bad, notes = map[string]string{}, map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, m := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			why, note := checkFrontDoor(ctx, m, turn < 0 || i == turn%len(ports), edge, panel)
			mu.Lock()
			defer mu.Unlock()
			if why != "" {
				bad[fmt.Sprint(m.From)] = why
			}
			if note != "" {
				notes[fmt.Sprint(m.From)] = note
			}
		}()
	}
	wg.Wait()
	return bad, notes
}

// noteFrontDoor folds a round in, and says in the log what changed.
func noteFrontDoor(now time.Time, ports int, bad, notes map[string]string) {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	s := &frontDoor
	switch was, is := frontDoorKinds(s.Notes), frontDoorKinds(notes); {
	case is != "" && is != was:
		logging.Logf("[dnat:cpanel] front door: %s", frontDoorText(notes))
	case is == "" && was != "":
		logging.Logf("[dnat:cpanel] front door: as it should be again (it was: %s)", was)
	}
	s.At, s.Ports, s.Bad, s.Notes, s.Error, s.Off = now.UTC(), ports, bad, notes, "", false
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
	s.WouldOff++
	s.WouldLast = now.UTC().Format(time.RFC3339) + " " + frontDoorText(bad)
	logging.Logf("[dnat:cpanel] front door: %d rounds in a row failed, and nothing was switched (this only reports): %s. The way in: cfm dnat cpanel off",
		s.Rounds, frontDoorText(bad))
}

// frontDoorKinds is what the notes say, without the ports.
func frontDoorKinds(notes map[string]string) string {
	return strings.Join(slices.Compact(slices.Sorted(maps.Values(notes))), ", ")
}

func frontDoorText(ports map[string]string) string {
	var parts []string
	for p, what := range ports {
		parts = append(parts, p+" "+what)
	}
	slices.Sort(parts)
	return strings.Join(parts, "; ")
}

// forgetFrontDoor: the panel DNAT is off, so nobody comes through the edge. The counts stay.
func forgetFrontDoor() {
	frontDoorMu.Lock()
	defer frontDoorMu.Unlock()
	frontDoor = PanelFrontDoor{Off: true, WouldOff: frontDoor.WouldOff, WouldLast: frontDoor.WouldLast}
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
		forgetFrontDoor()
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
			t.Reset(frontDoorTurn(ctx, backend, turn, edge, panel))
		}
	}()
}

// frontDoorTurn is one time of the loop: what it found is booked, and when the next one is comes back.
func frontDoorTurn(ctx context.Context, backend firewall.Backend, turn int, edge, panel frontDoorAsk) time.Duration {
	on, _, err := backend.PanelDNATStatus()
	switch {
	case err != nil:
		unknownFrontDoor(err)
		return frontDoorEvery
	case !on:
		forgetFrontDoor()
		return frontDoorEvery
	}
	ports := firewall.ServedPanelDNATMappings()
	if len(ports) == 0 {
		unknownFrontDoor(errors.New("neither cPanel nor DirectAdmin is found on this node"))
		return frontDoorEvery
	}
	if s := GetPanelFrontDoor(); s.Rounds > 0 || len(s.Notes) > 0 {
		turn = -1
	}
	rctx, cancel := context.WithTimeout(ctx, 4*frontDoorTimeout)
	defer cancel()
	bad, notes := frontDoorRound(rctx, ports, turn, edge, panel)
	if ctx.Err() != nil {
		return frontDoorEvery // the daemon stops: nothing was found
	}
	noteFrontDoor(time.Now(), len(ports), bad, notes)
	if len(bad) > 0 {
		return frontDoorAgain
	}
	return frontDoorEvery
}
