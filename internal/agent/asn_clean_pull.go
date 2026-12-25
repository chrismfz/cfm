package agent

// The fleet's clean ASN list (docs/challenge-arming.md §6.6): cfm-web serves
// it as `clean` in GET /api/asn-reputation/fetch (cfm-web
// docs/asn-reputation.md §5), on the agent channel. Shadow only: what reads it
// is internal/webdetector/fleet_clean.go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// cleanASNPullEvery is the pull's interval: the list is a week's evidence.
const cleanASNPullEvery = 10 * time.Minute

// cleanASNRetry is the wait after a failed pull. cleanASNTimeout: cfm-web may
// wait up to 30 s for another node's build of the list.
const (
	cleanASNRetry   = 2 * time.Minute
	cleanASNTimeout = 60 * time.Second
)

// errNoCleanList is a cfm-web that serves the feed without the clean list (an
// older one): not reported, never an empty list.
var errNoCleanList = errors.New("the feed has no clean list (an older cfm-web)")

type cleanASNPullState struct {
	mu       sync.Mutex
	sink     func(asns []uint, builtAt time.Time)
	running  bool
	next     time.Time // no pull before this
	creds    string    // the URL and token of the last pull
	lastErrT time.Time
	lastN    int
	everOK   bool
}

// SetCleanASNSink wires where the pulled list goes (replace-all); nil disables
// the pull.
func (r *Runner) SetCleanASNSink(fn func(asns []uint, builtAt time.Time)) {
	r.cleanPull.mu.Lock()
	r.cleanPull.sink = fn
	r.cleanPull.mu.Unlock()
}

// startCleanASNPull pulls the list when due, beside the work loop: cfm-web may
// take seconds to build it, and the loop carries the unblocks and the policies.
func (r *Runner) startCleanASNPull() {
	p := &r.cleanPull
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := r.cur()
	creds := cfg.BaseURL + "|" + cfg.Token
	if p.sink == nil || p.running || cfg.BaseURL == "" || cfg.Token == "" ||
		(creds == p.creds && time.Now().Before(p.next)) {
		return
	}
	p.running, p.creds = true, creds
	go r.pullCleanASNs(r.cleanASNClient(cfg), p.sink)
}

// cleanASNClient shares r.client's transport with more patience: r.client
// gives up after 15 s.
func (r *Runner) cleanASNClient(cfg Config) *APIClient {
	hc := &http.Client{Transport: r.client.Transport, Timeout: cleanASNTimeout}
	return &APIClient{BaseURL: cfg.BaseURL, Token: cfg.Token, HTTP: hc}
}

func (r *Runner) pullCleanASNs(api *APIClient, sink func([]uint, time.Time)) {
	p := &r.cleanPull
	asns, builtAt, err := api.FetchCleanASNs(context.Background())

	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = false
	p.next = time.Now().Add(cleanASNPullEvery)
	if err != nil {
		if !errors.Is(err, errNoCleanList) {
			p.next = time.Now().Add(cleanASNRetry)
		}
		// one line an hour: a list pulled before stays until it is too old
		if time.Since(p.lastErrT) >= time.Hour {
			p.lastErrT = time.Now()
			logging.LogfAPI("[asn-clean] pull failed (a list pulled before stays until it is a day old): %v", err)
		}
		return
	}
	p.lastErrT = time.Time{}
	sink(asns, builtAt)
	if !p.everOK || len(asns) != p.lastN {
		logging.LogfAPI("[asn-clean] pulled %d ASNs that read clean fleet-wide", len(asns))
	}
	p.everOK, p.lastN = true, len(asns)
}

// FetchCleanASNs reads the clean list and the time its evidence was built. An
// answer without the list or without a readable build time is an error.
func (c *APIClient) FetchCleanASNs(ctx context.Context) ([]uint, time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.endpoint("/api/asn-reputation/fetch"), nil)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("fetch clean ASNs build request: %w", err)
	}
	req.Header.Set("Token", c.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Agent-Version", "CFM-Agent-Go")

	resp, err := c.http().Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("fetch clean ASNs read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("http %d: %.200s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out struct {
		BuiltAt string `json:"built_at"`
		Clean   *[]struct {
			ASN uint32 `json:"asn"`
		} `json:"clean"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, time.Time{}, fmt.Errorf("fetch clean ASNs decode: %w", err)
	}
	if out.Clean == nil {
		return nil, time.Time{}, errNoCleanList
	}
	builtAt, err := time.Parse(time.RFC3339, out.BuiltAt)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("fetch clean ASNs built_at: %w", err)
	}
	asns := make([]uint, 0, len(*out.Clean))
	for _, a := range *out.Clean {
		if a.ASN != 0 {
			asns = append(asns, uint(a.ASN))
		}
	}
	return asns, builtAt, nil
}
