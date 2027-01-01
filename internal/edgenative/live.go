package edgenative

// live.go: /cfm-admin/edge-stats, cfm-edge's `cfm_stats` (its NATIVE-STATUS.md): what it does this moment. No Lua is in it.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// LivePath is where the edge answers.
const LivePath = "/cfm-admin/edge-stats"

// Live is the answer.
type Live struct {
	V     int   `json:"v"`
	Now   int64 `json:"now"`
	Since int64 `json:"since"` // its counts are since then
	Conn  struct {
		Active   int64 `json:"active"`
		Reading  int64 `json:"reading"`
		Writing  int64 `json:"writing"`
		Waiting  int64 `json:"waiting"`
		Accepted int64 `json:"accepted"`
		Handled  int64 `json:"handled"`
		Requests int64 `json:"requests"`
	} `json:"conn"`
	TLS struct {
		Counted bool  `json:"counted"`
		Used    int64 `json:"used"`
		Idle    int64 `json:"idle"`
		Failed  int64 `json:"failed"`
	} `json:"tls"`
	TLSClients []LiveTLSClient `json:"tls_clients,omitempty"`
	Workers    []LiveWorker    `json:"workers"`
	// Doing is nil until the workers have written their requests down: about a second after the first question.
	Doing []LiveRequest `json:"doing"`
	Flow  LiveFlow      `json:"flow"`
	Ask   Ask           `json:"ask"`
	Zones []LiveZone    `json:"zones"`
}

type LiveTLSClient struct {
	IP     string `json:"ip"` // IPv6: its /64
	Used   int64  `json:"used"`
	Idle   int64  `json:"idle"`
	Failed int64  `json:"failed"`
	Last   int64  `json:"last"`
}

type LiveWorker struct {
	PID     int   `json:"pid"`
	Since   int64 `json:"since"`
	At      int64 `json:"at"`
	Conn    int64 `json:"conn"`
	ConnMax int64 `json:"conn_max"`
	Doing   int64 `json:"doing"`
	Leaving bool  `json:"leaving"` // of the configuration before: it answers what it has
	Told    bool  `json:"told"` // its requests are in Doing; one that was held up before somebody asked has told none
	LateMs  int64 `json:"late_ms"`
}

type LiveRequest struct {
	IP     string `json:"ip"`
	Host   string `json:"host"`
	Method string `json:"method"`
	Path   string `json:"path"` // never the query
	Since  int64  `json:"since"`
	Secs   int64  `json:"secs"`  // edge_stats.go's
	State  string `json:"state"` // reading, edge, origin, sending
}

type LiveZone struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Free int64  `json:"free"`
}

// LiveFlow is Flow as it came: its counts by name, for the reasons (left_*) are cfm-edge's to name.
type LiveFlow map[string]any

func (f LiveFlow) n(name string) int64 {
	v, _ := f[name].(float64)
	return int64(v)
}

// Share is the requests that cfm-edge took to their end itself, and those that CFM's Lua had, of the ones that came to the first
// steps (a static file never does: no Lua is on its way).
func (f LiveFlow) Share() (native, lua int64) {
	get := f.n("get_site") + f.n("get_challenge") + f.n("get_refused") + f.n("get_failed")
	native = f.n("passed") + f.n("bans") + f.n("ua") + f.n("fp") + get
	return native, max(f.n("went_on")-get, 0) + f.n("left") + f.n("front_failed") + f.n("same") + f.n("differ")
}

// LuaWhy is why the Lua had them, by cfm-edge's own words.
func (f LiveFlow) LuaWhy() map[string]int64 {
	out := map[string]int64{}
	for name := range f {
		if why, ok := strings.CutPrefix(name, "left_"); ok && f.n(name) > 0 {
			out[why] = f.n(name)
		}
	}
	return out
}

// ErrNoLive: the edge's config or its cfm-edge has no cfm_stats.
var ErrNoLive = fmt.Errorf("this node's edge has no /cfm-admin/edge-stats (an older cfm-edge or config)")

// FetchLive asks the edge on loopback; doing: with the requests being answered.
func FetchLive(ctx context.Context, port int, doing bool) (Live, error) {
	var l Live
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, LivePath)
	if doing {
		url += "?doing"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return l, err
	}
	if t := token.Load(); t != nil {
		req.Header.Set("X-CFM-Token", *t)
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return l, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return l, err
	}
	// The location sets it on every answer; an older config hands /cfm-admin/ to the daemon's own pages.
	if resp.Header.Get("X-CFM-Native") == "" {
		return l, ErrNoLive
	}
	if resp.StatusCode != http.StatusOK {
		return l, fmt.Errorf("/cfm-admin/edge-stats answered %s", resp.Status)
	}
	if err := json.Unmarshal(body, &l); err != nil {
		return l, fmt.Errorf("/cfm-admin/edge-stats: %w", err)
	}
	return l, nil
}
