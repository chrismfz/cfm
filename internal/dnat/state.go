package dnat

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

// DNATScope distinguishes the web DNAT pipeline (`inet cfm_redirect`) from the
// cPanel one (`inet cfm_panel_redirect`). It exists so the persistence,
// health-probe and transition-log helpers in this file can be shared across
// both pipelines without leaking copy/paste.
type DNATScope string

const (
	ScopeWeb    DNATScope = "web"
	ScopeCPanel DNATScope = "cpanel"
)

// edgeHealthPath is the only localhost-only endpoint cfm-edge currently
// exposes that is suitable for a Lua-aware readiness check. See
// configs/cfm-edge.conf (`location = /__ssl_debug`).
const edgeHealthPath = "/__ssl_debug"

var webDNATIntentPath = "/var/lib/cfm/dnat_enabled"

func intentPath(scope DNATScope) string {
	if scope == ScopeCPanel {
		return panelChallengeEnabledStatePath
	}
	return webDNATIntentPath
}

// IntentPath returns the on-disk path that records the operator's persisted
// DNAT intent for the given scope.
func IntentPath(scope DNATScope) string { return intentPath(scope) }

// cfmStateDirMode matches the daemon's intentional mode for
// /var/lib/cfm in cmd/cfm/main.go (0o701: root-only listing, world-x so
// specific subdirs the edge worker needs can be traversed). MkdirAll
// here is a no-op when the daemon has already created the directory, but
// CLI invocations that run before the daemon's first start would
// otherwise leave the dir 0o755 — world-readable — which gosec flagged
// (code-scanning #898/#900). Keeping the two paths in lockstep means no
// matter which process creates /var/lib/cfm first, the permissions match.
const cfmStateDirMode = 0o701

// PersistIntent writes the operator's ON/OFF intent for the given scope so it
// can survive reboots. The runtime nftables state remains the source of truth
// for "is DNAT live right now"; this file is the source of truth for "should
// DNAT be live". The web file is created 0o600 (root-only) since it controls
// boot behavior; the cpanel file path is shared with legacy code that uses
// 0o644 and is left unchanged here for compatibility.
func PersistIntent(scope DNATScope, enabled bool) error {
	p := intentPath(scope)
	if err := os.MkdirAll(filepath.Dir(p), cfmStateDirMode); err != nil {
		return err
	}
	v := "0\n"
	if enabled {
		v = "1\n"
	}
	mode := os.FileMode(0o600)
	if scope == ScopeCPanel {
		mode = 0o644
	}
	return os.WriteFile(p, []byte(v), mode)
}

// panelDNATPriorityPath records the operator's last explicit cpanel DNAT
// priority choice. It is read by RestoreOnStartup and the failsafe
// recover path so an operator-chosen priority (e.g. -99 for Imunify-first)
// is honored after reboot or auto-recovery instead of being silently
// reverted to the -101 default. getenvInt() rejects negative values, and
// the CLI flag is not propagated to the daemon, which is why a dedicated
// state file is necessary.
var panelDNATPriorityPath = "/var/lib/cfm/dnat_panel_priority"

// defaultPanelDNATPriority is the fallback panel DNAT priority used when
// no operator choice is persisted and no env override is set.
const defaultPanelDNATPriority = -101

// PersistPanelPriority writes the operator-chosen cpanel DNAT priority so
// failsafe-recover and startup restore can re-apply it after reboot. The
// directory is shared with the daemon's /var/lib/cfm tree.
func PersistPanelPriority(priority int) error {
	if err := os.MkdirAll(filepath.Dir(panelDNATPriorityPath), cfmStateDirMode); err != nil {
		return err
	}
	return os.WriteFile(panelDNATPriorityPath, []byte(strconv.Itoa(priority)+"\n"), 0o644)
}

// LoadPanelPriority returns (value, true) when a previously persisted
// priority exists and parses, (0, false) otherwise.
func LoadPanelPriority() (int, bool) {
	b, err := os.ReadFile(panelDNATPriorityPath)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, false
	}
	return n, true
}

// PanelStartupPriority resolves the priority to use when the daemon
// re-applies cpanel DNAT autonomously (RestoreOnStartup, failsafe
// Recover). Preference order: persisted state file → env var
// NFT_PANEL_DNAT_PRIORITY (parsed as signed int) → default -101. The
// env-var arm is kept for emergency override even though normal operation
// goes through the persisted state file.
func PanelStartupPriority() int {
	if n, ok := LoadPanelPriority(); ok {
		return n
	}
	if v := strings.TrimSpace(os.Getenv("NFT_PANEL_DNAT_PRIORITY")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return defaultPanelDNATPriority
}

// panelDNATModePath records the --mode the panel DNAT was last turned on
// with (auto, chain-imunify, direct-cpsrvd, fallback), next to its priority:
// a bare `panel on` re-uses both, and `panel status` reports it (the mode is
// not visible in the installed chain).
var panelDNATModePath = "/var/lib/cfm/dnat_panel_mode"

// panelModes are the --mode values `panel on` accepts.
var panelModes = map[string]bool{"auto": true, "chain-imunify": true, "direct-cpsrvd": true, "fallback": true}

// PersistPanelMode writes the mode panel DNAT was turned on with.
func PersistPanelMode(mode string) error {
	if err := os.MkdirAll(filepath.Dir(panelDNATModePath), cfmStateDirMode); err != nil {
		return err
	}
	return os.WriteFile(panelDNATModePath, []byte(mode+"\n"), 0o644)
}

// LoadPanelMode returns (mode, true) when a known mode was persisted.
func LoadPanelMode() (string, bool) {
	b, err := os.ReadFile(panelDNATModePath)
	if err != nil {
		return "", false
	}
	m := strings.TrimSpace(string(b))
	if !panelModes[m] {
		return "", false
	}
	return m, true
}

// savedPriorityOK / savedModeOK: the file is absent, or present with a value
// LoadPanelPriority / LoadPanelMode accept (false = present but unusable).
func savedPriorityOK() bool {
	if _, err := os.Stat(panelDNATPriorityPath); os.IsNotExist(err) {
		return true
	}
	_, ok := LoadPanelPriority()
	return ok
}

func savedModeOK() bool {
	if _, err := os.Stat(panelDNATModePath); os.IsNotExist(err) {
		return true
	}
	_, ok := LoadPanelMode()
	return ok
}

// LoadIntent returns the persisted intent for the given scope. `present`
// is false when the file does not exist; callers should treat that as
// "no intent recorded yet" and default to OFF.
func LoadIntent(scope DNATScope) (enabled bool, present bool) {
	b, err := os.ReadFile(intentPath(scope))
	if err != nil {
		return false, false
	}
	v := strings.TrimSpace(strings.ToLower(string(b)))
	switch v {
	case "1", "true", "on", "forced":
		return true, true
	default:
		return false, true
	}
}

// LastTransition captures the most recent ON/OFF transition recorded by
// LogTransition. It is exposed so the `cfm dnat` and `cfm dnat cpanel`
// status commands can show what just happened without grepping logs.
type LastTransition struct {
	At     time.Time
	State  string // "ON" or "OFF"
	Action string // manual | startup | startup-timeout | failsafe-off | failsafe-recover
	Reason string
}

var (
	transitionMu sync.RWMutex
	transitions  = map[DNATScope]LastTransition{}
)

// GetLastTransition returns the most recent transition for the given scope.
func GetLastTransition(scope DNATScope) LastTransition {
	transitionMu.RLock()
	defer transitionMu.RUnlock()
	return transitions[scope]
}

// LogTransition records a single state-change line with a discoverable tag.
// Every DNAT state change — manual CLI, startup restore, failsafe off,
// failsafe recover — flows through this helper so a single
// `grep dnat /var/log/cfm/*` reconstructs the full timeline.
func LogTransition(scope DNATScope, state, action, reason string) {
	transitionMu.Lock()
	transitions[scope] = LastTransition{
		At:     time.Now().UTC(),
		State:  state,
		Action: action,
		Reason: reason,
	}
	transitionMu.Unlock()
	if reason == "" {
		logging.Logf("[dnat] scope=%s state=%s action=%s", scope, state, action)
		return
	}
	logging.Logf("[dnat] scope=%s state=%s action=%s reason=%q", scope, state, action, reason)
}

// ProbeResult captures the outcome of the most recent edge-health probe.
type ProbeResult struct {
	At     time.Time
	OK     bool
	Reason string
}

var (
	probeMu     sync.RWMutex
	lastProbes  = map[DNATScope]ProbeResult{}
	probeClient = newProbeHTTPClient()
)

// GetLastProbe returns the most recent probe outcome for the given scope.
func GetLastProbe(scope DNATScope) ProbeResult {
	probeMu.RLock()
	defer probeMu.RUnlock()
	return lastProbes[scope]
}

func recordProbe(scope DNATScope, ok bool, reason string) {
	probeMu.Lock()
	lastProbes[scope] = ProbeResult{At: time.Now().UTC(), OK: ok, Reason: reason}
	probeMu.Unlock()
}

// StateSnapshot captures the daemon's view of one DNAT scope. It is the
// payload of /api/v1/dnat/state — the CLI status command runs in a
// separate process from the daemon, so the in-process transition/probe
// maps are otherwise invisible.
type StateSnapshot struct {
	Scope          string         `json:"scope"`
	LastTransition LastTransition `json:"last_transition"`
	LastProbe      ProbeResult    `json:"last_probe"`
}

// SnapshotScope returns the daemon's in-memory state for one scope. Safe
// to call concurrently with LogTransition / recordProbe.
func SnapshotScope(scope DNATScope) StateSnapshot {
	return StateSnapshot{
		Scope:          string(scope),
		LastTransition: GetLastTransition(scope),
		LastProbe:      GetLastProbe(scope),
	}
}

func newProbeHTTPClient() *http.Client {
	return &http.Client{ // clihttp-exception: probes the edge's own listener, not the daemon API
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:   true,
			DialContext:         (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext,
			TLSHandshakeTimeout: 800 * time.Millisecond,
		},
		Timeout: 1500 * time.Millisecond,
	}
}

// EdgePort describes one local edge listener to probe.
type EdgePort struct {
	Port    int
	TLS     bool
	Healthz bool // when true, /__ssl_debug is GET-tested on this port in addition to TCP-dial.
}

// WebEdgePorts returns the two edge proxy listener ports that web DNAT
// redirects to: 9080 (HTTP) and 9043 (HTTPS). Both serve /__ssl_debug.
func WebEdgePorts() []EdgePort {
	return []EdgePort{
		{Port: getenvInt("HTTP_PORT", 9080), TLS: false, Healthz: true},
		{Port: getenvInt("HTTPS_PORT", 9043), TLS: true, Healthz: true},
	}
}

// CPanelEdgePorts returns the panel listener ports plus a healthz-probe on the
// canonical /__ssl_debug endpoint. The panel listener configs do not expose
// /__ssl_debug themselves, but they share the same Lua subsystem as the main
// 9080/9043 server — if Lua is broken, the panel paths are broken too (not the other way
// round: what fails on a panel port is panel_front_door.go's to find). So
// each panel port is TCP-dialed and the canonical health endpoint is
// additionally hit once via 9080/9043.
func CPanelEdgePorts() []EdgePort {
	out := make([]EdgePort, 0, len(panelProbePorts)+2)
	for _, p := range panelProbePorts {
		out = append(out, EdgePort{Port: p, TLS: false, Healthz: false})
	}
	out = append(out,
		EdgePort{Port: getenvInt("HTTP_PORT", 9080), TLS: false, Healthz: true},
		EdgePort{Port: getenvInt("HTTPS_PORT", 9043), TLS: true, Healthz: true},
	)
	return out
}

// probeEdgeHealthy returns ok=true only when every listed port accepts a TCP
// connection AND every port marked Healthz returns HTTP 200 for
// /__ssl_debug, and the daemon's served-certificate guard has not found every
// name wrong (SetServedCertsWrong). The edge says 503 there with own=on
// (docs/ssl-collector.md "Phase 4c") when its native certificate store
// cannot serve the node. On failure it returns a single human-readable reason
// describing the first failing step (e.g. `tcp:127.0.0.1:9043 err=...`,
// `https:9043 status=502`). The result is also stashed for status output.
//
// This works identically for every edge engine since each exposes
// /__ssl_debug on 127.0.0.1:9080 and :9043.
func probeEdgeHealthy(ctx context.Context, scope DNATScope, ports []EdgePort) (ok bool, reason string) {
	if len(ports) == 0 {
		recordProbe(scope, true, "")
		return true, ""
	}
	dialer := net.Dialer{Timeout: 300 * time.Millisecond}
	for _, p := range ports {
		addr := fmt.Sprintf("127.0.0.1:%d", p.Port)
		c, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			r := fmt.Sprintf("tcp:%s err=%v", addr, err)
			recordProbe(scope, false, r)
			return false, r
		}
		_ = c.Close()
	}
	for _, p := range ports {
		if !p.Healthz {
			continue
		}
		scheme := "http"
		if p.TLS {
			scheme = "https"
		}
		url := fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, p.Port, edgeHealthPath)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			r := fmt.Sprintf("%s:%d req-build err=%v", scheme, p.Port, err)
			recordProbe(scope, false, r)
			return false, r
		}
		resp, err := probeClient.Do(req)
		if err != nil {
			r := fmt.Sprintf("%s:%d err=%v", scheme, p.Port, err)
			recordProbe(scope, false, r)
			return false, r
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			r := fmt.Sprintf("%s:%d status=%d", scheme, p.Port, resp.StatusCode)
			if resp.StatusCode == http.StatusServiceUnavailable {
				// own=on (phase 4c): the edge's own word that its certificate
				// store cannot serve
				r += nativeOwnReason(string(body))
			}
			recordProbe(scope, false, r)
			return false, r
		}
	}
	if r := ServedCertsWrong(); r != "" {
		recordProbe(scope, false, r)
		return false, r
	}
	recordProbe(scope, true, "")
	return true, ""
}

// nativeOwnReason is " native_own=<word>" from /__ssl_debug's body, or "".
func nativeOwnReason(body string) string {
	for _, line := range strings.Split(body, "\n") {
		switch line {
		case "native_own=breaker", "native_own=empty", "native_own=damaged":
			return " " + line
		}
	}
	return ""
}

// servedCertsWrong is why the edge's certificates are wrong for every name
// asked, "" while they are not known to be.
var servedCertsWrong atomic.Pointer[string]

// servedCertsWrongPath keeps it over a daemon restart: /__ssl_debug says 200
// in this very case, so RestoreOnStartup would put the edge back in the path
// minutes before the guard can find it wrong again.
var servedCertsWrongPath = "/var/lib/cfm/served_certs_wrong"

// SetServedCertsWrong tells the health probe of this process (the daemon's)
// that the edge serves a wrong certificate for every name it was asked for
// (apiserver's served-certificate guard), or, with "", that it no longer
// does. The probe then fails, so the failsafe turns the DNAT off, and on
// again once it is cleared.
// It is also written to disk, for LoadServedCertsWrong.
func SetServedCertsWrong(reason string) {
	servedCertsWrong.Store(&reason)
	var err error
	if reason == "" {
		if err = os.Remove(servedCertsWrongPath); os.IsNotExist(err) {
			err = nil
		}
	} else if err = os.MkdirAll(filepath.Dir(servedCertsWrongPath), cfmStateDirMode); err == nil {
		err = os.WriteFile(servedCertsWrongPath, []byte(reason+"\n"), 0o600)
	}
	if err != nil {
		logging.Logf("[dnat] the served-certificate verdict is not kept over a restart: %v", err)
	}
}

// LoadServedCertsWrong takes back what the daemon before this one said, and
// returns it. Before RestoreOnStartup.
func LoadServedCertsWrong() string {
	b, err := os.ReadFile(servedCertsWrongPath)
	if err != nil {
		if !os.IsNotExist(err) {
			logging.Logf("[dnat] the served-certificate verdict of the last run cannot be read: %v", err)
		}
		return ""
	}
	reason := strings.TrimSpace(string(b))
	if reason != "" {
		servedCertsWrong.Store(&reason)
	}
	return reason
}

// ServedCertsWrong is what SetServedCertsWrong last said.
func ServedCertsWrong() string {
	if p := servedCertsWrong.Load(); p != nil {
		return *p
	}
	return ""
}
