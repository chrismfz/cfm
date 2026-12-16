package healthcli

import (
	"bytes"
	"cfm/internal/healthmodel"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHealthCommandOutputs_Table(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/snapshot" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schema_version":"health.snapshot.v1","node_id":"n1","generated_at":"2026-04-28T00:00:00Z","snapshot":{"node_id":"n1","hostname":"host1","collected_at":"2026-04-28T00:00:00Z","load1":1.2,"ram_used_pct":30,"disk_root_pct":40,"disk_tmp_pct":10,"temp_max_c":55,"rx_mbps":1.1,"tx_mbps":2.2}}`))
	}))
	defer srv.Close()

	tests := []struct {
		name     string
		args     []string
		wantAll  []string
		wantNone []string
	}{
		{
			name:     "cfm health summary",
			args:     nil,
			wantAll:  []string{"Node: host1", "Host", "Runtime", "Disk", "Network", "CFM", "CFM daemon: down", "Service: unknown"},
			wantNone: []string{"[cfm health watch]", "  DNAT: unknown"},
		},
		{
			name:     "cfm health json",
			args:     []string{"json"},
			wantAll:  []string{"\"schema_version\": \"health.snapshot.v1\"", "\"snapshot\"", "\"hostname\": \"host1\""},
			wantNone: []string{"Node: host1"},
		},
		{
			name:    "cfm health watch --interval (one shot for test)",
			args:    []string{"watch", "--interval=2s", "--once"},
			wantAll: []string{"[cfm health watch] interval=2s", "host=host1", "load=1.20"},
		},
		{
			name:    "cfm health live falls back to watch when no TTY",
			args:    []string{"live"},
			wantAll: []string{"[cfm health watch] interval=5s", "host=host1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runWithCapturedStdout(func() error {
				return Run(srv.URL, tc.args)
			})
			if err != nil {
				t.Fatalf("Run error: %v", err)
			}

			for _, want := range tc.wantAll {
				if !strings.Contains(out, want) {
					t.Fatalf("expected output to contain %q\noutput:\n%s", want, out)
				}
			}
			for _, unwanted := range tc.wantNone {
				if strings.Contains(out, unwanted) {
					t.Fatalf("expected output to not contain %q\noutput:\n%s", unwanted, out)
				}
			}
		})
	}
}

func TestHealthSummaryNetworkRendersConntrackWithoutBandwidth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/snapshot" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version":"health.snapshot.v1",
			"node_id":"n1",
			"collected_at":"2026-04-28T00:00:00Z",
			"host":{"hostname":"host1"},
			"disk":{},
			"services":[],
			"cfm_metrics":{},
			"network":{"bandwidth_in_bps":1048576,"bandwidth_out_bps":2097152,"conntrack_count":2303,"conntrack_max":1548288,"conntrack_usage_pct":0.14874},
			"runtime":{}
		}`))
	}))
	defer srv.Close()

	out, err := runWithCapturedStdout(func() error {
		return Run(srv.URL, []string{"--no-color"})
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if strings.Contains(out, "Bandwidth:") {
		t.Fatalf("expected Bandwidth line to be absent, got:\n%s", out)
	}
	if !strings.Contains(out, "Conntrack: 2303 / 1548288 (0%)") {
		t.Fatalf("expected Conntrack line, got:\n%s", out)
	}
}

func TestHealthSummaryIngestSocketLiveRendersOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/snapshot" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version":"health.snapshot.v1",
			"node_id":"n1",
			"collected_at":"2026-04-28T00:00:00Z",
			"host":{"hostname":"host1"},
			"disk":{},
			"services":[],
			"cfm_metrics":{},
			"network":{},
			"runtime":{"ingest_socket_path":"/run/cfm/ingest.sock","ingest_socket_status":"live"}
		}`))
	}))
	defer srv.Close()

	out, err := runWithCapturedStdout(func() error {
		return Run(srv.URL, []string{"--no-color", "--debug-runtime"})
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	want := "[OK]  Using ingest socket /run/cfm/ingest.sock - Live"
	if !strings.Contains(out, want) {
		t.Fatalf("expected output to contain %q\noutput:\n%s", want, out)
	}
}

func TestHealthSummaryIngestSocketMissingStatusWarnsInsteadOfUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/snapshot" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version":"health.snapshot.v1",
			"node_id":"n1",
			"collected_at":"2026-04-28T00:00:00Z",
			"host":{"hostname":"host1"},
			"disk":{},
			"services":[],
			"cfm_metrics":{},
			"network":{},
			"runtime":{"ingest_socket_path":"/run/cfm/ingest.sock"}
		}`))
	}))
	defer srv.Close()

	out, err := runWithCapturedStdout(func() error {
		return Run(srv.URL, []string{"--no-color", "--debug-runtime"})
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	want := "[WARN]  Health daemon snapshot is missing runtime socket fields; restart cfm service or upgrade daemon"
	if !strings.Contains(out, want) {
		t.Fatalf("expected output to contain %q\noutput:\n%s", want, out)
	}
	unwanted := "Using ingest socket /run/cfm/ingest.sock - Unknown"
	if strings.Contains(out, unwanted) {
		t.Fatalf("expected output to not contain %q\noutput:\n%s", unwanted, out)
	}
}

func TestHealthSummaryIngestSocketUsesAuthoritativeSourceWhenStatusEmpty(t *testing.T) {
	now := time.Now().Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/snapshot" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
			"schema_version":"health.snapshot.v1",
			"node_id":"n1",
			"collected_at":"2026-04-28T00:00:00Z",
			"host":{"hostname":"host1"},
			"disk":{},
			"services":[],
			"cfm_metrics":{},
			"network":{},
			"runtime":{
				"ingest_socket_path":"/run/cfm/ingest.sock",
				"ingest_source_active":"socket",
				"ingest_source_sock_listening":true,
				"ingest_source_last_received_unix":%d
			}
		}`, now)
	}))
	defer srv.Close()

	out, err := runWithCapturedStdout(func() error {
		return Run(srv.URL, []string{"--no-color", "--debug-runtime"})
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	want := "[OK]  Using ingest socket /run/cfm/ingest.sock - Live"
	if !strings.Contains(out, want) {
		t.Fatalf("expected output to contain %q\noutput:\n%s", want, out)
	}
	if strings.Contains(out, "[WARN]  Using ingest socket") {
		t.Fatalf("expected authoritative socket/listening source not to warn\noutput:\n%s", out)
	}
}

func TestHealthSummaryIncludesChallengeFlowReadiness(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/snapshot" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version":"health.snapshot.v1",
			"node_id":"n1",
			"collected_at":"2026-04-28T00:00:00Z",
			"host":{"hostname":"host1"},
			"disk":{},
			"services":[
				{"name":"cfm-edge","active":true,"enabled":true,"state":"active"},
				{"name":"openresty","active":false,"enabled":true,"state":"inactive"}
			],
			"cfm_metrics":{},
			"network":{},
			"runtime":{
				"edge_service":"cfm-edge",
				"dnat_frontend":"cfm-edge",
				"challenge_flow_state":"OK",
				"challenge_flow_code":"ok",
				"challenge_flow_reason":"challenge flow ready"
			}
		}`))
	}))
	defer srv.Close()

	out, err := runWithCapturedStdout(func() error {
		return Run(srv.URL, []string{"--no-color"})
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	for _, want := range []string{"Web stack - Edge Interceptor [OK]", "[OK]  Challenge flow readiness: OK challenge flow ready"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected health summary to contain %q\noutput:\n%s", want, out)
		}
	}
}

func TestRuntimeSectionIncludesEdgeUpstreamAndWarningWithoutTopLevelDNAT(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Runtime.DNATEnabled = "on"
	s.Modern.Runtime.DNATFrontend = "cfm-edge"
	s.Modern.Runtime.DNATConfidence = "low"
	s.Modern.Runtime.FrontendWorking = "working"
	s.Modern.Runtime.EdgeService = "cfm-edge"
	s.Modern.Runtime.EdgeStatus = "active"
	s.Modern.Runtime.EdgeConfidence = "high"
	s.Modern.Runtime.EdgeReasonCode = "dnat_targets_owner"
	s.Modern.Runtime.UpstreamService = "nginx"
	s.Modern.Runtime.UpstreamStatus = "active"
	s.Modern.Runtime.UpstreamConfidence = "high"
	s.Modern.Runtime.UpstreamReasonCode = "ports_80_443"
	s.Modern.Runtime.DNATWarning = "ambiguous ownership: cfm-edge(score=5), nginx(score=4)"

	out, err := runWithCapturedStdout(func() error {
		printRuntimeSection(s, cliOptions{NoColor: true, DebugRuntime: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printRuntimeSection error: %v", err)
	}
	if strings.Contains(out, "\n  DNAT: on\n") {
		t.Fatalf("expected no top-level DNAT output, got:\n%s", out)
	}
	if strings.Contains(out, "Frontend:") {
		t.Fatalf("expected explicit frontend line to be omitted, got:\n%s", out)
	}
	if !strings.Contains(out, "Edge: cfm-edge (confidence=high, via dnat_targets_owner)") {
		t.Fatalf("expected edge role output, got:\n%s", out)
	}
	if !strings.Contains(out, "Upstream: nginx (port 80/443, confidence=high, via ports_80_443)") {
		t.Fatalf("expected upstream role output, got:\n%s", out)
	}
	if !strings.Contains(out, "Warning: ambiguous ownership") {
		t.Fatalf("expected warning output, got:\n%s", out)
	}
}

func TestRuntimeSectionOmitsFrontendDegradedReasonLine(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Runtime.DNATEnabled = "on"
	s.Modern.Runtime.DNATFrontend = "openresty"
	s.Modern.Runtime.DNATConfidence = "high"
	s.Modern.Runtime.FrontendWorking = "degraded"
	s.Modern.Runtime.FrontendReason = "listener missing on :443"
	s.Modern.Runtime.DNATWarning = "ambiguous ownership: openresty(score=6), nginx(score=6)"

	out, err := runWithCapturedStdout(func() error {
		printRuntimeSection(s, cliOptions{NoColor: true, DebugRuntime: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printRuntimeSection error: %v", err)
	}
	if strings.Contains(out, "Frontend:") {
		t.Fatalf("expected no explicit frontend line, got:\n%s", out)
	}
	if strings.Contains(out, "Warning:") {
		t.Fatalf("expected warning to be suppressed when confidence is high, got:\n%s", out)
	}
}

func TestCollectWebStackRowsExcludesNginx(t *testing.T) {
	s := parsedSnapshot{
		Modern: modernSample{
			Services: []serviceStatus{
				{Name: "cfm-edge", State: "active", Active: true, Enabled: true},
				{Name: "openresty", State: "inactive", Active: false, Enabled: true}, // no longer an edge
				{Name: "nginx", State: "active", Active: true, Enabled: true},
			},
		},
	}
	rows := collectWebStackRows(s)
	if len(rows) != 1 {
		t.Fatalf("expected 1 web stack row, got %d", len(rows))
	}
	if rows[0].Name != "cfm-edge" || rows[0].State != "active" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestWebStackStatusUsesDetectedEdge(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Runtime.EdgeService = "cfm-edge"
	s.Modern.Runtime.DNATFrontend = "cfm-edge"
	s.Modern.Runtime.DNATEnabled = "on"
	s.Modern.Runtime.PanelDNATEnabled = "on"
	s.Modern.Runtime.ChallengeFlowState = "OK"
	s.Modern.Runtime.ChallengeFlowCode = "ok"
	s.Modern.Runtime.ChallengeFlowReason = "challenge flow ready"
	s.Modern.Services = []serviceStatus{
		{Name: "cfm-edge", State: "active", Active: true, Enabled: true},
		{Name: "openresty", State: "inactive", Active: false, Enabled: true},
	}

	out, err := runWithCapturedStdout(func() error {
		printWebStackSection(s, cliOptions{NoColor: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printWebStackSection error: %v", err)
	}
	if !strings.Contains(out, "Web stack - Edge Interceptor [OK]") {
		t.Fatalf("expected OK web stack when selected edge is active, got:\n%s", out)
	}
	for _, want := range []string{"[OK]  Web Traffic DNAT: on", "[OK]  Panel Traffic DNAT: on", "[OK]  Challenge flow readiness: OK challenge flow ready"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected web stack summary to include %q under Edge Interceptor, got:\n%s", want, out)
		}
	}
	webDnatIdx := strings.Index(out, "Web Traffic DNAT")
	panelDnatIdx := strings.Index(out, "Panel Traffic DNAT")
	edgeIdx := strings.Index(out, "cfm-edge: enabled")
	if webDnatIdx < 0 || panelDnatIdx < 0 || edgeIdx < 0 || webDnatIdx > edgeIdx || panelDnatIdx > edgeIdx {
		t.Fatalf("expected DNAT subchecks before service rows, got:\n%s", out)
	}
}

func TestWebStackStatusIgnoresIdleAlternateEngine(t *testing.T) {
	// A node fronts traffic with exactly one edge engine; the other lingers as
	// a disabled leftover. Only the ACTIVE edge's state may drive the badge.
	tests := []struct {
		name         string
		edgeService  string
		dnatFrontend string
		rows         []serviceStatus
		want         healthLabelRank
	}{
		{
			// The live bug: cfm-edge is the edge and healthy, openresty is a
			// disabled leftover reporting state=failed. Must stay OK, not CRIT.
			name:        "idle alternate failed does not crit",
			edgeService: "cfm-edge",
			rows: []serviceStatus{
				{Name: "cfm-edge", State: "active", Active: true, Enabled: true},
				{Name: "openresty", State: "failed"},
			},
			want: okLabel,
		},
		{
			name:        "idle alternate inactive does not warn",
			edgeService: "cfm-edge",
			rows: []serviceStatus{
				{Name: "cfm-edge", State: "active", Active: true, Enabled: true},
				{Name: "openresty", State: "inactive"},
			},
			want: okLabel,
		},
		{
			// The active edge itself failing must still surface as CRIT.
			name:        "active edge failed crits",
			edgeService: "cfm-edge",
			rows: []serviceStatus{
				{Name: "cfm-edge", State: "failed"},
				{Name: "openresty", State: "inactive"},
			},
			want: critLabel,
		},
		{
			name:        "active edge inactive warns",
			edgeService: "cfm-edge",
			rows: []serviceStatus{
				{Name: "cfm-edge", State: "inactive"},
				{Name: "openresty", State: "inactive"},
			},
			want: warnLabel,
		},
		{
			// edge_service empty; DNAT frontend resolves the active edge.
			name:         "dnat frontend fallback picks active edge",
			dnatFrontend: "openresty",
			rows: []serviceStatus{
				{Name: "cfm-edge", State: "failed"},
				{Name: "openresty", State: "active", Active: true, Enabled: true},
			},
			want: okLabel,
		},
		{
			// Neither edge_service nor DNAT frontend resolves: fail safe and let
			// any bad state through (can't tell which row is the live one).
			name: "unknown edge fails safe to crit",
			rows: []serviceStatus{
				{Name: "cfm-edge", State: "failed"},
				{Name: "openresty", State: "inactive"},
			},
			want: critLabel,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := webStackStatus(tc.rows, tc.edgeService, tc.dnatFrontend); got != tc.want {
				t.Fatalf("webStackStatus=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestChallengeFlowReadinessLabels(t *testing.T) {
	tests := []struct {
		name      string
		state     string
		wantLabel healthLabelRank
		wantText  string
	}{
		{name: "ok", state: "OK", wantLabel: okLabel, wantText: "OK ready"},
		{name: "warn", state: "WARN", wantLabel: warnLabel, wantText: "WARN ready"},
		{name: "fail", state: "FAIL", wantLabel: critLabel, wantText: "FAIL ready"},
		{name: "unknown bad state", state: "BROKEN", wantLabel: critLabel, wantText: "BROKEN ready"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotLabel, gotText, ok := challengeFlowReadiness(tc.state, "ok", "ready")
			if !ok {
				t.Fatalf("challengeFlowReadiness returned ok=false")
			}
			if gotLabel != tc.wantLabel || gotText != tc.wantText {
				t.Fatalf("challengeFlowReadiness(%q)=(%v, %q), want (%v, %q)", tc.state, gotLabel, gotText, tc.wantLabel, tc.wantText)
			}
		})
	}
}

func TestRuntimeCompactWebStackExcludesNginx(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Services = []serviceStatus{
		{Name: "cfm-edge", State: "active", Active: true, Enabled: true},
		{Name: "openresty", State: "active", Active: true, Enabled: true},
		{Name: "nginx", State: "active", Active: true, Enabled: true},
	}

	out, err := runWithCapturedStdout(func() error {
		printRuntimeSection(s, cliOptions{NoColor: true, Compact: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printRuntimeSection error: %v", err)
	}
	if strings.Contains(out, "nginx:") {
		t.Fatalf("expected compact web stack to exclude nginx, got:\n%s", out)
	}
}

func TestRuntimeSectionShowsSubcheckWarningsWhenDegraded(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Runtime.BridgeSocketStatus = "warn"
	s.Modern.Runtime.BridgeSocketReason = "decision path timeout"
	s.Modern.Runtime.BridgeSocketLatencyMs = 1201
	s.Modern.Runtime.ChallengeListenerStatus = "fail"
	s.Modern.Runtime.ChallengeListenerReason = "connection refused"
	s.Modern.Runtime.SSLCollectorStatus = "auth"

	out, err := runWithCapturedStdout(func() error {
		printRuntimeSection(s, cliOptions{NoColor: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printRuntimeSection error: %v", err)
	}
	for _, want := range []string{"Warning (bridge_socket): decision path timeout (latency=1201ms)", "Warning (challenge_listener): connection refused", "Warning (sslcollector): auth"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}

func runWithCapturedStdout(fn func() error) (string, error) {
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer r.Close()

	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String(), runErr
}

func TestHealthLabelUnknownIsNeutral(t *testing.T) {
	tests := []string{"", "unknown", "n/a", "UNKNOWN", " N/A "}
	for _, tc := range tests {
		if got := healthLabel(tc); got != okLabel {
			t.Fatalf("healthLabel(%q)=%v, want %v", tc, got, okLabel)
		}
	}
}

func TestStorageOptionalSubsystemNotPresent(t *testing.T) {
	s := parsedSnapshot{
		Modern: modernSample{},
		RawMap: map[string]any{
			"smart_health":  "ok",
			"disk_wearout":  "ok",
			"mdadm_health":  "degraded",
			"zfs_health":    "degraded",
			"mdadm_present": false,
			"zfs_present":   false,
		},
	}

	out, err := runWithCapturedStdout(func() error {
		printStorageSection(s, cliOptions{NoColor: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printStorageSection error: %v", err)
	}
	if !strings.Contains(out, "Storage health [OK]") {
		t.Fatalf("expected overall storage status to remain OK for absent optional subsystems, got:\n%s", out)
	}
	if !strings.Contains(out, "[OK]  MDADM RAID: not present") || !strings.Contains(out, "ZFS: not present") {
		t.Fatalf("expected explicit not-present labels, got:\n%s", out)
	}
}

func TestStorageSectionPrintsMDADMRAIDNormalLine(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Disk.SmartHealth = "ok"
	s.Modern.Disk.DiskWearout = "ok"
	s.Modern.Disk.MDADM = healthmodel.MDADMStatus{Status: "clean"}
	s.Modern.Disk.ZFSHealth = "ok"

	out, err := runWithCapturedStdout(func() error {
		printStorageSection(s, cliOptions{NoColor: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printStorageSection error: %v", err)
	}
	if !strings.Contains(out, "[OK]  MDADM RAID: normal") {
		t.Fatalf("expected mdadm RAID status line with OK badge, got:\n%s", out)
	}
}

func TestStorageSectionPrintsMDADMRAIDStatusLine(t *testing.T) {
	s := parsedSnapshot{}
	s.Modern.Disk.SmartHealth = "ok"
	s.Modern.Disk.DiskWearout = "ok"
	s.Modern.Disk.MDADM = healthmodel.MDADMStatus{
		Status: "resync",
		Arrays: []healthmodel.MDADMArray{{
			Name:          "md0",
			ProgressPhase: "resync",
			ProgressPct:   42.5,
		}},
	}
	s.Modern.Disk.ZFSHealth = "ok"

	out, err := runWithCapturedStdout(func() error {
		printStorageSection(s, cliOptions{NoColor: true})
		return nil
	})
	if err != nil {
		t.Fatalf("printStorageSection error: %v", err)
	}
	if !strings.Contains(out, "Storage health [WARN]") {
		t.Fatalf("expected overall storage warning for syncing mdadm, got:\n%s", out)
	}
	if !strings.Contains(out, "[WARN]  MDADM RAID: syncing [RESYNC]") {
		t.Fatalf("expected mdadm RAID status line with warning badge, got:\n%s", out)
	}
}

// Panel DNAT is opt-in per node: off without a saved ON intent is a choice
// (it read CRIT on every node that never turned it on), off WITH the intent
// is the failsafe holding it and warns, and an unread state never reads OK.
func TestPanelDNATLabel(t *testing.T) {
	cases := []struct {
		state    string
		intentOn bool
		want     healthLabelRank
		text     string
	}{
		{"on", true, okLabel, "on"},
		{"on", false, okLabel, "on"},
		{"off", false, okLabel, "off (not enabled on this node)"},
		{"off", true, warnLabel, "saved intent is ON"},
		{"unavailable", false, warnLabel, "unavailable"},
		{"unknown", true, warnLabel, "unknown"},
	}
	for _, c := range cases {
		got, text := panelDNATLabel(c.state, c.intentOn)
		if got != c.want || !strings.Contains(text, c.text) {
			t.Errorf("panelDNATLabel(%q, %v) = %v %q, want %v containing %q", c.state, c.intentOn, got, text, c.want, c.text)
		}
	}
}

// The printed line takes the saved intent into account; web DNAT keeps its
// own label (off is still CRIT there).
func TestPrintDNATSubchecks_PanelOffIsNotCritical(t *testing.T) {
	old := panelDNATIntentOn
	t.Cleanup(func() { panelDNATIntentOn = old })
	for _, tc := range []struct {
		intent bool
		want   string
	}{
		{false, "[OK]  Panel Traffic DNAT: off (not enabled on this node)"},
		{true, "[WARN]  Panel Traffic DNAT: off while its saved intent is ON"},
	} {
		panelDNATIntentOn = func() bool { return tc.intent }
		out, err := runWithCapturedStdout(func() error {
			printDNATSubchecks("off", "off", cliOptions{NoColor: true})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("intent=%v: missing %q in:\n%s", tc.intent, tc.want, out)
		}
		if !strings.Contains(out, "[CRIT]  Web Traffic DNAT: off") {
			t.Errorf("web DNAT off must stay CRIT:\n%s", out)
		}
	}
}
