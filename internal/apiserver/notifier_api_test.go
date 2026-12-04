package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/notify"
	webdet "cfm/internal/webdetector"
)

func adminCtx(r *http.Request) *http.Request {
	ctx := context.WithValue(r.Context(), webdet.CtxAuthnKey{}, true)
	ctx = context.WithValue(ctx, webdet.CtxRoleKey{}, webdet.CtxRoleAdmin)
	return r.WithContext(ctx)
}

func TestNotifierConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	putBody := map[string]any{
		"config": map[string]any{
			"notifier":  map[string]any{"enabled": true, "default_cooldown": "3m"},
			"dedupe":    map[string]any{"key": "{{.Kind}}", "cooldown": "1m"},
			"channels":  []map[string]any{{"id": "ops", "type": "slack", "enabled": true, "webhook_url": "https://example.test/hook"}},
			"detectors": map[string]any{"mysql": map[string]any{"notify": true, "channels": []string{"ops"}}},
		},
	}
	buf, _ := json.Marshal(putBody)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/notifier/config", bytes.NewReader(buf))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rr.Code, rr.Body.String())
	}

	if _, err := filepath.Abs(filepath.Join(dir, "notify.conf")); err != nil {
		t.Fatal(err)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/config", nil)
	getRR := httptest.NewRecorder()
	mux.ServeHTTP(getRR, adminCtx(getReq))
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", getRR.Code, getRR.Body.String())
	}
	if !bytes.Contains(getRR.Body.Bytes(), []byte(`"ops"`)) {
		t.Fatalf("expected channel in GET response: %s", getRR.Body.String())
	}
}

func TestNotifierBackupsListDiffRestore(t *testing.T) {
	dir := t.TempDir()
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	save := func(cooldown string) {
		putBody := map[string]any{
			"config": map[string]any{
				"notifier": map[string]any{"enabled": true, "default_cooldown": cooldown},
			},
		}
		buf, _ := json.Marshal(putBody)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/notifier/config", bytes.NewReader(buf))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, adminCtx(req))
		if rr.Code != http.StatusOK {
			t.Fatalf("PUT status=%d body=%s", rr.Code, rr.Body.String())
		}
	}

	save("1m")
	save("2m")

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/backups", nil)
	listRR := httptest.NewRecorder()
	mux.ServeHTTP(listRR, adminCtx(listReq))
	if listRR.Code != http.StatusOK {
		t.Fatalf("backups list status=%d body=%s", listRR.Code, listRR.Body.String())
	}
	var listPayload struct {
		Backups []struct {
			ID string `json:"id"`
		} `json:"backups"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listPayload); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listPayload.Backups) == 0 || strings.TrimSpace(listPayload.Backups[0].ID) == "" {
		t.Fatalf("expected at least one backup id: %s", listRR.Body.String())
	}
	backupID := listPayload.Backups[0].ID

	diffReq := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/backups/diff?id="+backupID, nil)
	diffRR := httptest.NewRecorder()
	mux.ServeHTTP(diffRR, adminCtx(diffReq))
	if diffRR.Code != http.StatusOK {
		t.Fatalf("backups diff status=%d body=%s", diffRR.Code, diffRR.Body.String())
	}
	if !strings.Contains(diffRR.Body.String(), "\"diff\"") {
		t.Fatalf("expected diff payload, got: %s", diffRR.Body.String())
	}

	restoreBody := []byte(`{"id":"` + backupID + `"}`)
	restoreReq := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/backups/restore", bytes.NewReader(restoreBody))
	restoreRR := httptest.NewRecorder()
	mux.ServeHTTP(restoreRR, adminCtx(restoreReq))
	if restoreRR.Code != http.StatusOK {
		t.Fatalf("restore status=%d body=%s", restoreRR.Code, restoreRR.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "notify.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "default_cooldown = 1m") {
		t.Fatalf("restore did not roll back content:\n%s", string(raw))
	}
}

func TestNotifierConfigRequiresAdmin(t *testing.T) {
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/config", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected forbidden, got %d", rr.Code)
	}
}

func TestNotifierConfigMutationsPreserveUnknownAndRequireExplicitDeletes(t *testing.T) {
	dir := t.TempDir()
	initial := strings.TrimSpace(`
# preamble-preserved
[channel "ops"]
enabled = true
type = smtp
host = smtp.example.test
user = keep-user
pass = keep-pass
custom_channel_key = keep-me

[detector "mysql"]
notify = true
channels = ops
custom_detector_key = keep-det

[detector "ssh"]
notify = true
channels = ops
`) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "notify.conf"), []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	// 1) Partial channel/detector edits should not implicitly delete missing fields.
	putBody := map[string]any{
		"channel_mutations": []map[string]any{
			{"id": "ops", "host": "smtp2.example.test"},
		},
		"detector_mutations": []map[string]any{
			{"name": "mysql", "notify": false},
		},
	}
	buf, _ := json.Marshal(putBody)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/notifier/config", bytes.NewReader(buf))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("partial PUT status=%d body=%s", rr.Code, rr.Body.String())
	}
	afterPartial, err := os.ReadFile(filepath.Join(dir, "notify.conf"))
	if err != nil {
		t.Fatal(err)
	}
	txtPartial := string(afterPartial)
	for _, want := range []string{
		"user = keep-user",
		"pass = keep-pass",
		"custom_channel_key = keep-me",
		"custom_detector_key = keep-det",
		"[detector \"ssh\"]",
	} {
		if !strings.Contains(txtPartial, want) {
			t.Fatalf("expected %q preserved, got:\n%s", want, txtPartial)
		}
	}

	// 2) Explicit delete flags should remove only requested fields/blocks.
	putBody2 := map[string]any{
		"channel_mutations": []map[string]any{
			{"id": "ops", "delete_user": true},
		},
		"delete_detectors": []string{"ssh"},
	}
	buf2, _ := json.Marshal(putBody2)
	req2 := httptest.NewRequest(http.MethodPut, "/api/v1/notifier/config", bytes.NewReader(buf2))
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, adminCtx(req2))
	if rr2.Code != http.StatusOK {
		t.Fatalf("delete PUT status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	afterDelete, err := os.ReadFile(filepath.Join(dir, "notify.conf"))
	if err != nil {
		t.Fatal(err)
	}
	txtDelete := string(afterDelete)
	if strings.Contains(txtDelete, "user = keep-user") {
		t.Fatalf("expected user to be explicitly deleted, got:\n%s", txtDelete)
	}
	if strings.Contains(txtDelete, "[detector \"ssh\"]") {
		t.Fatalf("expected ssh detector to be deleted, got:\n%s", txtDelete)
	}
	if !strings.Contains(txtDelete, "pass = keep-pass") {
		t.Fatalf("expected pass to remain without explicit delete, got:\n%s", txtDelete)
	}
}

func TestNotifierTestEndpoint(t *testing.T) {
	dir := t.TempDir()
	cfg := notify.AdminConfig{
		// The test send appends to the notifier history: keep it in the temp
		// dir, not the default live /var/lib/cfm/notify.log.jsonl.
		Notifier: notify.AdminNotifierConfig{Enabled: true, JSONLPath: filepath.Join(dir, "notify.log.jsonl")},
		Channels: []notify.AdminChannelConfig{
			{ID: "missing-bin", Type: "sendmail", Enabled: true, Path: "/definitely/missing/sendmail", To: []string{"ops@example.test"}},
		},
	}
	if _, err := notify.SaveAdminConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := notify.Reload(dir); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	body := map[string]any{
		"channel": "missing-bin",
		"payload": map[string]any{
			"host":     "db01.example.test",
			"severity": "warn",
		},
	}
	buf, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/test", bytes.NewReader(buf))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"channel":"missing-bin"`)) {
		t.Fatalf("expected channel in response body: %s", rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"status":"failure"`)) {
		t.Fatalf("expected failure status in response body: %s", rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"latency":"`)) {
		t.Fatalf("expected latency in response body: %s", rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"correlation_id":"`)) {
		t.Fatalf("expected correlation_id in response body: %s", rr.Body.String())
	}
}

func TestNotifierStatusIncludesRuntimeMetadata(t *testing.T) {
	dir := t.TempDir()
	jsonl := filepath.Join(dir, "notify.log.jsonl")
	now := time.Now().UTC()
	if err := os.WriteFile(jsonl, []byte(`{"time":"`+now.Add(-time.Minute).Format(time.RFC3339Nano)+`","kind":"a"}`+"\n"+`{"time":"`+now.Format(time.RFC3339Nano)+`","kind":"b"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{Enabled: true, JSONLPath: jsonl, MaxEntries: 100000, MaxAge: "30d"},
	}
	if _, err := notify.SaveAdminConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := notify.Init(dir); err != nil {
		t.Fatal(err)
	}
	if err := notify.Reload(dir); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/status", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("status endpoint code=%d body=%s", rr.Code, rr.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode status payload: %v", err)
	}
	for _, key := range []string{"loaded_at", "config_path", "last_load_ok"} {
		if strings.TrimSpace(toString(got[key])) == "" && key != "last_load_ok" {
			t.Fatalf("expected %s in status payload: %s", key, rr.Body.String())
		}
	}
	if got["last_load_ok"] != true {
		t.Fatalf("expected last_load_ok=true, got %v", got["last_load_ok"])
	}
	if strings.TrimSpace(toString(got["reloaded_at"])) == "" {
		t.Fatalf("expected reloaded_at to be set after manual reload: %s", rr.Body.String())
	}
	retention, ok := got["retention"].(map[string]any)
	if !ok || retention["max_entries"] == nil || retention["max_age"] == nil {
		t.Fatalf("expected retention object in status payload: %s", rr.Body.String())
	}
	usage, ok := got["usage"].(map[string]any)
	if !ok {
		t.Fatalf("expected usage object in status payload: %s", rr.Body.String())
	}
	if int(usage["entries"].(float64)) != 2 {
		t.Fatalf("expected usage.entries=2, got %#v", usage["entries"])
	}
}

func TestNotifierMetricsEndpoint(t *testing.T) {
	dir := t.TempDir()
	jsonl := filepath.Join(dir, "notify.log.jsonl")
	cfg := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{Enabled: true, JSONLPath: jsonl},
	}
	if _, err := notify.SaveAdminConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rows := []string{
		`{"time":"` + now.Add(-30*time.Minute).Format(time.RFC3339) + `","kind":"mysql","err":"","channel":"ops"}`,
		`{"time":"` + now.Add(-20*time.Minute).Format(time.RFC3339) + `","kind":"mysql","err":"smtp timeout","channels":["ops","pager"]}`,
		`{"time":"` + now.Add(-10*time.Minute).Format(time.RFC3339) + `","kind":"ssh","err":""}`,
		`{"time":"` + now.Add(-2*time.Hour).Format(time.RFC3339) + `","kind":"old","err":""}`,
	}
	if err := os.WriteFile(jsonl, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/metrics?window=1h", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr.Code, rr.Body.String())
	}
	var payload struct {
		Window           string         `json:"window"`
		WindowStart      string         `json:"window_start"`
		WindowEnd        string         `json:"window_end"`
		GeneratedAt      string         `json:"generated_at"`
		Source           string         `json:"source"`
		TotalRowsScanned int            `json:"total_rows_scanned"`
		Total            int            `json:"total_attempts"`
		Success          int            `json:"success_count"`
		Errors           int            `json:"error_count"`
		PerKind          map[string]int `json:"per_kind"`
		PerChannel       map[string]int `json:"per_channel"`
		Degraded         bool           `json:"degraded"`
		Warnings         []string       `json:"warnings"`
		Cached           bool           `json:"cached"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v body=%s", err, rr.Body.String())
	}
	if payload.Window != "1h" {
		t.Fatalf("window=%q", payload.Window)
	}
	if payload.WindowStart == "" || payload.WindowEnd == "" {
		t.Fatalf("missing window bounds")
	}
	if payload.GeneratedAt == "" || payload.Source != "live" {
		t.Fatalf("expected generated_at/source to be set: %#v", payload)
	}
	if payload.TotalRowsScanned != 4 {
		t.Fatalf("expected scanned rows=4, got %d", payload.TotalRowsScanned)
	}
	if payload.Total != 3 || payload.Success != 2 || payload.Errors != 1 {
		t.Fatalf("unexpected counts total=%d success=%d error=%d", payload.Total, payload.Success, payload.Errors)
	}
	if payload.PerKind["mysql"] != 2 || payload.PerKind["ssh"] != 1 {
		t.Fatalf("unexpected per kind: %#v", payload.PerKind)
	}
	if payload.PerChannel["ops"] != 2 || payload.PerChannel["pager"] != 1 {
		t.Fatalf("unexpected per channel: %#v", payload.PerChannel)
	}
	if payload.Cached {
		t.Fatalf("first request should not be cached")
	}
	if !payload.Degraded || len(payload.Warnings) == 0 {
		t.Fatalf("expected degraded metrics due to missing channel fields: %#v", payload)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/metrics?window=1h", nil)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, adminCtx(req2))
	if rr2.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var payload2 struct {
		Cached bool   `json:"cached"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &payload2); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !payload2.Cached {
		t.Fatalf("second request should be cached")
	}
	if payload2.Source != "cache" {
		t.Fatalf("expected source=cache on cached response, got %q", payload2.Source)
	}
}

func TestNotifierMetricsInvalidWindow(t *testing.T) {
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, t.TempDir())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/metrics?window=2h", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestNotifierValidateEndpointReturnsStructuredErrors(t *testing.T) {
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, t.TempDir())

	body := map[string]any{
		"channels": []map[string]any{
			{"id": "ops", "type": "smtp", "enabled": true, "host": "", "from": "", "to": []string{}},
			{"id": "ops", "type": "pagerduty"},
			{"id": "slack-main", "type": "slack", "enabled": true, "webhook_url": ""},
		},
		"detectors": map[string]any{
			"CLAM/INFECTED": map[string]any{
				"cooldown":     "xyz",
				"min_severity": "panic",
				"channels":     []string{"ops", "missing"},
			},
		},
		"notifier": map[string]any{"default_cooldown": "nope"},
		"dedupe":   map[string]any{"cooldown": "-1m"},
	}
	buf, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/validate", bytes.NewReader(buf))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var payload struct {
		OK     bool `json:"ok"`
		Errors []struct {
			Path string `json:"path"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v body=%s", err, rr.Body.String())
	}
	if payload.OK {
		t.Fatalf("expected validation to fail: %s", rr.Body.String())
	}
	paths := map[string]bool{}
	for _, e := range payload.Errors {
		paths[e.Path] = true
	}
	for _, want := range []string{
		"notifier.default_cooldown",
		"dedupe.cooldown",
		"channels[0].host",
		"channels[0].from",
		"channels[0].to",
		"channels[1].id",
		"channels[1].type",
		"channels[2].webhook_url",
		"detectors['CLAM/INFECTED'].cooldown",
		"detectors['CLAM/INFECTED'].min_severity",
		"detectors['CLAM/INFECTED'].channels[1]",
	} {
		if !paths[want] {
			t.Fatalf("expected error path %q in response: %s", want, rr.Body.String())
		}
	}
}

func TestNotifierValidateEndpointAcceptsValidDraft(t *testing.T) {
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, t.TempDir())

	body := map[string]any{
		"config": map[string]any{
			"notifier": map[string]any{"default_cooldown": "5m"},
			"dedupe":   map[string]any{"cooldown": "2m"},
			"channels": []map[string]any{
				{"id": "mail", "type": "sendmail", "path": "/usr/sbin/sendmail"},
				{"id": "ops", "type": "smtp", "host": "smtp.example.test", "from": "noreply@example.test", "to": []string{"ops@example.test"}},
				{"id": "slack-main", "type": "slack_webhook", "webhook_url": "https://example.test/webhook"},
			},
			"detectors": map[string]any{
				"CLAM/INFECTED": map[string]any{"cooldown": "30s", "min_severity": "critical", "channels": []string{"ops", "slack-main"}},
			},
		},
	}
	buf, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/validate", bytes.NewReader(buf))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var payload struct {
		OK     bool  `json:"ok"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v body=%s", err, rr.Body.String())
	}
	if !payload.OK || len(payload.Errors) != 0 {
		t.Fatalf("expected valid payload, got %s", rr.Body.String())
	}
}

func TestNotifierPreviewEndpointReturnsUnifiedDiff(t *testing.T) {
	dir := t.TempDir()
	initial := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{Enabled: true, DefaultCooldown: "5m"},
		Channels: []notify.AdminChannelConfig{
			{ID: "ops", Type: "slack", Enabled: true, WebhookURL: "https://example.test/old"},
		},
	}
	if _, err := notify.SaveAdminConfig(dir, initial); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	body := map[string]any{
		"config": map[string]any{
			"notifier": map[string]any{
				"enabled":          true,
				"default_cooldown": "3m",
			},
			"dedupe": map[string]any{
				"key":      "{{.Host}}|{{.Kind}}|{{.SrcIP}}|{{.Reason}}",
				"cooldown": "5m",
			},
			"channels": []map[string]any{
				{"id": "ops", "type": "slack", "enabled": true, "webhook_url": "https://example.test/new"},
			},
			"detectors": map[string]any{},
		},
	}
	buf, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/preview", bytes.NewReader(buf))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s", rr.Code, rr.Body.String())
	}
	var payload struct {
		Diff string `json:"diff"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(payload.Diff, "--- notify.conf") || !strings.Contains(payload.Diff, "+++ notify.conf") {
		t.Fatalf("expected unified diff header, got: %s", payload.Diff)
	}
	if !strings.Contains(payload.Diff, "-default_cooldown = 5m") || !strings.Contains(payload.Diff, "+default_cooldown = 3m") {
		t.Fatalf("expected changed notifier line in diff, got: %s", payload.Diff)
	}
}

func TestNotifierHistoryEndpoint(t *testing.T) {
	dir := t.TempDir()
	jsonl := filepath.Join(dir, "notify.log.jsonl")
	cfg := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{Enabled: true, JSONLPath: jsonl},
	}
	if _, err := notify.SaveAdminConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rows := []string{
		`{"time":"` + now.Add(-5*time.Minute).Format(time.RFC3339Nano) + `","host":"db01","kind":"mysql","srcip":"1.1.1.1","country":"US","asn":"13335","ptr":"one.example.test","reason":"slow","channel":"ops","err":""}`,
		`{"time":"` + now.Add(-450*time.Second).Format(time.RFC3339Nano) + `","host":"db01","kind":"NOTIFIER/TEST","srcip":"1.1.1.2","country":"US","reason":"manual","channel":"ops","status":"success","latency":"10ms","correlation_id":"corr-1","err":""}`,
		`{"time":"` + now.Add(-4*time.Minute).Format(time.RFC3339Nano) + `","host":"db02","kind":"ssh","srcip":"2.2.2.2","country":"CA","asn":"64510","ptr":"attacker.example.test","reason":"bruteforce","channels":["pager"],"err":"smtp timeout"}`,
		`{"time":"` + now.Add(-3*time.Minute).Format(time.RFC3339Nano) + `","host":"db03","kind":"mysql","srcip":"3.3.3.3","country":"US","reason":"deadlock","channel":"ops","err":""}`,
	}
	if err := os.WriteFile(jsonl, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/history?limit=2&kind=mysql&channel=ops&status=success", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr.Code, rr.Body.String())
	}
	var payload struct {
		Rows          []map[string]any `json:"rows"`
		HasMore       bool             `json:"has_more"`
		NextCursor    string           `json:"next_cursor"`
		TotalEstimate int              `json:"total_estimate"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v body=%s", err, rr.Body.String())
	}
	if len(payload.Rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(payload.Rows))
	}
	if payload.Rows[0]["kind"] != "mysql" || payload.Rows[1]["kind"] != "mysql" {
		t.Fatalf("unexpected kinds: %#v", payload.Rows)
	}
	if payload.Rows[0]["status"] != "success" {
		t.Fatalf("expected success status: %#v", payload.Rows[0])
	}
	if payload.HasMore {
		t.Fatalf("expected no more rows")
	}
	if payload.NextCursor != "" {
		t.Fatalf("expected empty next_cursor when has_more=false")
	}
	if payload.TotalEstimate != 2 {
		t.Fatalf("expected total_estimate=2, got %d", payload.TotalEstimate)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/history?limit=1&status=all&kind=NOTIFIER/TEST", nil)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, adminCtx(req2))
	if rr2.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var p2 struct {
		Rows          []map[string]any `json:"rows"`
		HasMore       bool             `json:"has_more"`
		NextCursor    string           `json:"next_cursor"`
		TotalEstimate int              `json:"total_estimate"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &p2); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(p2.Rows) != 1 || p2.HasMore || p2.NextCursor != "" {
		t.Fatalf("unexpected page-1 payload: %#v", p2)
	}
	if p2.TotalEstimate != 1 {
		t.Fatalf("expected total_estimate=1, got %d", p2.TotalEstimate)
	}
	if p2.Rows[0]["kind"] != "NOTIFIER/TEST" || p2.Rows[0]["correlation_id"] != "corr-1" {
		t.Fatalf("expected test history row with correlation id, got %#v", p2.Rows[0])
	}
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/history?limit=2&status=all", nil)
	rr3 := httptest.NewRecorder()
	mux.ServeHTTP(rr3, adminCtx(req3))
	if rr3.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr3.Code, rr3.Body.String())
	}
	var p3 struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(rr3.Body.Bytes(), &p3); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(p3.Rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(p3.Rows))
	}
	cursor, ok := p3.Rows[1]["cursor"].(string)
	if !ok || cursor == "" {
		t.Fatalf("expected cursor on row: %#v", p3.Rows[1])
	}

	req4 := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/history?limit=10&status=all&cursor="+url.QueryEscape(cursor), nil)
	rr4 := httptest.NewRecorder()
	mux.ServeHTTP(rr4, adminCtx(req4))
	if rr4.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr4.Code, rr4.Body.String())
	}
	var p4 struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(rr4.Body.Bytes(), &p4); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(p4.Rows) != 2 {
		t.Fatalf("expected 2 older rows, got %d (%#v)", len(p4.Rows), p4.Rows)
	}
	if got := p4.Rows[0]["srcip"]; got != "1.1.1.1" {
		t.Fatalf("expected first older row srcip=1.1.1.1, got %v", got)
	}

	from := now.Add(-4*time.Minute - 15*time.Second).Format(time.RFC3339Nano)
	to := now.Add(-3*time.Minute + 15*time.Second).Format(time.RFC3339Nano)
	req5 := httptest.NewRequest(http.MethodGet, "/api/v1/notifier/history?status=all&q=ca&country=CA&asn=64510&ptr=attacker.example.test&kind=ssh&channel=pager&src_ip=2.2.2.2&from="+url.QueryEscape(from)+"&to="+url.QueryEscape(to), nil)
	rr5 := httptest.NewRecorder()
	mux.ServeHTTP(rr5, adminCtx(req5))
	if rr5.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr5.Code, rr5.Body.String())
	}
	var p5 struct {
		Rows          []map[string]any `json:"rows"`
		TotalEstimate int              `json:"total_estimate"`
	}
	if err := json.Unmarshal(rr5.Body.Bytes(), &p5); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(p5.Rows) != 1 || p5.TotalEstimate != 1 {
		t.Fatalf("expected one filtered row with total_estimate=1, got rows=%d total=%d", len(p5.Rows), p5.TotalEstimate)
	}
	if p5.Rows[0]["srcip"] != "2.2.2.2" || p5.Rows[0]["kind"] != "ssh" {
		t.Fatalf("unexpected filtered row: %#v", p5.Rows[0])
	}
}

func TestNotifierHistoryTruncateEndpoint(t *testing.T) {
	dir := t.TempDir()
	jsonl := filepath.Join(dir, "notify.log.jsonl")
	cfg := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{Enabled: true, JSONLPath: jsonl},
	}
	if _, err := notify.SaveAdminConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonl, []byte("{\"time\":\"2026-01-01T00:00:00Z\"}\n{\"time\":\"2026-01-01T00:00:01Z\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)

	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/history/truncate", strings.NewReader(`{"confirmation":"NOPE"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badRR := httptest.NewRecorder()
	mux.ServeHTTP(badRR, adminCtx(badReq))
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected bad confirmation to fail with 400, got %d body=%s", badRR.Code, badRR.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/notifier/history/truncate", strings.NewReader(`{"confirmation":"TRUNCATE"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CFM-Actor", "admin-ui")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("truncate status=%d body=%s", rr.Code, rr.Body.String())
	}
	var payload struct {
		OK           bool   `json:"ok"`
		DeletedCount int    `json:"deleted_count"`
		Actor        string `json:"actor"`
		Timestamp    string `json:"timestamp"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !payload.OK || payload.DeletedCount != 2 || payload.Actor != "admin-ui" || payload.Timestamp == "" {
		t.Fatalf("unexpected truncate payload: %#v", payload)
	}
	info, err := os.Stat(jsonl)
	if err != nil {
		t.Fatalf("stat truncated file: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("expected truncated file size to be 0, got %d", info.Size())
	}
}

// The reference notify.conf is what a new node runs: the editor must be able
// to validate and save it unchanged.
func TestNotifierReferenceConfigValidatesAndSaves(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "configs", "notify.conf"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notify.conf"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := notify.LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range validateNotifierDraft(cfg) {
		t.Errorf("reference config refused: %s: %s", e.Path, e.Message)
	}
}

// A save runs the draft checks itself: the page's pre-save validation once
// checked nothing, and `default_cooldown = banana` was written to the file.
func TestNotifierSaveRefusesAnUnparsableCooldown(t *testing.T) {
	dir := t.TempDir()
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	body := `{"config":{"notifier":{"default_cooldown":"banana"},"channels":[],"detectors":{}}}`
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtxDet(httptest.NewRequest(http.MethodPut, "/api/v1/notifier/config", strings.NewReader(body))))
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "notifier.default_cooldown") {
		t.Fatalf("want 400 naming notifier.default_cooldown, got %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "notify.conf")); err == nil {
		t.Fatal("the refused config was written")
	}
}

// The draft checks gate the save, so they must not refuse a file the notifier
// runs: it skips a disabled channel (a half-filled one is a draft), and runs
// /usr/sbin/sendmail for a sendmail channel without a path.
func TestNotifierDraftChecksAskOnlyWhatTheRuntimeNeeds(t *testing.T) {
	cfg := notify.AdminConfig{Channels: []notify.AdminChannelConfig{
		{ID: "mail", Type: "sendmail", Enabled: true, To: []string{"ops@example.org"}},
		{ID: "later-slack", Type: "slack", Enabled: false},
		{ID: "later-smtp", Type: "smtp", Enabled: false},
	}}
	if errs := validateNotifierDraft(cfg); len(errs) != 0 {
		t.Fatalf("refused a config the notifier runs: %+v", errs)
	}
	cfg.Channels[1].Enabled = true
	errs := validateNotifierDraft(cfg)
	if len(errs) != 1 || errs[0].Path != "channels[1].webhook_url" {
		t.Fatalf("an enabled slack channel needs its webhook_url: %+v", errs)
	}
}

// min_severity is checked on the notifier's own scale (alerts.SeverityRank):
// every spelling it ranks passes, a word it would read as info (no filter) is
// refused. The page once suggested "error", which is such a word.
func TestNotifierDraftMinSeverityFollowsTheRuntimeScale(t *testing.T) {
	check := func(word string) []notifierValidationError {
		return validateNotifierDraft(notify.AdminConfig{
			Detectors: map[string]notify.AdminDetectorConfig{"health": {MinSeverity: word}},
		})
	}
	for _, ok := range []string{"", "info", "notice", "warn", "warning", "crit", "critical", "Critical", " warning "} {
		if errs := check(ok); len(errs) != 0 {
			t.Errorf("min_severity %q refused: %+v", ok, errs)
		}
	}
	for _, bad := range []string{"error", "panic", "high"} {
		errs := check(bad)
		if len(errs) != 1 || errs[0].Code != "invalid_min_severity" {
			t.Errorf("min_severity %q: want one invalid_min_severity, got %+v", bad, errs)
		}
	}
}

func notifierPut(t *testing.T, mux *http.ServeMux, body string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/notifier/config", strings.NewReader(body))))
	return rr
}

// The page's on/off switch writes the flag and nothing else. It used to send
// the whole [notifier] section from the page's copy: stale, it reverted the
// other settings; empty (the config had not loaded), it wiped them.
func TestNotifierEnabledOnlyMutationKeepsTheRest(t *testing.T) {
	t.Setenv("CFM_TEST_SMTP_PASS", "s3cret")
	dir := t.TempDir()
	file := filepath.Join(dir, "notify.conf")
	in := "# keep me\n[notifier]\nenabled = true\ndefault_cooldown = 7m\nsubject_template = \"[CFM] alert #1 on {{.Host}}\"\nmax_entries = 5000\n\n" +
		"[channel \"smtp\"]\nenabled = true\ntype = smtp\nhost = mail.example.org:587\nfrom = a@example.org\nto = b@example.org\npass = ${ENV:CFM_TEST_SMTP_PASS}\n"
	if err := os.WriteFile(file, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	if rr := notifierPut(t, mux, `{"enabled":false}`); rr.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rr.Code, rr.Body.String())
	}
	out, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{"# keep me", "enabled = false", "default_cooldown = 7m", "max_entries = 5000", "pass = ${ENV:CFM_TEST_SMTP_PASS}", "host = mail.example.org:587"} {
		if !strings.Contains(got, want) {
			t.Errorf("after the switch the file lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "s3cret") {
		t.Errorf("the save wrote the resolved secret:\n%s", got)
	}
	cfg, _, err := notify.LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifier.SubjectTemplate != "[CFM] alert #1 on {{.Host}}" {
		t.Errorf("subject template read back as %q", cfg.Notifier.SubjectTemplate)
	}
	// What the notifier runs is resolved; what the editor reads is not.
	run, _, err := notify.LoadResolvedConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if run.Channels[0].Pass != "s3cret" || cfg.Channels[0].Pass != "${ENV:CFM_TEST_SMTP_PASS}" {
		t.Errorf("pass: run=%q edit=%q", run.Channels[0].Pass, cfg.Channels[0].Pass)
	}
}

// A body with nothing in it is not an empty config to save.
func TestNotifierPutWithoutConfigIsRefused(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "notify.conf")
	in := "[notifier]\nenabled = true\n\n[channel \"mail\"]\ntype = sendmail\nto = ops@example.org\n"
	if err := os.WriteFile(file, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	for _, body := range []string{`{}`, `{"config":null}`, `{"config":{}}`} {
		if rr := notifierPut(t, mux, body); rr.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d %s", body, rr.Code, rr.Body.String())
		}
	}
	if out, _ := os.ReadFile(file); string(out) != in {
		t.Errorf("the file changed:\n%s", out)
	}
}

// notify.conf holds one value per line and names sections in quotes: a draft
// it cannot hold is refused, where it used to be written and read back as
// something else (a template's second line became a setting of its own).
func TestNotifierDraftRefusesWhatTheFileCannotHold(t *testing.T) {
	cfg := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{SubjectTemplate: "ok", BodyTemplate: "line one\nenabled = false", RateLimitPerMin: -1},
		Dedupe:   notify.AdminDedupeConfig{Key: "a\r\nb"},
		Channels: []notify.AdminChannelConfig{
			{ID: `ops"]x`, Type: "sendmail", To: []string{"a@example.org,b@example.org"}},
			{ID: "ok", Type: "sendmail", From: "x\ny"},
		},
		Detectors: map[string]notify.AdminDetectorConfig{
			`bad]name`: {Notify: true},
			"fine":     {Notify: true, Channels: []string{"ok,ops"}},
		},
	}
	got := map[string]bool{}
	for _, e := range validateNotifierDraft(cfg) {
		got[e.Path] = true
	}
	for _, want := range []string{
		"notifier.body_template", "notifier.rate_limit_per_min", "dedupe.key", "channels[0].id", "channels[0].to", "channels[1].from",
		"detectors['bad]name'].name", "detectors['fine'].channels[0]",
	} {
		if !got[want] {
			t.Errorf("no error for %s (got %v)", want, got)
		}
	}
	if got["notifier.subject_template"] {
		t.Error("a one-line template was refused")
	}
	// And the save itself refuses it.
	dir := t.TempDir()
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	rr := notifierPut(t, mux, `{"config":{"notifier":{"enabled":true,"body_template":"a\nenabled = false"},"channels":[],"detectors":{}}}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "notifier.body_template") {
		t.Fatalf("want 400 naming notifier.body_template, got %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "notify.conf")); err == nil {
		t.Fatal("the refused config was written")
	}
}

// A live file may set a string from ${ENV:VAR}: its value is known only when
// the notifier loads, so the draft checks pass it. A switch or number set
// that way cannot be kept by the editor, and the save says so instead of
// writing `enabled = false` over the reference.
func TestNotifierEnvReferencesInTypedSettings(t *testing.T) {
	cfg := notify.AdminConfig{
		Notifier: notify.AdminNotifierConfig{DefaultCooldown: "${ENV:CD}", MaxAge: "${ENV:AGE}"},
		Dedupe:   notify.AdminDedupeConfig{Cooldown: "${ENV:CD}"},
		Channels: []notify.AdminChannelConfig{{ID: "mail", Type: "sendmail", To: []string{"${ENV:OPS}"}}},
		Detectors: map[string]notify.AdminDetectorConfig{
			"x": {Notify: true, Cooldown: "${ENV:CD}", MinSeverity: "${ENV:Sev}", Channels: []string{"${ENV:CH}"}},
		},
	}
	for _, e := range validateNotifierDraft(cfg) {
		t.Errorf("an ${ENV:} reference refused: %s: %s", e.Path, e.Message)
	}

	t.Setenv("CFM_TEST_ON", "1")
	dir := t.TempDir()
	file := filepath.Join(dir, "notify.conf")
	in := "[notifier]\nenabled = true\n\n[channel \"smtp\"]\ntype = smtp\nenabled = ${ENV:CFM_TEST_ON}\nhost = h:25\nfrom = a@example.org\nto = b@example.org\n"
	if err := os.WriteFile(file, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	rr := notifierPut(t, mux, `{"enabled":false}`)
	if rr.Code == http.StatusOK || !strings.Contains(rr.Body.String(), `[channel \"smtp\"] enabled`) {
		t.Fatalf("want a refusal naming the setting, got %d %s", rr.Code, rr.Body.String())
	}
	if out, _ := os.ReadFile(file); string(out) != in {
		t.Errorf("the file changed:\n%s", out)
	}
	run, _, err := notify.LoadResolvedConfig(dir)
	if err != nil || !run.Channels[0].Enabled {
		t.Errorf("the notifier does not resolve the switch: %+v %v", run.Channels, err)
	}
}

// A channel or detector name reaches a section header as it is: the mutation
// path refuses one that would add lines of its own to the file.
func TestNotifierMutationRefusesANameThatBreaksTheHeader(t *testing.T) {
	dir := t.TempDir()
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	for _, body := range []string{
		`{"channel_mutations":[{"id":"x","type":"sendmail","new_id":"a\"]\n[notifier]\nenabled = false\n[channel \"b"}]}`,
		`{"channel_mutations":[{"id":"a]b","type":"sendmail"}]}`,
		`{"detector_mutations":[{"name":"x","new_name":"y\nenabled = false"}]}`,
	} {
		if rr := notifierPut(t, mux, body); rr.Code != http.StatusBadRequest {
			t.Errorf("want 400 for %s, got %d %s", body, rr.Code, rr.Body.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "notify.conf")); err == nil {
		t.Error("a refused mutation wrote the file")
	}
}

// A save from the page (the whole config, sent back with one change) rewrites
// the one changed line of notify.conf and leaves every other line, comment
// and spelling as the operator wrote it.
func TestNotifierSaveChangesOnlyTheChangedLine(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "notify.conf")
	ref, err := os.ReadFile("../../configs/notify.conf")
	if err != nil {
		t.Fatal(err)
	}
	in := strings.TrimRight(string(ref), "\n") + "\n"
	if err := os.WriteFile(file, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterNotifierEndpoints(mux, dir)
	cfg, _, err := notify.LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	save := func() string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"config": cfg})
		if err != nil {
			t.Fatal(err)
		}
		if rr := notifierPut(t, mux, string(body)); rr.Code != http.StatusOK {
			t.Fatalf("PUT status=%d body=%s", rr.Code, rr.Body.String())
		}
		out, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if got := save(); got != in {
		t.Fatalf("a save without a change rewrote the file")
	}
	cfg.Notifier.DefaultCooldown = "9m"
	got := save()
	inLines, gotLines := strings.Split(in, "\n"), strings.Split(got, "\n")
	if len(inLines) != len(gotLines) {
		t.Fatalf("the save changed the number of lines: %d -> %d", len(inLines), len(gotLines))
	}
	changed := 0
	for i := range inLines {
		if inLines[i] != gotLines[i] {
			changed++
			if gotLines[i] != "default_cooldown = 9m" {
				t.Errorf("line %d: %q -> %q", i+1, inLines[i], gotLines[i])
			}
		}
	}
	if changed != 1 {
		t.Errorf("want 1 changed line, got %d", changed)
	}
}
