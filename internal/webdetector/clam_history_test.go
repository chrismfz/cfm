package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/clam"
)

// A ClamAV infection is persisted and then queryable, scoped, via the existing
// history endpoint (type=clam_infected). The rich payload notify drops
// (filename/uri/evidence) survives, and a different tenant cannot read it.
func TestRecordClamScanEvent_ScopedIngest(t *testing.T) {
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.jsonl"), 30, time.Hour, 0)
	if err != nil {
		t.Fatalf("NewHistoryStore: %v", err)
	}
	e := &Engine{history: hs}

	e.RecordClamScanEvent(clam.ScanEvent{
		EventType: "clam_infected",
		Host:      "victim.example.com",
		IP:        "203.0.113.7",
		URI:       "/wp-content/uploads/x.php",
		FileName:  "x.php",
		Signature: "Php.Malware.Agent",
		Evidence:  "/var/lib/cfm/scanner/infected/x.php",
		WAF:       clam.NewWAFOutcome("logonly", "402", "WAF_UPLOAD_CONTENT:X"),
		When:      time.Unix(1_700_000_000, 0),
	})

	query := "/api/v1/webdet/history/events?type=clam_infected&host=victim.example.com&limit=10"

	// The vhost owner sees the infection with its full payload.
	rr := httptest.NewRecorder()
	e.handleHistoryEvents(rr, httptest.NewRequest(http.MethodGet, query, nil).WithContext(scopedCtx("victim.example.com")))
	if rr.Code != http.StatusOK {
		t.Fatalf("owner query: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var out struct {
		Rows []HistoryEvent `json:"rows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Rows) != 1 {
		t.Fatalf("want 1 clam_infected row, got %d", len(out.Rows))
	}
	row := out.Rows[0]
	if row.Type != "clam_infected" || row.Host != "victim.example.com" || row.Reason != "Php.Malware.Agent" {
		t.Fatalf("row core fields wrong: %+v", row)
	}
	if row.Payload["filename"] != "x.php" || row.Payload["uri"] != "/wp-content/uploads/x.php" {
		t.Fatalf("payload not preserved: %+v", row.Payload)
	}
	if row.Payload["waf"] != "logonly" || row.Payload["waf_rule_id"] != "402" || row.Payload["waf_reason"] != "WAF_UPLOAD_CONTENT:X" {
		t.Fatalf("the WAF's outcome is missing: %+v", row.Payload)
	}
	// The quarantine path is the node's, never the tenant's (the eighth
	// scopedRedactedPayloadKeys entry): withheld from the owner too.
	if _, ok := row.Payload["evidence"]; ok {
		t.Fatalf("scoped caller got payload.evidence: %+v", row.Payload)
	}

	// An admin sees it.
	rrA := httptest.NewRecorder()
	e.handleHistoryEvents(rrA, httptest.NewRequest(http.MethodGet, query, nil).WithContext(adminCtx()))
	var outA struct {
		Rows []HistoryEvent `json:"rows"`
	}
	if err := json.Unmarshal(rrA.Body.Bytes(), &outA); err != nil || len(outA.Rows) != 1 {
		t.Fatalf("admin query: %v %s", err, rrA.Body.String())
	}
	if outA.Rows[0].Payload["evidence"] != "/var/lib/cfm/scanner/infected/x.php" {
		t.Fatalf("admin lost payload.evidence: %+v", outA.Rows[0].Payload)
	}

	// A different tenant querying that host is refused (scope isolation).
	rr2 := httptest.NewRecorder()
	e.handleHistoryEvents(rr2, httptest.NewRequest(http.MethodGet, query, nil).WithContext(scopedCtx("other.example.com")))
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant clam history query: status=%d, want 403", rr2.Code)
	}
}

// A sig-ignored infection is still persisted (visible, greyed, in the UI) but
// carries the downgrade markers so UI/CLI can distinguish it from an acted-on
// verdict.
func TestRecordClamScanEvent_SigIgnoredPayload(t *testing.T) {
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.jsonl"), 30, time.Hour, 0)
	if err != nil {
		t.Fatalf("NewHistoryStore: %v", err)
	}
	e := &Engine{history: hs}

	e.RecordClamScanEvent(clam.ScanEvent{
		EventType:  "clam_infected",
		Host:       "docs.example.com",
		IP:         "203.0.113.9",
		FileName:   "report.docx",
		Signature:  "YARA.SIGNATURE_BASE_Brooxml_Hunting.UNOFFICIAL",
		SigIgnored: true,
		IgnoredBy:  "config:*_Hunting.UNOFFICIAL",
		When:       time.Unix(1_700_000_100, 0),
	})

	rr := httptest.NewRecorder()
	e.handleHistoryEvents(rr, httptest.NewRequest(http.MethodGet,
		"/api/v1/webdet/history/events?type=clam_infected&host=docs.example.com&limit=5", nil).
		WithContext(scopedCtx("docs.example.com")))
	if rr.Code != http.StatusOK {
		t.Fatalf("query: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var out struct {
		Rows []HistoryEvent `json:"rows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(out.Rows))
	}
	p := out.Rows[0].Payload
	if p["sig_ignored"] != true || p["ignored_by"] != "operator" {
		t.Fatalf("downgrade markers missing from payload: %+v", p)
	}
	// A non-ignored event must NOT carry the markers (absent, not false).
	e.RecordClamScanEvent(clam.ScanEvent{
		EventType: "clam_infected", Host: "docs.example.com", IP: "203.0.113.9",
		Signature: "Win.Trojan.Hide-1", When: time.Unix(1_700_000_200, 0),
	})
	rr2 := httptest.NewRecorder()
	e.handleHistoryEvents(rr2, httptest.NewRequest(http.MethodGet,
		"/api/v1/webdet/history/events?type=clam_infected&host=docs.example.com&limit=5", nil).
		WithContext(scopedCtx("docs.example.com")))
	// Fresh struct: Unmarshal into the reused `out` would MERGE payload map
	// keys of reused row elements and fake a contaminated payload.
	var out2 struct {
		Rows []HistoryEvent `json:"rows"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &out2); err != nil {
		t.Fatalf("unmarshal second query: %v", err)
	}
	for _, row := range out2.Rows {
		if row.Reason == "Win.Trojan.Hide-1" {
			if _, present := row.Payload["sig_ignored"]; present {
				t.Fatalf("real verdict must not carry sig_ignored: %+v", row.Payload)
			}
		}
	}
}

// A sig-ignored row's ignored_by names the exclude that downgraded it. A
// scoped caller sees its own vhost's exclude; the operator's (config baseline
// or a global store entry) reads "operator": it names signatures the node
// never blocks, which sigignore/list already hides from tenants. Admin sees all.
func TestScopedIgnoredByHidesOperatorExcludes(t *testing.T) {
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.jsonl"), 30, time.Hour, 0)
	if err != nil {
		t.Fatalf("NewHistoryStore: %v", err)
	}
	e := &Engine{history: hs}
	for i, by := range []string{"config:*_Hunting.UNOFFICIAL", "store:global:PUA.*", "store:victim.example.com:Php.Test.*", "store:other.example.com:X.*"} {
		e.RecordClamScanEvent(clam.ScanEvent{
			EventType: "clam_infected", Host: "victim.example.com", IP: "203.0.113.7",
			FileName: "f.zip", Signature: "Sig." + by, SigIgnored: true, IgnoredBy: by,
			When: time.Unix(1_700_000_000+int64(i), 0),
		})
	}
	query := "/api/v1/webdet/history/events?type=clam_infected&host=victim.example.com&limit=10"
	read := func(ctxReq *http.Request) map[string]string {
		rr := httptest.NewRecorder()
		e.handleHistoryEvents(rr, ctxReq)
		var out struct {
			Rows []HistoryEvent `json:"rows"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v %s", err, rr.Body.String())
		}
		got := map[string]string{}
		for _, r := range out.Rows {
			got[r.Reason], _ = r.Payload["ignored_by"].(string)
		}
		return got
	}
	scoped := read(httptest.NewRequest(http.MethodGet, query, nil).WithContext(scopedCtx("victim.example.com")))
	want := map[string]string{
		"Sig.config:*_Hunting.UNOFFICIAL":         "operator",
		"Sig.store:global:PUA.*":                  "operator",
		"Sig.store:victim.example.com:Php.Test.*": "store:victim.example.com:Php.Test.*",
		"Sig.store:other.example.com:X.*":         "operator",
	}
	for sig, w := range want {
		if scoped[sig] != w {
			t.Errorf("scoped ignored_by for %s = %q, want %q", sig, scoped[sig], w)
		}
	}
	admin := read(httptest.NewRequest(http.MethodGet, query, nil).WithContext(adminCtx()))
	if admin["Sig.config:*_Hunting.UNOFFICIAL"] != "config:*_Hunting.UNOFFICIAL" || admin["Sig.store:global:PUA.*"] != "store:global:PUA.*" {
		t.Errorf("admin lost ignored_by: %+v", admin)
	}
}
