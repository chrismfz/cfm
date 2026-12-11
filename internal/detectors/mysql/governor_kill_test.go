package mysql

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newKillTestGovernor returns a Governor with a fixed process snapshot and no
// real DB handle. handleUserKill's authorization/scope checks run before any
// DB work, so the security-relevant paths (400/404/403) never touch the DB;
// the in-scope path reaches ManualKill, which reports "no database handle"
// (db == nil) — enough to prove the scope gate let it through.
func newKillTestGovernor() *Governor {
	g := &Governor{}
	g.state.Processes = []Process{
		{ID: 1, User: "chris_wp", DB: "chris_wp"},
		{ID: 2, User: "other", DB: "otherdb"},
	}
	return g
}

func postKill(g *Governor, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mysql/user-kill?"+query, nil)
	rr := httptest.NewRecorder()
	g.handleUserKill(rr, req)
	return rr
}

func TestUserKill_BadID(t *testing.T) {
	rr := postKill(newKillTestGovernor(), "id=abc&user=chris_wp")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid id, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestUserKill_NotFound(t *testing.T) {
	rr := postKill(newKillTestGovernor(), "id=999&user=chris_wp")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown pid, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestUserKill_OutOfScopeForbidden(t *testing.T) {
	// Scoped caller (user=chris_wp) trying to kill pid 2 (owned by "other").
	rr := postKill(newKillTestGovernor(), "id=2&user=chris_wp&db=chris_wp")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 killing an out-of-scope connection, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestUserKill_InScopePassesScopeGate(t *testing.T) {
	// In-scope kill must NOT be blocked by scope enforcement. With no DB handle
	// in the test, ManualKill reports "no database handle" (HTTP 500) — which
	// still proves the request passed the 400/404/403 gates and reached the kill.
	rr := postKill(newKillTestGovernor(), "id=1&user=chris_wp&db=chris_wp")
	if rr.Code == http.StatusForbidden {
		t.Fatalf("in-scope kill must not be forbidden, got 403 body=%s", rr.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad json response: %v body=%s", err, rr.Body.String())
	}
	if got, _ := resp["action"].(string); got != "KILL QUERY" {
		t.Fatalf("expected default action KILL QUERY, got %q", got)
	}
	if res, _ := resp["result"].(string); !strings.Contains(res, "no database handle") {
		t.Fatalf("expected the kill to be attempted (no db handle in test), got result=%q", res)
	}
}

func TestUserKill_TypeConnection(t *testing.T) {
	rr := postKill(newKillTestGovernor(), "id=1&type=connection&user=chris_wp")
	var resp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if got, _ := resp["action"].(string); got != "KILL CONNECTION" {
		t.Fatalf("expected action KILL CONNECTION for type=connection, got %q", got)
	}
}

func TestUserKill_AdminCanTargetAnyButStillNotFound(t *testing.T) {
	// No user=/db= → admin context (no scope filter). Unknown pid still 404.
	rr := postKill(newKillTestGovernor(), "id=999")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for admin unknown pid, got %d body=%s", rr.Code, rr.Body.String())
	}
}

// expect_user: an id that now belongs to another user is refused (409), so
// cfm mysqltop never kills a reused id the operator did not look at.
func TestUserKill_ExpectUserMismatchConflicts(t *testing.T) {
	rr := postKill(newKillTestGovernor(), "id=2&expect_user=chris_wp")
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for an id owned by another user, got %d body=%s", rr.Code, rr.Body.String())
	}
	// MySQL user names are case-sensitive: CHRIS_WP is not chris_wp.
	rr = postKill(newKillTestGovernor(), "id=1&expect_user=CHRIS_WP")
	if rr.Code != http.StatusConflict {
		t.Fatalf("expect_user compares exactly, got %d body=%s", rr.Code, rr.Body.String())
	}
	// Matching user passes the gate and reaches the kill.
	rr = postKill(newKillTestGovernor(), "id=1&expect_user=chris_wp")
	if rr.Code == http.StatusConflict || rr.Code == http.StatusForbidden {
		t.Fatalf("matching expect_user must reach the kill, got %d body=%s", rr.Code, rr.Body.String())
	}
	// A scoped caller gets 403 (scope first), never a 409 that would reveal
	// whom an out-of-scope id belongs to.
	rr = postKill(newKillTestGovernor(), "id=2&user=chris_wp&expect_user=nobody")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope + expect_user: got %d, want 403", rr.Code)
	}
}

// expect_min_time: the screen showed a statement running 20 s; the live row
// says 3 s, so the connection runs a newer statement. Refuse, never kill it.
func TestUserKill_ExpectMinTimeRefusesANewerStatement(t *testing.T) {
	g := newKillTestGovernor()
	g.state.Processes[0].TimeSec = 3
	if rr := postKill(g, "id=1&expect_user=chris_wp&expect_min_time=20"); rr.Code != http.StatusConflict {
		t.Fatalf("newer statement: got %d, want 409 body=%s", rr.Code, rr.Body.String())
	}
	if rr := postKill(g, "id=1&expect_min_time=2"); rr.Code == http.StatusConflict {
		t.Fatalf("same statement (TIME grew): got 409 body=%s", rr.Body.String())
	}
	if rr := postKill(g, "id=1&expect_min_time=x"); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad expect_min_time: got %d", rr.Code)
	}
}

// expect_info: the screen showed a 1 s statement; the same user's next
// statement on that id is soon as old, so expect_min_time passes it. The
// statement text does not.
func TestUserKill_ExpectInfoRefusesAnotherStatement(t *testing.T) {
	g := newKillTestGovernor()
	g.state.Processes[0].Info = "UPDATE wp_options SET option_value = 'b'"
	g.state.Processes[0].TimeSec = 1
	seen := statementHash("SELECT * FROM wp_posts")
	if rr := postKill(g, "id=1&expect_user=chris_wp&expect_min_time=1&expect_info="+seen); rr.Code != http.StatusConflict {
		t.Fatalf("another statement: got %d, want 409 body=%s", rr.Code, rr.Body.String())
	}
	same := statementHash(g.state.Processes[0].Info)
	if rr := postKill(g, "id=1&expect_user=chris_wp&expect_min_time=1&expect_info="+strings.ToUpper(same)); rr.Code == http.StatusConflict {
		t.Fatalf("same statement: got 409 body=%s", rr.Body.String())
	}
	// Scope first: an out-of-scope id is 403 whatever expect_info says.
	if rr := postKill(g, "id=2&user=chris_wp&expect_info="+seen); rr.Code != http.StatusForbidden {
		t.Fatalf("out of scope + expect_info: got %d, want 403", rr.Code)
	}
}

// The caller hashes the Info it decoded from /state's JSON, the daemon the
// raw processlist text: a statement with invalid UTF-8 (a binary literal)
// must hash the same on both sides.
func TestStatementHash_SurvivesTheJSONRoundTrip(t *testing.T) {
	raw := "INSERT INTO t VALUES ('\xff\xfe" + "abc')"
	b, err := json.Marshal(Process{Info: raw})
	if err != nil {
		t.Fatal(err)
	}
	var seen Process
	if err := json.Unmarshal(b, &seen); err != nil {
		t.Fatal(err)
	}
	if seen.Info == raw {
		t.Fatal("fixture: the round trip should have changed the text")
	}
	if statementHash(seen.Info) != statementHash(raw) {
		t.Fatalf("hash differs across the JSON round trip: %q vs %q", seen.Info, raw)
	}
	if statementHash("SELECT 1") == statementHash("SELECT 2") {
		t.Fatal("different statements hash the same")
	}
}

// The TUI's own kill call (liveKillFunc, the real one) sends what the screen
// showed, and the daemon refuses when the id now runs another statement.
func TestLiveKill_SendsWhatTheScreenShowed(t *testing.T) {
	g := newKillTestGovernor()
	g.state.Processes[0].Info = "UPDATE wp_options SET option_value = 'b'"
	g.state.Processes[0].TimeSec = 1
	var q string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.RawQuery
		g.handleUserKill(w, r)
	}))
	defer ts.Close()

	shown := Process{ID: 1, User: "chris_wp", DB: "chris_wp", TimeSec: 1, Info: "SELECT * FROM wp_posts"}
	_, err := liveKillFunc(ts.URL, shown, false, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "another statement") {
		t.Fatalf("kill of a replaced statement: err=%v (query %s)", err, q)
	}
	for _, want := range []string{"expect_user=chris_wp", "expect_min_time=1", "expect_info=" + statementHash(shown.Info)} {
		if !strings.Contains(q, want) {
			t.Fatalf("kill request %q lacks %q", q, want)
		}
	}
}
