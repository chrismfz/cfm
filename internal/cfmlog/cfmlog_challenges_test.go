package cfmlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The challenges source reads the log being written: never the challenge
// access log while either challenges log exists, empty or not.
func TestChallengesLogPath(t *testing.T) {
	dir := t.TempDir()
	text, js := filepath.Join(dir, "c.log"), filepath.Join(dir, "c.json.log")
	if got := ChallengesLogPath(text, js); got != "" {
		t.Fatalf("neither: %q", got)
	}
	_ = os.WriteFile(text, nil, 0o600)
	if got := ChallengesLogPath(text, js); got != text {
		t.Fatalf("empty text only: %q", got)
	}
	_ = os.WriteFile(js, nil, 0o600)
	if got := ChallengesLogPath(text, js); got != js {
		t.Fatalf("both empty, same time: %q", got)
	}
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(js, old, old)
	if got := ChallengesLogPath(text, js); got != js {
		t.Fatalf("empty text log won: %q", got)
	}
	_ = os.WriteFile(text, []byte("x\n"), 0o600)
	if got := ChallengesLogPath(text, js); got != text {
		t.Fatalf("JSON left behind: %q", got)
	}
}

// fileCandidates order for challenges: JSON, text, then the access log.
func TestChallengesCandidatesOrder(t *testing.T) {
	p := fileCandidates["challenges"]
	if len(p) != 3 || filepath.Base(p[0]) != "cfm.challenges.json.log" || filepath.Base(p[1]) != "cfm.challenges.log" {
		t.Fatalf("challenges candidates: %v", p)
	}
}
