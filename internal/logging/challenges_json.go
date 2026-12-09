package logging

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// The challenges log as JSON Lines, next to the text log:
// <CHALLENGES file minus .log>.json.log (default
// /var/log/cfm/cfm.challenges.json.log, rotated by the /var/log/cfm/*.log
// block of configs/logrotate-cfm). Every line LogfCHALLENGES writes is also
// one object here, built from that same message (ChallengeLineJSON), so the
// two never drift. Node-local only: no API or agent sync ships it.
// [webdetector] CHALLENGE_JSON_LOG (default 1) switches it; off, nothing is
// opened. [webdetector] CHALLENGE_TEXT_LOG (default 1) switches the text
// log; it is never off while the JSON log is (ConfigureChallengeLogs).
var (
	challengeTextOff  atomic.Bool // zero value: the text log is written
	challengeJSONOn   atomic.Bool
	challengeJSONMu   sync.Mutex
	challengeJSONPath string
	challengeJSONFile *os.File
	challengeJSONFail bool
)

// challengeJSONPathFor derives the JSON Lines path from the CHALLENGES path.
func challengeJSONPathFor(challengesPath string) string {
	if challengesPath == "" {
		return ""
	}
	return strings.TrimSuffix(challengesPath, ".log") + ".json.log"
}

// ConfigureChallengeLogs applies CHALLENGE_TEXT_LOG and CHALLENGE_JSON_LOG
// (every reload). With the JSON log off the text log stays on whatever text
// says: the challenges log is never switched off whole.
func ConfigureChallengeLogs(text, jsonOn bool) {
	EnableChallengeJSON(jsonOn)
	challengeTextOff.Store(jsonOn && !text)
}

// ChallengeTextEnabled reports whether the text challenges log is written.
func ChallengeTextEnabled() bool { return !challengeTextOff.Load() }

// EnableChallengeJSON turns the JSON Lines sink on or off (every reload).
// Turning it off closes the file.
func EnableChallengeJSON(on bool) {
	challengeJSONMu.Lock()
	defer challengeJSONMu.Unlock()
	challengeJSONOn.Store(on)
	if on {
		challengeJSONFail = false // a reload retries a failed open
		return
	}
	if challengeJSONFile != nil {
		_ = challengeJSONFile.Close()
		challengeJSONFile = nil
	}
	challengeJSONFail = false
}

// ChallengeJSONEnabled reports whether the sink is on (callers skip building
// the object when it is off).
func ChallengeJSONEnabled() bool { return challengeJSONOn.Load() }

// SetChallengeJSONPathForTest points the sink at a test path (and resets it).
func SetChallengeJSONPathForTest(path string) {
	challengeJSONMu.Lock()
	defer challengeJSONMu.Unlock()
	if challengeJSONFile != nil {
		_ = challengeJSONFile.Close()
		challengeJSONFile = nil
	}
	challengeJSONPath, challengeJSONFail = path, false
}

// ChallengeJSON appends one JSON object (no trailing newline) when the sink is
// on and has a path. It opens the file lazily; a failed open is retried only
// on the next EnableChallengeJSON(true) (every config reload) or a path
// reset, so a bad path costs one attempt per reload, not one per solve.
func ChallengeJSON(obj []byte) {
	if !challengeJSONOn.Load() || len(obj) == 0 {
		return
	}
	challengeJSONMu.Lock()
	defer challengeJSONMu.Unlock()
	if !challengeJSONOn.Load() {
		return // switched off while this write waited for the lock
	}
	if challengeJSONFile == nil {
		if challengeJSONPath == "" || challengeJSONFail {
			return
		}
		f, err := os.OpenFile(challengeJSONPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			challengeJSONFail = true
			Logf("[logging] challenges JSON log open failed: %s: %v", challengeJSONPath, err)
			return
		}
		challengeJSONFile = f
	}
	buf := make([]byte, 0, len(obj)+1)
	buf = append(append(buf, obj...), '\n')
	_, _ = challengeJSONFile.Write(buf)
}
