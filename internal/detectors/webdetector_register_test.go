package detectors

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestValidateChallengeHostPatterns(t *testing.T) {
	tests := []struct {
		name    string
		key     string
		entries []string
		wantErr bool
	}{
		{name: "exact", key: "CHALLENGE_VHOST", entries: []string{"cpanel.example.com"}, wantErr: false},
		{name: "suffix wildcard", key: "CHALLENGE_VHOST", entries: []string{"*.example.com"}, wantErr: false},
		{name: "prefix-label wildcard", key: "CHALLENGE_VHOST", entries: []string{"cpanel.*"}, wantErr: false},
		{name: "invalid wildcard placement", key: "CHALLENGE_VHOST", entries: []string{"cp*nel.example.com"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateChallengeHostPatterns(tt.key, tt.entries)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateChallengeHostPatterns() error=%v wantErr=%v", err, tt.wantErr)
			}
		})
	}
}

func TestChallengeVhostListParsing_NormalizesWhitespace(t *testing.T) {
	raw := "  cpanel.* ,   whm.*  "
	var got []string
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ':' || r == ' ' || r == '\t'
	}) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			got = append(got, h)
		}
	}
	want := []string{"cpanel.*", "whm.*"}
	if len(got) != len(want) {
		t.Fatalf("parsed len=%d want len=%d parsed=%v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parsed[%d]=%q want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}

func TestKVDurOpenRestyOkIPTTL_DefaultWhenMissing(t *testing.T) {
	kv := KV{}
	got := kvDur(kv, "OPENRESTY_OK_IP_TTL", time.Minute)
	if got != time.Minute {
		t.Fatalf("kvDur missing key = %v, want %v", got, time.Minute)
	}
}

func TestKVDurOpenRestyOkIPTTL_ExplicitZeroPreserved(t *testing.T) {
	kv := KV{"OPENRESTY_OK_IP_TTL": "0"}
	got := kvDur(kv, "OPENRESTY_OK_IP_TTL", time.Minute)
	if got != 0 {
		t.Fatalf("kvDur explicit zero = %v, want 0", got)
	}
}

// The would_target / shift= UA kind is gated on ABUSE_SHADOW alone
// (webdetector TestShadowUAKind_GatedOnAbuseShadowOnly): pin that the
// register path reads that key into the field, so the kind never again
// hangs on a key no code reads (CHALLENGE_UNIQUA_MIN, 2026-12-08).
func TestWebdetRegister_ReadsAbuseShadow(t *testing.T) {
	src, err := os.ReadFile("webdetector_register.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`AbuseShadow:\s+kvBool\(kv, "ABUSE_SHADOW", `).Match(src) {
		t.Fatal(`webdetector_register.go must read ABUSE_SHADOW into AbuseShadow`)
	}
}

// CHALLENGE_UNIQUA is read (2026-12-08; until then no code read its keys):
// MIN, TTL and CAP through the typed readers, the mode as a string with
// "log" the default.
func TestWebdetRegister_ReadsUniqUAKeys(t *testing.T) {
	src, err := os.ReadFile("webdetector_register.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, re := range []string{
		`ChallengeIPUniqUAMin:\s+kvInt\(kv, "CHALLENGE_UNIQUA_MIN", 0\)`,
		`ChallengeIPUniqUATTL:\s+kvDur\(kv, "CHALLENGE_UNIQUA_TTL", `,
		`ChallengeIPUniqUACap:\s+kvInt\(kv, "CHALLENGE_UNIQUA_CAP", `,
		`ChallengeIPUniqUAMode:\s+kvStrClean\(kv, "CHALLENGE_UNIQUA_MODE", "log"\)`,
	} {
		if !regexp.MustCompile(re).Match(src) {
			t.Errorf("webdetector_register.go does not read %s", re)
		}
	}
	if strings.Contains(string(src), "ChallengeIPMalformed") {
		t.Error("the retired CHALLENGE_MALFORMED rule is still configured")
	}
}

// The reference config ships CHALLENGE_UNIQUA in its safe state: log mode
// at the operator's bar of 12, and no CHALLENGE_MALFORMED key.
func TestReferenceUniqUAIsLogOnly(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "detectors.conf")
	secs, err := ReadSectionsFile(path)
	if err != nil {
		t.Fatalf("ReadSectionsFile: %v", err)
	}
	wd := secs.ByName["webdetector"]
	if got := kvStrClean(wd, "CHALLENGE_UNIQUA_MODE", ""); got != "log" {
		t.Errorf("CHALLENGE_UNIQUA_MODE = %q, want log", got)
	}
	if got := kvInt(wd, "CHALLENGE_UNIQUA_MIN", -1); got != 12 {
		t.Errorf("CHALLENGE_UNIQUA_MIN = %d, want 12", got)
	}
	for _, k := range []string{"CHALLENGE_MALFORMED_MIN", "CHALLENGE_MALFORMED_TTL"} {
		if _, ok := wd[k]; ok {
			t.Errorf("the reference still carries the retired %s", k)
		}
	}
}
