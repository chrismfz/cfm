package detconf

import (
	"os"
	"strings"
	"testing"
)

// The fixture is shared with the cfm-admin page's typedValueError, so the page
// and the save-time check refuse the same values.
func TestCheckValue_Fixture(t *testing.T) {
	raw, err := os.ReadFile("../../scripts/tests/fixtures/detector_typed_values.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			t.Fatalf("bad fixture line %q", line)
		}
		err := CheckValue(KeyType(parts[0]), parts[2])
		if wantOK := parts[1] == "ok"; (err == nil) != wantOK {
			t.Errorf("%s %q: want ok=%v, got err=%v", parts[0], parts[2], wantOK, err)
		}
		n++
	}
	if n < 40 {
		t.Fatalf("only %d fixture rows read", n)
	}
}

func TestCheckTyped_UnknownAndEmptyPass(t *testing.T) {
	if err := CheckTyped("NO_SUCH_KEY_WINDOW", "whatever"); err != nil {
		t.Errorf("a key with no typed reader must pass: %v", err)
	}
	if err := CheckTyped("kill_window", "  "); err != nil {
		t.Errorf("an empty value keeps the reader's default and must pass: %v", err)
	}
	if err := CheckTyped("OPENRESTY_OK_IP_TTL", "0"); err != nil {
		t.Errorf("its reader defaults to 0 (off), so 0 must pass: %v", err)
	}
	if err := CheckTyped("KILL_WINDOW", "0"); err == nil {
		t.Error("KILL_WINDOW = 0 must be refused")
	}
	if err := CheckTyped("kill_per_db_per_window", "10m"); err == nil {
		t.Error("KILL_PER_DB_PER_WINDOW is an int; 10m must be refused")
	}
}
