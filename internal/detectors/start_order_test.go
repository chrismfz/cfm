package detectors

import (
	"slices"
	"testing"
)

func TestTheWebDetectorStartsLast(t *testing.T) {
	got := startOrder(map[string]int{"webdetector": 0, "zz_last": 0, "webdetector:two": 0, "login_bruteforce": 0, "account_takeover": 0})
	want := []string{"account_takeover", "login_bruteforce", "zz_last", "webdetector", "webdetector:two"}
	if !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}
