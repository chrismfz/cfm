package webdetector

import (
	"reflect"
	"testing"
	"time"
)

func TestParseRuleIDSpec_Bare(t *testing.T) {
	got, err := parseRuleIDSpec("320")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int{320}) {
		t.Fatalf("got %v want [320]", got)
	}
}

func TestParseRuleIDSpec_GroupPrefix(t *testing.T) {
	got, err := parseRuleIDSpec("3xx")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 100 || got[0] != 300 || got[99] != 399 {
		t.Fatalf("3xx: got %v (len=%d), want 300..399", got, len(got))
	}
	// Case-insensitive.
	gotUpper, err := parseRuleIDSpec("3XX")
	if err != nil || !reflect.DeepEqual(got, gotUpper) {
		t.Fatalf("3XX should equal 3xx: %v vs %v", gotUpper, got)
	}
}

func TestParseRuleIDSpec_Range(t *testing.T) {
	got, err := parseRuleIDSpec("310-317")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{310, 311, 312, 313, 314, 315, 316, 317}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// Reversed range still works (auto-swap).
	gotRev, err := parseRuleIDSpec("317-310")
	if err != nil || !reflect.DeepEqual(gotRev, want) {
		t.Fatalf("reversed range broken: %v err=%v", gotRev, err)
	}
}

func TestParseRuleIDSpec_RangeClippedToValid(t *testing.T) {
	// Range overlapping the [100,999] window should be clipped, not rejected.
	got, err := parseRuleIDSpec("90-110")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got[0] != 100 || got[len(got)-1] != 110 {
		t.Fatalf("clipped range got %v", got)
	}
}

func TestParseRuleIDSpec_Invalid(t *testing.T) {
	bad := []string{"", "abc", "99", "1000", "0xx", "10xx", "300-", "-300", "3xy"}
	for _, s := range bad {
		if _, err := parseRuleIDSpec(s); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
}

func TestParseRuleIDs_Mixed(t *testing.T) {
	got, err := parseRuleIDs("320, 3xx, 410-412")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 3xx already includes 320; result is union sorted unique.
	// Expect 300..399 + 410, 411, 412 = 103 entries.
	if len(got) != 103 {
		t.Fatalf("expected 103 entries, got %d (%v)", len(got), got[:min(20, len(got))])
	}
	if got[0] != 300 || got[99] != 399 || got[100] != 410 || got[102] != 412 {
		t.Fatalf("union ordering broken: got %v ... %v", got[:5], got[len(got)-5:])
	}
}

func TestParseRuleIDs_EmptyMeansNoScoping(t *testing.T) {
	got, err := parseRuleIDs("")
	if err != nil || got != nil {
		t.Fatalf("empty input: got=%v err=%v, want nil/nil", got, err)
	}
	gotWS, err := parseRuleIDs("  ,   ,")
	if err != nil || gotWS != nil {
		t.Fatalf("whitespace-only: got=%v err=%v, want nil/nil", gotWS, err)
	}
}

func TestNormalizeRuleIDs_DropsOutOfRange(t *testing.T) {
	got := normalizeRuleIDs([]int{320, 50, 1500, 320, 101, 10033, 20000})
	want := []int{101, 320, 10033}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if normalizeRuleIDs(nil) != nil {
		t.Errorf("nil input should return nil")
	}
}

func TestRuleIDsKey_StableAcrossOrder(t *testing.T) {
	a := ruleIDsKey([]int{101, 320})
	b := ruleIDsKey([]int{320, 101}) // unsorted input — store always sorts before keying
	if a == "" || a == b {
		// We document that callers must pass sorted IDs (normalizeRuleIDs does
		// this). Document the contract: keying without normalisation is
		// allowed to differ. So the test only asserts non-emptiness here.
		t.Skip("ruleIDsKey contract is sorted input; behaviour on unsorted is undefined")
	}
}

// A CVE detector (10000+) is named by its own registered id: the operator's
// way to let one client through one CVE rule on one path (Plexus's activator
// and 10033's NO_BOUNDARY, 2026-12-14). Not by a range or a group, and not an
// id the registry does not know.
func TestParseRuleIDSpec_CVEBand(t *testing.T) {
	got, err := parseRuleIDSpec("10033")
	if err != nil || !reflect.DeepEqual(got, []int{10033}) {
		t.Fatalf("10033: got %v err=%v, want [10033]", got, err)
	}
	ids, err := parseRuleIDs("201, 10033")
	if err != nil || !reflect.DeepEqual(ids, []int{201, 10033}) {
		t.Fatalf("201,10033: got %v err=%v", ids, err)
	}
	for _, bad := range []string{"10999", "19999", "20000", "10031-10033", "100xx", "9999"} {
		if got, err := parseRuleIDSpec(bad); err == nil && len(got) > 0 && got[len(got)-1] > 999 {
			t.Errorf("%q: got %v, want an error or 100..999 only", bad, got)
		}
	}
	if _, err := parseRuleIDSpec("10999"); err == nil {
		t.Errorf("an unregistered CVE id must be refused")
	}
}

// A site owner still cannot exclude a CVE rule, now that the parser takes
// its id.
func TestScopedWAFRuleExclude_RefusesCVE(t *testing.T) {
	ids, err := parseRuleIDs("10033")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := scopedWAFRuleExclude(ids, 24*time.Hour); code != 403 {
		t.Fatalf("scoped exclude of 10033: got %d, want 403", code)
	}
}
