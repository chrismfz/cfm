package detectors

import (
	"slices"
	"testing"
)

func TestWAFSectionIsOptional(t *testing.T) {
	all := RegisteredTypes()
	if !slices.Contains(all, wafType) || !ConfigSectionOptional(wafType) {
		t.Fatal("[waf] is not a section that a node may have or leave out")
	}
	if got := inventoryTypes(all, map[string]KV{}); slices.Contains(got, wafType) || len(got) != len(all)-1 {
		t.Error("a node without [waf] misses nothing", got)
	}
	if got := inventoryTypes(all, map[string]KV{wafType: {}}); len(got) != len(all) {
		t.Error("one that has it", got)
	}
	fac, ok := getFactory(wafType)
	if !ok {
		t.Fatal("no factory")
	}
	if d, err := fac(wafType, KV{"WAF": "off"}, KV{}); d != nil || err != nil {
		t.Error("it is settings, and no detector", d, err)
	}
}
