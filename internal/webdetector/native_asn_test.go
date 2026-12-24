package webdetector

import (
	"testing"
	"time"

	"cfm/internal/edgenative"
)

type asnBuildEnricher struct {
	countingEnricher
	asked int
}

func (e *asnBuildEnricher) LookupASNBuild(string) (uint, string, uint64) {
	e.asked++
	return 6799, "OTE", 100
}

// The edge's native ASN is compared only when the edge sent it, and an
// enricher that cannot say its database's build compares nothing.
func TestSeeNativeASN(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.seeNativeASN("192.0.2.1", "6799", "100") // no enricher
	b.enr = &countingEnricher{}
	b.seeNativeASN("192.0.2.1", "6799", "100")
	e := &asnBuildEnricher{}
	b.enr = e
	b.seeNativeASN("192.0.2.1", "", "")
	b.seeNativeASN("", "6799", "100")
	if e.asked != 0 {
		t.Fatalf("looked up %d times for nothing", e.asked)
	}
	before := edgenative.ASN.Read()
	b.seeNativeASN("192.0.2.1", "6799", "100")
	b.seeNativeASN("192.0.2.1", "3329", "100")
	after := edgenative.ASN.Read()
	if after.V4.Agree-before.V4.Agree != 1 || after.V4.Differ-before.V4.Differ != 1 {
		t.Errorf("before %+v after %+v", before, after)
	}
}
