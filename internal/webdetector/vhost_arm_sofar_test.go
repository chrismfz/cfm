package webdetector

import (
	"fmt"
	"testing"
	"time"
)

// The open arm's counters read at a run, before the arm closes: the same
// counters arm_outcome writes, and "-" with no open arm.
func TestArmSoFarField(t *testing.T) {
	l := newArmLedger()
	on := time.Unix(1_800_000_000, 0)
	if got := l.soFarField("shop.example.gr", on); got != " arm_on=- arm_min=- arm_ch=- arm_bot=- arm_sol=- arm_rej=- arm_rejc=- arm_rejn=- arm_ask=- arm_askc=- arm_clk=- arm_aud=-" {
		t.Fatalf("no arm: %q", got)
	}
	l.openArm("shop.example.gr", "uniqip_on", SuspiciousRow{Host: "shop.example.gr", UniqueIPs: 200}, 25*time.Minute, 1, on)
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		l.noteChallenged("shop.example.gr", ip, "mozilla/5.0 (windows nt 10.0) chrome/131.0")
		l.noteVerifyCC("shop.example.gr", ip, armVerifyReject, "")
		l.noteVerifyCC("shop.example.gr", ip, armVerifyReject, "") // a farm retries: events, not clients
	}
	l.noteChallenged("shop.example.gr", "10.0.1.1", "mozilla/5.0 (compatible; googlebot/2.1)")
	l.noteVerifyCC("shop.example.gr", "10.0.0.1", armVerifySolved, "GR")
	l.noteVerifyCC("shop.example.gr", "10.0.0.2", armVerifyAsk, "")
	l.noteVerifyCC("shop.example.gr", "10.0.0.2", armVerifyClick, "")
	want := " arm_on=shop.example.gr arm_min=12 arm_ch=11 arm_bot=1 arm_sol=1 arm_rej=20 arm_rejc=10 arm_rejn=9 arm_ask=1 arm_askc=1 arm_clk=1 arm_aud=GR:100/1"
	if got := l.soFarField("shop.example.gr", on.Add(12*time.Minute+30*time.Second)); got != want {
		t.Fatalf("open arm:\n got %q\nwant %q", got, want)
	}
	// A www. host with no arm of its own books to its apex's.
	if got := l.soFarField("www.shop.example.gr", on.Add(12*time.Minute)); got[:24] != " arm_on=shop.example.gr " {
		t.Fatalf("www twin: %q", got)
	}
	// Closed: gone from the line.
	l.closeArm("shop.example.gr", on.Add(30*time.Minute))
	if got := l.soFarField("shop.example.gr", on.Add(31*time.Minute)); got[:9] != " arm_on=-" {
		t.Fatalf("closed: %q", got)
	}
}
