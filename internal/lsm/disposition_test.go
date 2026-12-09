package lsm

import (
	"testing"
	"time"
)

func TestLogOnlyDisposition(t *testing.T) {
	read := EventFlagPtraceRead | EventFlagPtraceSameUid
	base := Event{
		PolicyID: PolicyPtraceAccess, Comm: "lsphp", Filename: "lsphp",
		Flags: read, UID: 1108, PPid: 4100, AuxPID: 4100, AuxUID: 1108,
	}
	cases := []struct {
		name string
		mut  func(*Event)
		want bool
	}{
		{"lsphp reads its parent", func(*Event) {}, true},
		{"a sibling read (pgrep, an IDE keeper)", func(e *Event) { e.AuxPID = 4101; e.Comm = "sh"; e.Filename = "language_server" }, true},
		{"any lister comm", func(e *Event) { e.Comm = "cloudlinux-top"; e.Filename = "lsphp" }, true},
		{"unknown parent, still a same-uid read", func(e *Event) { e.PPid = 0; e.AuxPID = 0 }, true},
		{"attach + read notifies", func(e *Event) { e.Flags |= EventFlagPtraceAttach }, false},
		{"attach alone notifies", func(e *Event) { e.Flags = EventFlagPtraceAttach | EventFlagPtraceSameUid }, false},
		{"no mode bits notifies", func(e *Event) { e.Flags = EventFlagPtraceSameUid }, false},
		{"cross-uid read notifies", func(e *Event) { e.Flags = EventFlagPtraceRead; e.AuxUID = 0 }, false},
		{"other policy notifies", func(e *Event) { e.PolicyID = PolicyCredEscal }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := base
			tc.mut(&ev)
			if got := logOnlyDisposition(ev); got != tc.want {
				t.Fatalf("logOnlyDisposition = %v, want %v (ev=%+v)", got, tc.want, ev)
			}
		})
	}
}

// A log-only event counts against its own bucket per uid: it can never use
// up OBS-004's notified cap, and one account's flood can never use up the
// log budget of another account (the single read that names a web shell).
func TestLogOnlyRateBucketsArePerPolicyAndUid(t *testing.T) {
	a := logOnlyRateKey(PolicyPtraceAccess, 1148)
	b := logOnlyRateKey(PolicyPtraceAccess, 1108)
	if a == PolicyPtraceAccess || a == b {
		t.Fatalf("keys must differ from the policy's and between uids: %q %q", a, b)
	}
	s := &eventSink{rate: map[PolicyID]*eventRateBucket{}}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 50; i++ {
		s.rateAllow(a, 5, now) // an IDE keeper on uid 1148
	}
	if ok, _ := s.rateAllow(b, 5, now); !ok {
		t.Fatal("uid 1108's single read was suppressed by uid 1148's flood")
	}
	if ok, _ := s.rateAllow(PolicyPtraceAccess, 5, now); !ok {
		t.Fatal("a notified OBS-004 event was suppressed by log-only traffic")
	}
}

func TestDispositionForWiring(t *testing.T) {
	quiet := Event{
		PolicyID: PolicyPtraceAccess, Comm: "sh", Filename: "language_server",
		Flags: EventFlagPtraceRead | EventFlagPtraceSameUid, UID: 1148, PPid: 1, AuxPID: 7,
	}
	d := dispositionFor(quiet)
	if !d.mute || d.rateKey != logOnlyRateKey(PolicyPtraceAccess, 1148) ||
		d.logSuffix != " disposition=log_only" || d.extraValue != "log_only" {
		t.Fatalf("log-only disposition = %+v", d)
	}
	loud := quiet
	loud.Flags |= EventFlagPtraceAttach
	d = dispositionFor(loud)
	if d.mute || d.rateKey != PolicyPtraceAccess || d.logSuffix != "" || d.extraValue != "" {
		t.Fatalf("notified disposition = %+v", d)
	}
}
