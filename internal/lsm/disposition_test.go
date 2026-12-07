package lsm

import (
	"testing"
	"time"
)

func TestLogOnlyDisposition(t *testing.T) {
	read := EventFlagPtraceRead | EventFlagPtraceSameUid
	base := Event{
		PolicyID: PolicyPtraceAccess, Comm: "lsphp", Filename: "lsphp",
		Flags: read, PPid: 4100, AuxPID: 4100, AuxUID: 1108,
	}
	cases := []struct {
		name string
		mut  func(*Event)
		want bool
	}{
		{"lsphp reads its parent lsphp", func(*Event) {}, true},
		{"attach to the parent still notifies", func(e *Event) { e.Flags |= EventFlagPtraceAttach }, false},
		{"attach without read still notifies", func(e *Event) { e.Flags = EventFlagPtraceAttach | EventFlagPtraceSameUid }, false},
		{"no mode bits notifies", func(e *Event) { e.Flags = EventFlagPtraceSameUid }, false},
		{"cross-uid notifies", func(e *Event) { e.Flags = EventFlagPtraceRead }, false},
		{"a sibling notifies", func(e *Event) { e.AuxPID = 4101 }, false},
		{"unknown parent notifies", func(e *Event) { e.PPid = 0; e.AuxPID = 0 }, false},
		{"target not lsphp notifies", func(e *Event) { e.Filename = "bash" }, false},
		{"caller not lsphp notifies", func(e *Event) { e.Comm = "php" }, false},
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

// A log-only event counts against its own rate bucket: a busy LSAPI site
// must not use up OBS-004's cap and suppress a notified event.
func TestLogOnlyRateBucketIsSeparate(t *testing.T) {
	if logOnlyRateKey(PolicyPtraceAccess) == PolicyPtraceAccess {
		t.Fatal("log-only rate key must differ from the policy's own")
	}
	s := &eventSink{rate: map[PolicyID]*eventRateBucket{}}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 50; i++ {
		s.rateAllow(logOnlyRateKey(PolicyPtraceAccess), 5, now)
	}
	if ok, _ := s.rateAllow(PolicyPtraceAccess, 5, now); !ok {
		t.Fatal("a notified OBS-004 event was suppressed by log-only traffic")
	}
}

func TestDispositionForWiring(t *testing.T) {
	quiet := Event{
		PolicyID: PolicyPtraceAccess, Comm: "lsphp", Filename: "lsphp",
		Flags: EventFlagPtraceRead | EventFlagPtraceSameUid, PPid: 7, AuxPID: 7,
	}
	d := dispositionFor(quiet)
	if !d.mute || d.rateKey != logOnlyRateKey(PolicyPtraceAccess) ||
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
