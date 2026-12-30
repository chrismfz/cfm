package edgenative

import "testing"

func TestSYNCount(t *testing.T) {
	var s SYNCount
	s.See(false, false) // HTTP/3, a proxy's, plain HTTP without one: not counted
	if got := s.Read(); got != (SYNCounts{}) {
		t.Fatalf("%+v", got)
	}
	s.See(true, true)
	s.See(false, true)
	s.See(false, true)
	got := s.Read()
	if got.Since == 0 || got.Seen != 1 || got.None != 2 || got.NoneRun != 2 {
		t.Fatalf("%+v", got)
	}
	s.See(true, false) // plain HTTP with one
	if got = s.Read(); got.Seen != 2 || got.None != 2 || got.NoneRun != 0 {
		t.Fatalf("%+v", got)
	}
}
