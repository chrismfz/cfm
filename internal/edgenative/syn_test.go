package edgenative

import "testing"

func TestSYNShadow(t *testing.T) {
	var s SYNShadow
	s.See("", "")
	if r := s.Read(); r != (SYNCompared{}) {
		t.Fatalf("nothing sent was counted: %+v", r)
	}
	const linux, win = "mstnw/64240/1460/7/57/d", "mnwnns/64240/1460/8/120/d"
	s.See(linux, linux)
	s.See(linux, "")
	if r := s.Read(); r.Same != 1 || r.OlderOnly != 1 || r.Since == 0 || r.BadAt != 0 || r.New != "" {
		t.Fatalf("%+v", r)
	}
	s.See(linux, win)
	if r := s.Read(); r.Differ != 1 || r.BadAt == 0 || r.Older != linux || r.New != win {
		t.Fatalf("%+v", r)
	}
	s.See("", win)
	if r := s.Read(); r.NewOnly != 1 || r.Older != "" || r.New != win || r.Same != 1 {
		t.Fatalf("%+v", r)
	}
}
