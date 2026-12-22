package logins

import (
	"fmt"
	"testing"
	"time"
)

func TestReportTake(t *testing.T) {
	Take()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	Report(Event{At: now, Service: SSH, User: "deploy", IP: "203.0.113.5"})
	Report(Event{At: now, Service: SSH, User: "", IP: "203.0.113.5"})
	// a mail client polling: one report per half hour, its /64 one client
	for i := 0; i < 20; i++ {
		Report(Event{At: now.Add(time.Duration(i) * time.Minute), Service: Mail, User: "a@example.gr", IP: fmt.Sprintf("2001:db8:1:2::%x", i+1)})
	}
	Report(Event{At: now.Add(31 * time.Minute), Service: Mail, User: "a@example.gr", IP: "2001:db8:1:2::1"})
	ev, lost := Take()
	if len(ev) != 3 || lost != 0 {
		t.Fatalf("got %d events, %d lost: %+v", len(ev), lost, ev)
	}
	if ev, _ := Take(); len(ev) != 0 {
		t.Fatalf("taken twice: %+v", ev)
	}
}

func TestReportIsBounded(t *testing.T) {
	Take()
	for i := 0; i < maxPending+5; i++ {
		Report(Event{Service: SSH, User: fmt.Sprint(i), IP: "203.0.113.5"})
	}
	ev, lost := Take()
	if len(ev)+lost != maxPending+5 || len(ev) > maxPending || lost == 0 || ev[len(ev)-1].User != fmt.Sprint(maxPending+4) {
		t.Fatalf("%d events, %d lost, last %+v", len(ev), lost, ev[len(ev)-1])
	}
}

// Mail never pushes out an ssh or FTP login.
func TestMailHasItsOwnBound(t *testing.T) {
	Take()
	now := time.Now()
	Report(Event{At: now, Service: SSH, User: "deploy", IP: "203.0.113.5"})
	for i := 0; i < maxPending+10; i++ {
		Report(Event{At: now, Service: Mail, User: fmt.Sprintf("u%d@example.gr", i), IP: "203.0.113.5"})
	}
	ev, lost := Take()
	if lost != 0 || len(ev) > maxPendingMail+1 || ev[len(ev)-1].User != "deploy" {
		t.Fatalf("%d events, %d lost, last %+v", len(ev), lost, ev[len(ev)-1])
	}
}

// WordPress logins (a busy shop's customers) never push out an ssh one.
func TestWordPressHasItsOwnBound(t *testing.T) {
	Take()
	Report(Event{Service: SSH, User: "deploy", IP: "203.0.113.5"})
	for i := 0; i < maxPendingW+10; i++ {
		Report(Event{Service: WordPress, User: "shop.example.gr", IP: "203.0.113.5"})
	}
	ev, lost := Take()
	if lost != 0 || len(ev) > maxPendingW+1 || ev[len(ev)-1].User != "deploy" {
		t.Fatalf("%d events, %d lost", len(ev), lost)
	}
	if ev, _ := Take(); len(ev) != 0 {
		t.Fatal("taken twice")
	}
}
