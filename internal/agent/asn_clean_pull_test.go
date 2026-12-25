package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	cfgpkg "cfm/internal/config"
)

func TestFetchCleanASNs(t *testing.T) {
	body, status := "", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/asn-reputation/fetch" || r.Header.Get("Token") != "tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := &APIClient{BaseURL: srv.URL, Token: "tok"}

	// cfm-web docs/asn-reputation.md §5
	body = `{"built_at":"2026-12-25T18:00:00+02:00","window":"7d","asns":[{"asn":6079}],"clean":[{"asn":6799,"people":785,"farm":46,"nodes":8},{"asn":0},{"asn":3329}]}`
	asns, at, err := c.FetchCleanASNs(context.Background())
	if err != nil || !reflect.DeepEqual(asns, []uint{6799, 3329}) || at.UTC().Hour() != 16 {
		t.Fatalf("%v %v %v", asns, at, err)
	}
	body = `{"built_at":"2026-12-25T18:00:00+02:00","clean":[]}`
	if asns, _, err := c.FetchCleanASNs(context.Background()); err != nil || len(asns) != 0 {
		t.Errorf("an empty list is a valid answer: %v %v", asns, err)
	}
	for name, b := range map[string]string{
		"an older cfm-web":  `{"built_at":"2026-12-25T18:00:00+02:00","asns":[]}`,
		"a null list":       `{"built_at":"2026-12-25T18:00:00+02:00","clean":null}`,
		"no build time":     `{"clean":[{"asn":6799}]}`,
		"not JSON":          `<html>`,
		"an ASN that isn't": `{"built_at":"2026-12-25T18:00:00+02:00","clean":[{"asn":"x"}]}`,
	} {
		body = b
		if _, _, err := c.FetchCleanASNs(context.Background()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	body, status = `{"error":"stale"}`, http.StatusServiceUnavailable
	if _, _, err := c.FetchCleanASNs(context.Background()); err == nil {
		t.Error("503: no error")
	}
}

// A failed pull keeps the last list (the sink is not called), one pull runs at
// a time, and the next waits for the interval.
func TestStartCleanASNPull(t *testing.T) {
	var hits atomic.Int32
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"built_at":"2026-12-25T18:00:00+02:00","clean":[{"asn":6799}]}`))
	}))
	defer srv.Close()
	r := New(Config{BaseURL: srv.URL, Token: "tok"})
	r.startCleanASNPull() // no sink: no pull
	var sunk atomic.Int32
	r.SetCleanASNSink(func([]uint, time.Time) { sunk.Add(1) })
	wait := func() {
		t.Helper()
		for i := 0; i < 500; i++ {
			r.cleanPull.mu.Lock()
			run := r.cleanPull.running
			r.cleanPull.mu.Unlock()
			if !run {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the pull never ended")
	}
	r.startCleanASNPull()
	r.startCleanASNPull()
	wait()
	r.startCleanASNPull()
	wait()
	if hits.Load() != 1 || sunk.Load() != 1 {
		t.Fatalf("hits %d sunk %d, want 1 1", hits.Load(), sunk.Load())
	}
	fail.Store(true)
	r.cleanPull.mu.Lock()
	r.cleanPull.next = time.Time{}
	r.cleanPull.mu.Unlock()
	r.startCleanASNPull()
	wait()
	if hits.Load() != 2 || sunk.Load() != 1 {
		t.Fatalf("after a failure: hits %d sunk %d, want 2 1", hits.Load(), sunk.Load())
	}
	r.cleanPull.mu.Lock()
	wait4 := time.Until(r.cleanPull.next)
	r.cleanPull.mu.Unlock()
	if wait4 <= 0 || wait4 > cleanASNRetry {
		t.Errorf("after a failure the next pull is in %s, want within %s", wait4, cleanASNRetry)
	}
	// new credentials pull at once
	fail.Store(false)
	r.Update(Config{BaseURL: srv.URL, Token: "tok2"})
	r.startCleanASNPull()
	wait()
	if hits.Load() != 3 || sunk.Load() != 2 {
		t.Fatalf("after new credentials: hits %d sunk %d, want 3 2", hits.Load(), sunk.Load())
	}
}

// The wiring: ApplyConfig hands the sink to the Runner, whose work loop pulls
// at start.
func TestCleanASNSinkThroughTheLifecycle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/asn-reputation/fetch" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_, _ = w.Write([]byte(`{"built_at":"2026-12-25T18:00:00+02:00","clean":[{"asn":6799}]}`))
	}))
	defer srv.Close()
	got := make(chan []uint, 1)
	l := NewLifecycle("test", nil, t.TempDir())
	l.SetCleanASNSink(func(a []uint, _ time.Time) { got <- a })
	cfg := &cfgpkg.Config{}
	cfg.API.URL, cfg.API.AuthToken = srv.URL, "tok"
	l.ApplyConfig(cfg)
	defer l.Stop()
	select {
	case a := <-got:
		if !reflect.DeepEqual(a, []uint{6799}) {
			t.Fatalf("sink got %v", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the work loop never pulled the list")
	}
}

// The pull waits longer than cfm-web's build lock (30 s).
func TestCleanASNClientIsPatient(t *testing.T) {
	r := New(Config{BaseURL: "https://x.invalid", Token: "tok"})
	if d := r.cleanASNClient(r.cur()).http().Timeout; d != cleanASNTimeout || d <= 30*time.Second {
		t.Fatalf("timeout %s", d)
	}
}

// The work loop's tick pulls again once the interval is over.
func TestCleanASNPullRepeatsOnTheTick(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/asn-reputation/fetch" {
			hits.Add(1)
			_, _ = w.Write([]byte(`{"built_at":"2026-12-25T18:00:00+02:00","clean":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	r := New(Config{BaseURL: srv.URL, Token: "tok", Interval: 20 * time.Millisecond})
	r.SetConfigDir(t.TempDir())
	r.SetCleanASNSink(func([]uint, time.Time) {})
	r.Start()
	defer r.Stop()
	for i := 0; i < 500 && hits.Load() < 2; i++ {
		r.cleanPull.mu.Lock()
		r.cleanPull.next = time.Time{}
		r.cleanPull.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() < 2 {
		t.Fatalf("%d pulls, want a second one from the tick", hits.Load())
	}
}
