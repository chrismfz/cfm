package maxmindupdater

import (
	"context"
	"testing"
	"time"

	cfgpkg "cfm/internal/config"
)

// Credentials added while the daemon runs used to wait for a restart: the
// updater was rebuilt only when MAXMIND_ENABLED flipped.
func TestLifecycle_RebuildsOnConfigChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// No editions: the updater's checks make no request.
	cfg := &cfgpkg.MaxMindConfig{Enabled: true, Source: "auto", Dir: t.TempDir(), CheckEvery: time.Hour}
	l := NewLifecycle()
	defer l.Stop()

	l.ApplyConfig(ctx, cfg)
	first := l.applied
	if !l.started || first == "" {
		t.Fatal("updater not started")
	}

	same := *cfg
	l.ApplyConfig(ctx, &same)
	if l.applied != first {
		t.Fatal("rebuilt with an unchanged config")
	}

	firstDone := l.done
	withCreds := *cfg
	withCreds.AccountID, withCreds.LicenseKey = "acct", "key"
	l.ApplyConfig(ctx, &withCreds)
	if !l.started || l.applied == first {
		t.Fatal("not rebuilt after credentials were added")
	}
	assertExited(t, firstDone, "the replaced updater")

	secondDone := l.done
	off := withCreds
	off.Enabled = false
	l.ApplyConfig(ctx, &off)
	if l.started {
		t.Fatal("still running after MAXMIND_ENABLED=0")
	}
	assertExited(t, secondDone, "the disabled updater")
}

// Stop returns only once the updater has exited: a cancel alone let its
// first check write .state.json into the directory after Stop returned.
func TestLifecycle_StopWaitsForTheUpdater(t *testing.T) {
	cfg := &cfgpkg.MaxMindConfig{Enabled: true, Source: "auto", Dir: t.TempDir(), CheckEvery: time.Hour}
	l := NewLifecycle()
	l.ApplyConfig(context.Background(), cfg)
	done := l.done
	l.Stop()
	if l.started {
		t.Fatal("still started after Stop")
	}
	assertExited(t, done, "the stopped updater")
	l.Stop() // a second Stop is a no-op
}

// assertExited fails unless done is already closed: the lifecycle call that
// stopped the updater must have waited for it.
func assertExited(t *testing.T, done chan struct{}, what string) {
	t.Helper()
	if done == nil {
		t.Fatalf("%s: no done channel", what)
	}
	select {
	case <-done:
	default:
		t.Fatalf("%s was still running when the lifecycle call returned", what)
	}
}
