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

	withCreds := *cfg
	withCreds.AccountID, withCreds.LicenseKey = "acct", "key"
	l.ApplyConfig(ctx, &withCreds)
	if !l.started || l.applied == first {
		t.Fatal("not rebuilt after credentials were added")
	}

	off := withCreds
	off.Enabled = false
	l.ApplyConfig(ctx, &off)
	if l.started {
		t.Fatal("still running after MAXMIND_ENABLED=0")
	}
}
