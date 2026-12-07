package maxmindupdater

import (
	"context"
	"fmt"
	"os"

	cfgpkg "cfm/internal/config"
	"cfm/internal/logging"
)

// Lifecycle owns the start/stop state of the MaxMind updater.
// Create once with NewLifecycle, then call ApplyConfig on every daemon tick
// after config is parsed. It is a no-op when nothing relevant has changed.
type Lifecycle struct {
	cancel  context.CancelFunc
	done    chan struct{} // closed when the running updater's goroutine has returned
	started bool
	applied string // fingerprint of the config the running updater was built from
}

// fingerprint covers every field New takes, so a change to any of them
// (credentials added to cfm.api.conf, a new source or edition list) rebuilds
// the updater at the next config apply instead of waiting for a restart.
func fingerprint(cfg *cfgpkg.MaxMindConfig) string {
	return fmt.Sprintf("%v|%s|%s|%s|%v|%s|%s|%s|%s|%v",
		cfg.Enabled, cfg.Source, cfg.AccountID, cfg.LicenseKey, cfg.Editions,
		cfg.Dir, cfg.CheckEvery, cfg.MinAgeBetweenDL, cfg.HTTPTimeout, cfg.Permalinks)
}

// NewLifecycle returns a ready-to-use Lifecycle.
func NewLifecycle() *Lifecycle {
	return &Lifecycle{}
}

// ApplyConfig starts, stops, restarts or does nothing based on cfg.
// Safe to call on every tick — it only acts when the config changes.
func (l *Lifecycle) ApplyConfig(ctx context.Context, cfg *cfgpkg.MaxMindConfig) {
	// apply default dir
	if cfg.Dir == "" {
		cfg.Dir = "/var/lib/cfm/maxmind"
	}

	_ = os.MkdirAll(cfg.Dir, 0o755)
	_ = os.Chmod(cfg.Dir, 0o755)

	if cfg.Enabled && l.started && fingerprint(cfg) != l.applied {
		l.stopAndWait()
		logging.Logf("[maxmind] config changed; restarting the updater")
	}

	switch {
	case cfg.Enabled && !l.started:
		sourceMode := cfg.Source
		provider := "IPLocate"
		if sourceMode == "maxmind" || (sourceMode == "auto" && cfg.AccountID != "" && cfg.LicenseKey != "") {
			provider = "MaxMind"
		}

		upd := New(Config{
			Enabled:         cfg.Enabled,
			AccountID:       cfg.AccountID,
			LicenseKey:      cfg.LicenseKey,
			Editions:        cfg.Editions,
			Dir:             cfg.Dir,
			CheckEvery:      cfg.CheckEvery,
			MinAgeBetweenDL: cfg.MinAgeBetweenDL,
			HTTPTimeout:     cfg.HTTPTimeout,
			Permalinks:      cfg.Permalinks,
			SourceMode:      sourceMode,
		})
		c, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		l.cancel = cancel
		l.done = done
		l.started = true
		l.applied = fingerprint(cfg)
		go func() {
			defer close(done)
			if err := upd.Run(c, func(f string, a ...any) { logging.Logf(f, a...) }); err != nil && c.Err() == nil {
				logging.Logf("[maxmind] updater stopped: %v", err)
			}
		}()
		logging.Logf("[maxmind] updater started (provider=%s source=%s editions=%v dir=%s every=%s min_age=%s)",
			provider, sourceMode, cfg.Editions, cfg.Dir, cfg.CheckEvery, cfg.MinAgeBetweenDL)

	case !cfg.Enabled && l.started:
		l.stopAndWait()
		logging.Logf("[maxmind] updater stopped (disabled)")
	}
}

// Stop cleanly shuts down the updater and returns once it has exited. Call on
// daemon exit.
func (l *Lifecycle) Stop() {
	if l.started {
		l.stopAndWait()
	}
}

// stopAndWait cancels the running updater and waits for its goroutine to
// return. Cancelling alone let the old updater keep writing into its
// directory after a restart or a disable had returned: the run's first check
// (and any check in flight) still finished and saved .state.json through the
// shared .state.json.tmp, so a restart raced two updaters on one directory.
// The wait is short: every request the updater makes carries its context, so
// a cancel ends a download, and what is left is a local state write.
func (l *Lifecycle) stopAndWait() {
	if l.cancel != nil {
		l.cancel()
	}
	if l.done != nil {
		<-l.done
	}
	l.cancel = nil
	l.done = nil
	l.started = false
}
