package main

// What the Site Cache gave each site (webdetector/site_cache_history.go), kept as the
// vol_z store is (vhost_volume_persist.go).

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// siteCacheHistoryShutdownBudget bounds the shutdown save.
const siteCacheHistoryShutdownBudget = 3 * time.Second

// startSiteCacheHistoryPersist restores the store and saves it every
// SiteCacheHistorySaveEvery until ctx ends. Before the first log line is counted.
func startSiteCacheHistoryPersist(ctx context.Context) {
	n, err := webdet.LoadSiteCacheHistory()
	if err != nil {
		logging.Logf("[site-cache] the 30-day numbers start anew: %v", err)
	} else if n > 0 {
		logging.Logf("[site-cache] 30-day numbers of %d sites restored", n)
	}
	go func() {
		t := time.NewTicker(webdet.SiteCacheHistorySaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveSiteCacheHistory()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[site-cache] history save failed (retried every %s, logged again on recovery): %v", webdet.SiteCacheHistorySaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[site-cache] history save works again")
				}
			}
		}
	}()
}

// saveSiteCacheHistoryOnShutdown is the bounded shutdown save.
func saveSiteCacheHistoryOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() {
		webdet.FlushSiteCacheAutoPurges() // a save of the last seconds still counts
		done <- webdet.SaveSiteCacheHistory()
	}()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[site-cache] history shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(siteCacheHistoryShutdownBudget):
		logging.Logf("[site-cache] history shutdown save timed out after %s (%s); the last periodic one stands", siteCacheHistoryShutdownBudget, sig)
	}
}
