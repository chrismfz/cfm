package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// crowdFilesShutdownBudget bounds the shutdown save (it never holds a stop up).
const crowdFilesShutdownBudget = 3 * time.Second

// startCrowdFilesPersist restores who loads files of which vhost
// (webdetector/challenge_crowd_persist.go) and saves it every
// CrowdFilesSaveEvery until ctx ends, so the crowd challenge knows a site's
// visitors right after a restart. Before the log tailers count anything.
func startCrowdFilesPersist(ctx context.Context) {
	n, err := webdet.LoadCrowdFiles()
	if err != nil {
		logging.Logf("[crowd_files] restore failed: %v (a corrupt file or another version is replaced by the first save, in %s; a file that could not be read is left alone and nothing is saved until the next start)", err, webdet.CrowdFilesSaveEvery)
	} else if n > 0 {
		logging.Logf("[crowd_files] restored %d vhosts", n)
	}
	go func() {
		t := time.NewTicker(webdet.CrowdFilesSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveCrowdFiles()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[crowd_files] save failed (retried every %s, logged again on recovery): %v", webdet.CrowdFilesSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[crowd_files] save works again")
				}
			}
		}
	}()
}

// saveCrowdFilesOnShutdown is the bounded shutdown save.
func saveCrowdFilesOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveCrowdFiles() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[crowd_files] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(crowdFilesShutdownBudget):
		logging.Logf("[crowd_files] shutdown save timed out after %s (%s); the last periodic one stands", crowdFilesShutdownBudget, sig)
	}
}
