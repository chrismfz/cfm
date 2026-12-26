package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// clientRepeatShutdownBudget bounds the shutdown save (a shadow store never
// holds a stop up).
const clientRepeatShutdownBudget = 3 * time.Second

// startClientRepeatPersist restores the clients' unsolved challenges of the
// last 3 days (webdetector/client_repeat.go) and saves them every
// ClientRepeatSaveEvery until ctx ends. Before the log tailers count anything.
func startClientRepeatPersist(ctx context.Context) {
	n, err := webdet.LoadClientRepeat()
	if err != nil {
		logging.Logf("[client_repeat] restore failed: %v (a corrupt file is replaced by the first save, in %s; a file that could not be read is left alone and nothing is saved until the next start)", err, webdet.ClientRepeatSaveEvery)
	} else if n > 0 {
		logging.Logf("[client_repeat] restored %d clients", n)
	}
	go func() {
		t := time.NewTicker(webdet.ClientRepeatSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveClientRepeat(false)
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[client_repeat] save failed (retried every %s, logged again on recovery): %v", webdet.ClientRepeatSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[client_repeat] save works again")
				}
			}
		}
	}()
}

// saveClientRepeatOnShutdown is the bounded shutdown save.
func saveClientRepeatOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveClientRepeat(true) }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[client_repeat] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(clientRepeatShutdownBudget):
		logging.Logf("[client_repeat] shutdown save timed out after %s (%s); the last periodic one stands", clientRepeatShutdownBudget, sig)
	}
}
