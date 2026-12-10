package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// formAbuseShutdownBudget bounds the shutdown save (a shadow signal's
// baseline never holds a stop up).
const formAbuseShutdownBudget = 3 * time.Second

// startFormAbusePersist restores the form_abuse baseline (the shadow
// signal's 14 finished days per form endpoint; webdetector/form_abuse.go)
// and saves it every FormAbuseSaveEvery until ctx ends, so a restart (a
// deploy) keeps it.
func startFormAbusePersist(ctx context.Context) {
	n, err := webdet.LoadFormAbuse()
	if err != nil {
		logging.Logf("[form_abuse] restore failed, starting empty (the first save, in %s, replaces the file): %v", webdet.FormAbuseSaveEvery, err)
	} else if n > 0 {
		logging.Logf("[form_abuse] restored %d endpoints", n)
	}
	go func() {
		t := time.NewTicker(webdet.FormAbuseSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveFormAbuse()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[form_abuse] save failed (retried every %s, logged again on recovery): %v", webdet.FormAbuseSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[form_abuse] save works again")
				}
			}
		}
	}()
}

// saveFormAbuseOnShutdown is the bounded shutdown save.
func saveFormAbuseOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveFormAbuse() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[form_abuse] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(formAbuseShutdownBudget):
		logging.Logf("[form_abuse] shutdown save timed out after %s (%s); the last periodic one stands", formAbuseShutdownBudget, sig)
	}
}
