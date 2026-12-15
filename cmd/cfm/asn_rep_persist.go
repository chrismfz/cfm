package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// asnRepShutdownBudget bounds the shutdown save (a shadow store never holds
// a stop up).
const asnRepShutdownBudget = 3 * time.Second

// startAsnRepPersist restores the per-ASN outcome counts (7 days;
// webdetector/asn_rep.go) and saves them every AsnRepSaveEvery until ctx
// ends, so a restart (a deploy) keeps them.
func startAsnRepPersist(ctx context.Context) {
	n, err := webdet.LoadAsnRep()
	if err != nil {
		logging.Logf("[asn_rep] restore failed: %v (a corrupt file or another version is replaced by the first save, in %s; a file that could not be read is left alone and nothing is saved until the next start)", err, webdet.AsnRepSaveEvery)
	} else if n > 0 {
		logging.Logf("[asn_rep] restored %d ASNs", n)
	}
	go func() {
		t := time.NewTicker(webdet.AsnRepSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveAsnRep()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[asn_rep] save failed (retried every %s, logged again on recovery): %v", webdet.AsnRepSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[asn_rep] save works again")
				}
			}
		}
	}()
}

// saveAsnRepOnShutdown is the bounded shutdown save.
func saveAsnRepOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveAsnRep() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[asn_rep] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(asnRepShutdownBudget):
		logging.Logf("[asn_rep] shutdown save timed out after %s (%s); the last periodic one stands", asnRepShutdownBudget, sig)
	}
}
