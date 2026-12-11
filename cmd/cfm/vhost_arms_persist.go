package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// vhostArmsShutdownBudget bounds the shutdown save.
const vhostArmsShutdownBudget = 3 * time.Second

// startVhostArmsPersist restores the open automatic vhost arms (P5b,
// webdetector/vhost_arm_rehydrate.go) for the first evaluation to adopt, and
// saves them every VhostArmsSaveEvery until ctx ends. Before the detectors
// start: the first evaluation reads the snapshot.
func startVhostArmsPersist(ctx context.Context) {
	n, err := webdet.LoadVhostArms()
	if err != nil {
		logging.Logf("[vhost_arms] restore failed, the open arms are reported lost (auto_lost): %v", err)
	} else if n > 0 {
		logging.Logf("[vhost_arms] read %d open arms for the first evaluation", n)
	}
	go func() {
		t := time.NewTicker(webdet.VhostArmsSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveVhostArms()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[vhost_arms] save failed (retried every %s, logged again on recovery): %v", webdet.VhostArmsSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[vhost_arms] save works again")
				}
			}
		}
	}()
}

// saveVhostArmsOnShutdown is the bounded shutdown save.
func saveVhostArmsOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveVhostArms() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[vhost_arms] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(vhostArmsShutdownBudget):
		logging.Logf("[vhost_arms] shutdown save timed out after %s (%s); the last periodic one stands", vhostArmsShutdownBudget, sig)
	}
}
