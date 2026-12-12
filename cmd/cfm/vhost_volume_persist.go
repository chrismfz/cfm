package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// vhostVolumeShutdownBudget bounds the shutdown save.
const vhostVolumeShutdownBudget = 3 * time.Second

// startVhostVolumePersist restores the vol_z store (webdetector/vhost_volume.go,
// shadow: each vhost's 5-minute client counts over 8 days) and saves it every
// VhostVolumeSaveEvery until ctx ends. Before the log tailers count anything.
func startVhostVolumePersist(ctx context.Context) {
	n, err := webdet.LoadVhostVolume()
	if err != nil {
		logging.Logf("[vhost_volume] restore failed, vol_z starts without history: %v", err)
	} else if n > 0 {
		logging.Logf("[vhost_volume] restored %d vhosts", n)
	}
	go func() {
		t := time.NewTicker(webdet.VhostVolumeSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveVhostVolume()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[vhost_volume] save failed (retried every %s, logged again on recovery): %v", webdet.VhostVolumeSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[vhost_volume] save works again")
				}
			}
		}
	}()
}

// saveVhostVolumeOnShutdown is the bounded shutdown save.
func saveVhostVolumeOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveVhostVolume() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[vhost_volume] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(vhostVolumeShutdownBudget):
		logging.Logf("[vhost_volume] shutdown save timed out after %s (%s); the last periodic one stands", vhostVolumeShutdownBudget, sig)
	}
}
