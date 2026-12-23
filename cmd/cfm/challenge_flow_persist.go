package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// challengeFlowShutdownBudget bounds the shutdown save (a shadow store never holds
// a stop up).
const challengeFlowShutdownBudget = 3 * time.Second

// startChallengeFlowPersist restores the challenge flow (26 hours;
// webdetector/challenge_flow.go) and saves them every ChallengeFlowSaveEvery until ctx
// ends, so a restart (a deploy) keeps them.
func startChallengeFlowPersist(ctx context.Context) {
	n, err := webdet.LoadChallengeFlow()
	if err != nil {
		logging.Logf("[challenge_flow] restore failed: %v (a corrupt file or another version is replaced by the first save, in %s; a file that could not be read is left alone and nothing is saved until the next start)", err, webdet.ChallengeFlowSaveEvery)
	} else if n > 0 {
		logging.Logf("[challenge_flow] restored %d hours", n)
	}
	go func() {
		t := time.NewTicker(webdet.ChallengeFlowSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveChallengeFlow()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[challenge_flow] save failed (retried every %s, logged again on recovery): %v", webdet.ChallengeFlowSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[challenge_flow] save works again")
				}
			}
		}
	}()
}

// saveChallengeFlowOnShutdown is the bounded shutdown save.
func saveChallengeFlowOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveChallengeFlow() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[challenge_flow] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(challengeFlowShutdownBudget):
		logging.Logf("[challenge_flow] shutdown save timed out after %s (%s); the last periodic one stands", challengeFlowShutdownBudget, sig)
	}
}
