package main

import (
	"context"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// challengeGroupsShutdownBudget bounds the shutdown save (display data never
// holds a stop up).
const challengeGroupsShutdownBudget = 3 * time.Second

// startChallengeGroupsPersist restores the challenge groups (G0, display
// only; webdetector/challenge_groups.go) and saves them every
// ChallengeGroupsSaveEvery until ctx ends, so a restart (a deploy) keeps the
// groups of the last 24 h.
func startChallengeGroupsPersist(ctx context.Context) {
	n, err := webdet.LoadChallengeGroups()
	if err != nil {
		logging.Logf("[challenge_groups] restore failed, starting empty: %v", err)
	} else if n > 0 {
		logging.Logf("[challenge_groups] restored %d keys", n)
	}
	go func() {
		t := time.NewTicker(webdet.ChallengeGroupsSaveEvery)
		defer t.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				err := webdet.SaveChallengeGroups()
				switch {
				case err != nil && !failing:
					failing = true
					logging.Logf("[challenge_groups] save failed (retried every %s, logged again on recovery): %v", webdet.ChallengeGroupsSaveEvery, err)
				case err == nil && failing:
					failing = false
					logging.Logf("[challenge_groups] save works again")
				}
			}
		}
	}()
}

// saveChallengeGroupsOnShutdown is the bounded shutdown save.
func saveChallengeGroupsOnShutdown(sig string) {
	done := make(chan error, 1)
	go func() { done <- webdet.SaveChallengeGroups() }()
	select {
	case err := <-done:
		if err != nil {
			logging.Logf("[challenge_groups] shutdown save failed (%s): %v", sig, err)
		}
	case <-time.After(challengeGroupsShutdownBudget):
		logging.Logf("[challenge_groups] shutdown save timed out after %s (%s); the last periodic one stands", challengeGroupsShutdownBudget, sig)
	}
}
