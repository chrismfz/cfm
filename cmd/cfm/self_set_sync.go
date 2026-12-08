package main

import (
	"context"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/logging"
)

// runSelfSetSync keeps self_v4/self_v6 in step with the local addresses until
// ctx ends: every interval it asks the backend to re-read its interfaces,
// which writes only when the addresses changed or the last write failed.
func runSelfSetSync(ctx context.Context, s firewall.SelfSetSyncer, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			selfSetSyncOnce(s)
		}
	}
}

func selfSetSyncOnce(s firewall.SelfSetSyncer) bool {
	wrote, local := s.SyncSelfSets()
	if wrote {
		logging.Logf("[firewall] local addresses changed; self_v4/self_v6 rewritten with %v", local)
	}
	return wrote
}
