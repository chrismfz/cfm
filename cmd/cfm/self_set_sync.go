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
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			lastErr = selfSetSyncOnce(s, lastErr)
		}
	}
}

// selfSetSyncOnce runs one sync. A failed interface read is logged when it
// starts or changes, and once when it clears, never every minute; it returns
// the read error now in force ("" = none).
func selfSetSyncOnce(s firewall.SelfSetSyncer, lastErr string) string {
	wrote, local, err := s.SyncSelfSets()
	if err != nil {
		if err.Error() != lastErr {
			logging.Logf("[firewall] self-set sync: %v; self_v4/self_v6 keep what they hold", err)
		}
		return err.Error()
	}
	if lastErr != "" {
		logging.Logf("[firewall] self-set sync: the local addresses read again")
	}
	if wrote {
		logging.Logf("[firewall] local addresses changed; self_v4/self_v6 rewritten with %v", local)
	}
	return ""
}
