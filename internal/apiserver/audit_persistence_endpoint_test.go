package apiserver

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"cfm/internal/persistaudit"
)

func TestAuditPersistenceEndpoint(t *testing.T) {
	store, h := newSystemStatusTestServer(t)
	orig := persistAuditCurrent
	t.Cleanup(func() { persistAuditCurrent = orig })

	get := func(t *testing.T, path string) auditPersistenceResponse {
		t.Helper()
		rr := doSystemStatusReq(h, http.MethodGet, path, "admin-secret", false)
		var body auditPersistenceResponse
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil {
			t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
		}
		return body
	}

	t.Run("scoped token forbidden", func(t *testing.T) {
		persistAuditCurrent = func() persistaudit.View { t.Fatal("scoped caller read the audit"); return persistaudit.View{} }
		scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)
		rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/audit/persistence", scoped.Token, false)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("status=%d want 403 body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("off", func(t *testing.T) {
		persistAuditCurrent = func() persistaudit.View { return persistaudit.View{} }
		b := get(t, "/api/v1/audit/persistence")
		if b.SchemaVersion != auditPersistenceSchemaV1 || b.Enabled || b.ScannedAt != nil || b.AgeSeconds != -1 ||
			b.SSHFiles == nil || b.CronFiles == nil || b.Changes == nil || b.MissingHomes == nil || b.UnreadDirs == nil || b.Errors == nil {
			t.Fatalf("unexpected body %+v", b)
		}
	})

	t.Run("inventory, account filter and newest-first changes", func(t *testing.T) {
		at := time.Now().Add(-time.Minute).UTC()
		persistAuditCurrent = func() persistaudit.View {
			return persistaudit.View{
				Enabled: true, BaselineAt: at.Add(-time.Hour), LastAttempt: at,
				Snapshot: &persistaudit.Snapshot{
					ScannedAt: at,
					SSHFiles: []persistaudit.KeyFile{
						{Path: "/home/a/.ssh/authorized_keys", Account: "a", Keys: []persistaudit.Key{{Fingerprint: "SHA256:x", Flags: []string{"shared"}}, {Fingerprint: "SHA256:y"}}},
						{Path: "/home/b/.ssh/authorized_keys", Account: "b", Keys: []persistaudit.Key{{Fingerprint: "SHA256:x"}}},
					},
					CronFiles: []persistaudit.CronFile{{Path: "/var/spool/cron/a", Account: "a", Entries: []persistaudit.CronEntry{{Line: "* * * * * true"}}}},
				},
				Changes: []persistaudit.Change{
					{Account: "a", Fingerprint: "old"}, {Account: "b"}, {Account: "a", Fingerprint: "new", Severity: "warning"},
				},
			}
		}
		b := get(t, "/api/v1/audit/persistence?account=a&changes=1")
		if !b.Enabled || b.Account != "a" || len(b.SSHFiles) != 1 || len(b.CronFiles) != 1 || b.Summary.Keys != 2 || b.Summary.FlaggedKeys != 1 ||
			b.Summary.Changes != 2 || len(b.Changes) != 1 || b.Changes[0].Fingerprint != "new" || b.AgeSeconds < 59 {
			t.Fatalf("unexpected body %+v", b)
		}
		// flagged=1: only flagged keys, lines and changes; the snapshot is
		// not touched; inventory=0 leaves the files out, counted.
		snap := persistAuditCurrent().Snapshot
		b = get(t, "/api/v1/audit/persistence?flagged=1")
		if !b.Flagged || len(b.SSHFiles) != 1 || len(b.SSHFiles[0].Keys) != 1 || b.SSHFiles[0].Keys[0].Fingerprint != "SHA256:x" ||
			len(b.CronFiles) != 0 || b.Summary.Keys != 3 || b.Summary.KeyFiles != 2 || b.Summary.Changes != 1 || b.Changes[0].Fingerprint != "new" {
			t.Fatalf("flagged: %+v", b)
		}
		if len(snap.SSHFiles[0].Keys) != 2 {
			t.Fatal("flagged=1 changed the shared snapshot")
		}
		b = get(t, "/api/v1/audit/persistence?inventory=0")
		if !b.InventoryOmitted || b.SSHFiles == nil || len(b.SSHFiles) != 0 || len(b.CronFiles) != 0 ||
			b.Summary.KeyFiles != 2 || b.Summary.CronEntries != 1 || len(b.Changes) != 3 {
			t.Fatalf("inventory=0: %+v", b)
		}
		if !b.CronOmitted {
			t.Fatalf("inventory=0 left cron_omitted unset: %+v", b)
		}
		// cron=0: the keys stay, no cron line leaves the node, the summary
		// still counts them; flagged=1 does not bring them back.
		for _, q := range []string{"cron=0", "cron=0&flagged=1"} {
			b = get(t, "/api/v1/audit/persistence?"+q)
			if !b.CronOmitted || b.InventoryOmitted || len(b.SSHFiles) == 0 || b.CronFiles == nil || len(b.CronFiles) != 0 ||
				b.Summary.CronFiles != 1 || b.Summary.CronEntries != 1 {
				t.Fatalf("%s: %+v", q, b)
			}
		}
		if b = get(t, "/api/v1/audit/persistence"); b.CronOmitted || len(b.CronFiles) != 1 {
			t.Fatalf("default lost cron_files: %+v", b)
		}
		if rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/audit/persistence?cron=no", "admin-secret", false); rr.Code != http.StatusBadRequest {
			t.Fatalf("cron=no: %d", rr.Code)
		}
		if b = get(t, "/api/v1/audit/persistence?published=1"); b.Summary.Changes != 1 || b.Changes[0].Fingerprint != "new" || b.MissingAccountHomes == nil {
			t.Fatalf("published: %+v", b)
		}
		if rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/audit/persistence?flagged=yes", "admin-secret", false); rr.Code != http.StatusBadRequest {
			t.Fatalf("flagged=yes: %d", rr.Code)
		}
		// An account sharing a home sees that file and its changes.
		persistAuditCurrent = func() persistaudit.View {
			return persistaudit.View{Enabled: true, Snapshot: &persistaudit.Snapshot{ScannedAt: at,
				SSHFiles: []persistaudit.KeyFile{{Path: "/srv/.ssh/authorized_keys", Account: "svc", AlsoAccounts: []string{"alias"}}}},
				Changes: []persistaudit.Change{{Account: "svc", Path: "/srv/.ssh/authorized_keys"}}}
		}
		if b := get(t, "/api/v1/audit/persistence?account=alias"); len(b.SSHFiles) != 1 || len(b.Changes) != 1 {
			t.Fatalf("shared home: %+v", b)
		}
		rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/audit/persistence?changes=-1", "admin-secret", false)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("changes=-1: %d", rr.Code)
		}
	})
}
