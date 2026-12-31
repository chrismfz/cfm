package cli

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"cfm/internal/firewall"
	"cfm/internal/ttlban"
	"cfm/internal/unblock"
)

// unblockBackend is banned until RemoveBlock.
type unblockBackend struct {
	firewall.Backend
	banned atomic.Bool
}

func (b *unblockBackend) RemoveBlock(net.IP) error { b.banned.Store(false); return nil }
func (b *unblockBackend) HasElem(string, string) (bool, error) {
	return false, nil
}
func (b *unblockBackend) ListTableJSON(string, string) ([]byte, error) {
	return nil, errors.New("not in this test")
}
func (b *unblockBackend) ListTableTextNoDNS(string, string) (string, error) { return "", nil }

// A detector bans the client again before the daemon has it on the ignore
// list (force-unblock-ip, the last step): `cfm unblock` lifts that ban too.
func TestRunUnblock_LiftsABanMadeMeanwhile(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no fail2ban, imunify or nft
	defer ttlban.SetPathForTest(filepath.Join(t.TempDir(), "ttlbans.json"))()
	be := &unblockBackend{}
	be.banned.Store(true)
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if be.banned.Load() {
			t.Error("the ban was still there at the WAF step")
		}
		asked.Add(1)
		be.banned.Store(true)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	unblock.SetWAFCleaner(unblock.NewHTTPWAFCleaner(srv.URL, "t"))

	var rc int
	out, errOut := captureStdio(t, func() {
		rc = RunUnblock([]string{"203.0.113.9"}, be, "", func() bool { return true })
	})
	if rc != 0 || asked.Load() != 1 {
		t.Fatalf("rc=%d, daemon asked %d times\n%s%s", rc, asked.Load(), out, errOut)
	}
	if be.banned.Load() {
		t.Error("the client is still banned after the unblock")
	}
}
