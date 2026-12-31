package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"cfm/internal/firewall"
	"cfm/internal/proxyipfilter"
)

// unblockBackend records the backend calls an agent unblock makes.
type unblockBackend struct {
	firewall.Backend
	ungraced   atomic.Int32 // removals of an address with no unblock grace yet
	ensureBase atomic.Int32
	removed    atomic.Int32
	batches    atomic.Int32
	batchIPs   atomic.Int32
}

func (b *unblockBackend) EnsureBase() error { b.ensureBase.Add(1); return nil }
func (b *unblockBackend) RemoveBlock(ip net.IP) error {
	b.removed.Add(1)
	b.noteGrace(ip)
	return nil
}
func (b *unblockBackend) noteGrace(ips ...net.IP) {
	for _, ip := range ips {
		if proxyipfilter.NoBan(ip.String()) == nil {
			b.ungraced.Add(1)
		}
	}
}
func (b *unblockBackend) RemoveBlockBatch(ips []net.IP) error {
	b.noteGrace(ips...)
	b.batches.Add(1)
	b.batchIPs.Add(int32(len(ips)))
	return nil
}
func (b *unblockBackend) ListTableTextNoDNS(string, string) (string, error) {
	return "", errors.New("no feed sets in this test")
}

// Processing an unblock request never runs EnsureBase. It used to run it per
// IP (and unblock.Do ran it again): 2x 10-70s on busy nodes, per IP, on the
// agent's work loop.
func TestProcessUnblocks_NoEnsureBase(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // never run a real fail2ban/imunify here
	var confirmed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/unblock-confirm") {
			confirmed.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	be := &unblockBackend{}
	api := &APIClient{BaseURL: srv.URL, Token: "t", HTTP: srv.Client()}
	api.ProcessUnblocks(context.Background(), be, t.TempDir(), []PendingUnblock{{ID: 7, IP: "198.51.100.1"}}, nil)

	if n := be.ensureBase.Load(); n != 0 {
		t.Errorf("EnsureBase ran %d times, want 0", n)
	}
	if be.removed.Load() != 1 || confirmed.Load() != 1 {
		t.Errorf("removed %d, confirmed %d; want the IP removed and the request confirmed once", be.removed.Load(), confirmed.Load())
	}
}

// A batch of requests is one unblock for all their IPs — one block-set write,
// however many requests — and every request is confirmed, an invalid IP too
// (so it doesn't come back every tick).
func TestProcessUnblocks_OneBatch(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var confirmed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/unblock-confirm") {
			confirmed.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	be := &unblockBackend{}
	api := &APIClient{BaseURL: srv.URL, Token: "t", HTTP: srv.Client()}
	reqs := []PendingUnblock{
		{ID: 1, IP: "198.51.100.1"}, {ID: 2, IP: "198.51.100.2"},
		{ID: 3, IP: "198.51.100.1"}, {ID: 4, IP: "not-an-ip"},
	}
	api.ProcessUnblocks(context.Background(), be, t.TempDir(), reqs, nil)

	if be.batches.Load() != 1 || be.batchIPs.Load() != 2 || be.removed.Load() != 0 {
		t.Errorf("%d batch writes of %d IPs, %d single removes; want one batch of the 2 distinct IPs",
			be.batches.Load(), be.batchIPs.Load(), be.removed.Load())
	}
	if confirmed.Load() != 4 {
		t.Errorf("confirmed %d requests, want all 4", confirmed.Load())
	}
}

// A mass unblock runs in even parts of at most unblockPart requests, each
// confirmed as soon as it is done: cfm-web sees progress, and a restart
// mid-way loses one part.
func TestProcessUnblocks_PartsConfirmedAsTheyFinish(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	be := &unblockBackend{}
	var confirmed, confirmedDuringFirst atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/unblock-confirm") {
			confirmed.Add(1)
			if be.batches.Load() == 1 {
				confirmedDuringFirst.Add(1)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	api := &APIClient{BaseURL: srv.URL, Token: "t", HTTP: srv.Client()}
	var reqs []PendingUnblock
	for i := 0; i < unblockPart+1; i++ {
		reqs = append(reqs, PendingUnblock{ID: i, IP: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)})
	}
	api.ProcessUnblocks(context.Background(), be, t.TempDir(), reqs, nil)

	if be.batches.Load() != 2 || be.batchIPs.Load() != int32(len(reqs)) {
		t.Errorf("%d batch writes of %d IPs; want 2 parts covering all %d", be.batches.Load(), be.batchIPs.Load(), len(reqs))
	}
	if confirmed.Load() != int32(len(reqs)) || confirmedDuringFirst.Load() != int32(len(reqs)/2) {
		t.Errorf("confirmed %d (%d before the second part ran); want all %d, the first %d before",
			confirmed.Load(), confirmedDuringFirst.Load(), len(reqs), len(reqs)/2)
	}
}

// The located line names each locate source's time, sorted by name.
func TestFormatSourceTimes(t *testing.T) {
	if got := formatSourceTimes(map[string]int64{"nft": 12, "imunify360": 8900, "fail2ban": 64}); got != " (fail2ban 64ms, imunify360 8.9s, nft 12ms)" {
		t.Errorf("got %q", got)
	}
	if got := formatSourceTimes(nil); got != "" {
		t.Errorf("no times: %q", got)
	}
}

// Every address cfm-web asks to unblock is on the ignore list before its ban
// goes, whether a feed lists it or not: a lenient (GR/CY) ban reaches no feed,
// and dovecot_auth banned such a customer again 3 minutes after the unblock.
func TestProcessUnblocks_Grace(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	api := &APIClient{BaseURL: srv.URL, Token: "t", HTTP: srv.Client()}

	be := &unblockBackend{}
	api.ProcessUnblocks(context.Background(), be, t.TempDir(), []PendingUnblock{{ID: 1, IP: "198.51.100.1"}}, nil)
	api.ProcessUnblocks(context.Background(), be, t.TempDir(), []PendingUnblock{{ID: 2, IP: "198.51.100.2"}, {ID: 3, IP: "198.51.100.3"}, {ID: 4, IP: "x"}}, nil)
	if n := be.ungraced.Load(); n != 0 {
		t.Errorf("%d addresses unblocked with no grace in force", n)
	}
	if proxyipfilter.NoBan("198.51.100.3") == nil || proxyipfilter.NoBan("198.51.100.4") != nil {
		t.Error("the grace does not cover just the unblocked addresses")
	}
}
