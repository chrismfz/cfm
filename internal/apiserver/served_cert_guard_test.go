package apiserver

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgecerts"
	"cfm/internal/notify"
	"cfm/internal/sslcollector"
)

func testGuard(w *certWorld, st *edgeNativeCertState, sets *[]string, alerts *[]notify.Event) *servedCertGuard {
	return &servedCertGuard{
		index:    edgeHealthCertIndex,
		native:   func(context.Context, int) (edgeNativeCertState, error) { return *st, nil },
		replaced: func() time.Time { return time.Time{} },
		ports:    edgeHealthCertPorts,
		set:      func(r string) { *sets = append(*sets, r) },
		alert:    func(ev notify.Event) { *alerts = append(*alerts, ev) },
		act:      true,
	}
}

// Under CFM's own configuration a missing native_own= is a Lua reader that did
// not load: a standing verdict stays.
func TestServedCertGuardMissingReportUnderTheShippedConfig(t *testing.T) {
	old := edgecerts.MainConf
	t.Cleanup(func() { edgecerts.MainConf = old })
	edgecerts.MainConf = filepath.Join(t.TempDir(), "nginx.conf")
	conf := "http {\n    cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json blob=on own=on;\n}\n"
	if err := os.WriteFile(edgecerts.MainConf, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	var sets []string
	var alerts []notify.Event
	g := testGuard(&certWorld{}, &edgeNativeCertState{}, &sets, &alerts)
	g.wrong = true
	g.tick(context.Background(), time.Now())
	if !g.wrong || len(sets) != 0 {
		t.Fatalf("the verdict was cleared: wrong=%v sets=%q", g.wrong, sets)
	}
}

func TestServedCertGuard(t *testing.T) {
	now := time.Now()
	own := edgeNativeCertState{state: "ok", version: "v1", own: "on"}
	setup := func(t *testing.T) (*certWorld, *edgeNativeCertState, *servedCertGuard, *[]string, *[]notify.Event) {
		w := healthyCertWorld(t, now)
		c := testLeaf(t, now.Add(60*24*time.Hour), "c.example.gr")
		w.view.Exact["c.example.gr"], w.served["c.example.gr"] = entryOf(c, now.Add(-30*24*time.Hour)), c
		w.install(t)
		st := own
		var sets []string
		var alerts []notify.Event
		return w, &st, testGuard(w, &st, &sets, &alerts), &sets, &alerts
	}
	other := testLeaf(t, now.Add(60*24*time.Hour), "other.example")
	breakAll := func(w *certWorld) map[string]*x509.Certificate {
		old := map[string]*x509.Certificate{}
		for n, c := range w.served {
			old[n], w.served[n] = c, other
		}
		return old
	}
	ticks := func(g *servedCertGuard, n int) {
		for range n {
			g.tick(context.Background(), now)
		}
	}

	t.Run("all wrong three times running acts, one right takes it back", func(t *testing.T) {
		w, _, g, sets, alerts := setup(t)
		old := breakAll(w)
		ticks(g, 2)
		if len(*sets) != 0 || len(*alerts) != 0 {
			t.Fatalf("too early: %v %v", *sets, *alerts)
		}
		ticks(g, 3)
		if len(*sets) != 1 || !strings.Contains((*sets)[0], "every name asked (5, 3 times running)") {
			t.Fatalf("sets %q", *sets)
		}
		if len(*alerts) != 1 || (*alerts)[0].Kind != "CERTS/WRONG_ALL" || (*alerts)[0].Severity != "critical" {
			t.Fatalf("alerts %+v", *alerts)
		}
		w.served["a.example.gr"] = old["a.example.gr"]
		ticks(g, 1)
		if len(*sets) != 2 || (*sets)[1] != "" {
			t.Fatalf("not taken back: %q", *sets)
		}
	})
	t.Run("some wrong only alerts, once an hour", func(t *testing.T) {
		w, _, g, sets, alerts := setup(t)
		w.served["wild.gr"] = other
		ticks(g, 6)
		if len(*sets) != 0 || len(*alerts) != 1 || (*alerts)[0].Kind != "CERTS/WRONG" || !strings.Contains((*alerts)[0].Samples[0], "wild.gr") {
			t.Fatalf("%q %+v", *sets, *alerts)
		}
		g.tick(context.Background(), now.Add(servedCertGuardRemind))
		if len(*alerts) != 2 {
			t.Errorf("no reminder")
		}
	})
	t.Run("an unknown breaks the count and keeps the verdict", func(t *testing.T) {
		w, st, g, sets, _ := setup(t)
		breakAll(w)
		ticks(g, 2)
		st.version = "v0" // a renewal on its way
		ticks(g, 1)
		st.version = "v1"
		ticks(g, 2)
		if len(*sets) != 0 {
			t.Fatalf("counted over an unknown: %q", *sets)
		}
		ticks(g, 1)
		st.version = "v0"
		ticks(g, 3)
		if len(*sets) != 1 {
			t.Fatalf("an unknown changed the verdict: %q", *sets)
		}
		st.own = "" // the edge does not say own=on
		ticks(g, 1)
		if len(*sets) != 2 || (*sets)[1] != "" {
			t.Fatalf("no own=on does not clear it: %q", *sets)
		}
	})
	t.Run("a right name takes it back whatever version the edge holds", func(t *testing.T) {
		w, st, g, sets, _ := setup(t)
		old := breakAll(w)
		ticks(g, 3)
		st.version = "held-x"
		ticks(g, 1)
		if len(*sets) != 1 {
			t.Fatalf("still wrong, and changed: %q", *sets)
		}
		w.served["c.example.gr"] = old["c.example.gr"]
		ticks(g, 1)
		if len(*sets) != 2 || (*sets)[1] != "" {
			t.Fatalf("not taken back: %q", *sets)
		}
	})
	t.Run("one bad pair of a small node never acts", func(t *testing.T) {
		w, st, g, sets, alerts := setup(t)
		breakAll(w)
		st.aside = 1
		delete(w.view.Exact, "c.example.gr")
		for _, m := range []map[string]sslcollector.IndexEntry{w.view.Exact, w.view.Wild} {
			if e, ok := m["wild.gr"]; ok {
				e.SelfSigned = true
				m["wild.gr"] = e
			}
		}
		ticks(g, 6)
		if len(*sets) != 0 || len(*alerts) != 1 || (*alerts)[0].Kind != "CERTS/WRONG" {
			t.Fatalf("%q %+v", *sets, *alerts)
		}
	})
	t.Run("a scan that found nothing yet keeps the verdict", func(t *testing.T) {
		w, _, g, sets, _ := setup(t)
		g.wrong = true // from before a restart
		w.view.Exact, w.view.Wild = nil, nil
		w.view.Since = now
		ticks(g, 3)
		if len(*sets) != 0 {
			t.Fatalf("taken back with no right answer: %q", *sets)
		}
		w.view.Since = now.Add(-time.Hour)
		ticks(g, 1)
		if len(*sets) != 1 || (*sets)[0] != "" {
			t.Fatalf("a settled index with no certificate keeps it: %q", *sets)
		}
	})
	t.Run("a few good names among many self-signed ones are always found", func(t *testing.T) {
		w, _, g, sets, _ := setup(t)
		self := testLeaf(t, now.Add(60*24*time.Hour), "self.example")
		for i := range 300 {
			n := fmt.Sprintf("a%d.self.example", i) // before the good ones
			e := entryOf(self, now.Add(-time.Hour)) // and just changed
			e.SelfSigned = true
			w.view.Exact[n], w.served[n] = e, self
		}
		breakAll(w)
		ticks(g, 3)
		if len(*sets) != 1 {
			t.Fatalf("sets %q", *sets)
		}
		for _, n := range w.probed {
			if w.view.Exact[n].SelfSigned {
				t.Fatalf("asked for %s", n)
			}
		}
	})
	t.Run("the switch stops the action, not the alert", func(t *testing.T) {
		w, _, g, sets, alerts := setup(t)
		g.act = false
		breakAll(w)
		ticks(g, 4)
		if len(*sets) != 0 || len(*alerts) != 1 {
			t.Fatalf("%q %+v", *sets, *alerts)
		}
	})

	expired := testLeaf(t, now.Add(-time.Hour), "a.example.gr", "www.a.example.gr", "wild.gr", "*.wild.gr")
	for name, c := range map[string]struct {
		mod  func(w *certWorld, st *edgeNativeCertState, g *servedCertGuard)
		want servedCertResult
	}{
		"right": {func(*certWorld, *edgeNativeCertState, *servedCertGuard) {}, servedOK},
		"expired": {func(w *certWorld, _ *edgeNativeCertState, _ *servedCertGuard) {
			for n := range w.served {
				w.served[n] = expired
			}
		}, servedAllWrong},
		"no own=on": {func(w *certWorld, st *edgeNativeCertState, _ *servedCertGuard) { breakAll(w); st.own = "" }, servedNotOwn},
		"503":     {func(w *certWorld, st *edgeNativeCertState, _ *servedCertGuard) { breakAll(w); st.own = "empty" }, servedUnknown},
		"no answer": {func(w *certWorld, _ *edgeNativeCertState, g *servedCertGuard) {
			breakAll(w)
			g.native = func(context.Context, int) (edgeNativeCertState, error) {
				return edgeNativeCertState{}, errors.New("down")
			}
		}, servedUnknown},
		"no reader slot": {func(w *certWorld, st *edgeNativeCertState, _ *servedCertGuard) {
			breakAll(w)
			st.state, st.version = "busy", ""
		}, servedAllWrong},
		"no more pairs than set aside": {func(w *certWorld, st *edgeNativeCertState, _ *servedCertGuard) { breakAll(w); st.aside = 3 }, servedFewWrong},
		"index just changed": {func(w *certWorld, _ *edgeNativeCertState, _ *servedCertGuard) {
			breakAll(w)
			w.view.Since = now.Add(-edgeHealthCertSettle / 2)
		}, servedUnknown},
		"file just written": {func(w *certWorld, _ *edgeNativeCertState, g *servedCertGuard) {
			breakAll(w)
			g.replaced = func() time.Time { return now.Add(-time.Second) }
		}, servedUnknown},
		"index moved meanwhile": {func(w *certWorld, _ *edgeNativeCertState, _ *servedCertGuard) { breakAll(w); w.afterProbe = "v2" }, servedUnknown},
		"wrong, and a failed handshake": {func(w *certWorld, _ *edgeNativeCertState, _ *servedCertGuard) {
			breakAll(w)
			w.failing = map[string]bool{"wild.gr": true}
		}, servedUnknown},
		"no name with a good certificate": {func(w *certWorld, _ *edgeNativeCertState, _ *servedCertGuard) {
			breakAll(w)
			for n, e := range w.view.Exact {
				e.NotAfter = now.Add(-time.Hour)
				w.view.Exact[n] = e
			}
			e := w.view.Wild["wild.gr"]
			e.SelfSigned = true
			w.view.Wild["wild.gr"] = e
		}, servedOK},
	} {
		t.Run(name, func(t *testing.T) {
			w, st, g, _, _ := setup(t)
			c.mod(w, st, g)
			if res, names, asked := g.look(context.Background(), now); res != c.want {
				t.Fatalf("got %d (%s, %d) want %d", res, names, asked, c.want)
			}
		})
	}
	t.Run("asks for ten names at most", func(t *testing.T) {
		w, _, g, _, _ := setup(t)
		a := w.served["a.example.gr"]
		for i := range 30 {
			n := fmt.Sprintf("n%d.example.gr", i)
			w.view.Exact[n], w.served[n] = entryOf(a, now.Add(-30*24*time.Hour)), a
		}
		g.look(context.Background(), now)
		if len(w.probed) != servedCertGuardNames {
			t.Errorf("asked for %d", len(w.probed))
		}
		pairs := map[string]bool{}
		for _, n := range w.probed {
			if e, ok := w.view.Lookup(n); ok {
				pairs[e.Fingerprint] = true
			}
		}
		if len(pairs) != 3 {
			t.Errorf("asked for names of %d certificates, not of each: %v", len(pairs), w.probed)
		}
	})
}
