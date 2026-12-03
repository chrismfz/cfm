package apiserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"cfm/internal/acctforensics"
)

func TestAccountForensicsEndpoint(t *testing.T) {
	store, h := newSystemStatusTestServer(t)
	home := filepath.Join(t.TempDir(), "acme")
	if err := os.MkdirAll(filepath.Join(home, "public_html", "wp-includes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public_html", "wp-includes", "version.php"), []byte("<?php $wp_version = '6.5';"), 0o644); err != nil {
		t.Fatal(err)
	}
	zero := 0
	orig := accountForensicsScanner
	accountForensicsScanner = &acctforensics.Scanner{
		MinUID:   &zero,
		CronDirs: []string{},
		LookupUser: func(name string) (*user.User, error) {
			if name != "acme" {
				return nil, errors.New("unknown")
			}
			return &user.User{Uid: strconv.Itoa(os.Getuid()), HomeDir: home}, nil
		},
	}
	t.Cleanup(func() { accountForensicsScanner = orig })

	t.Run("scoped token forbidden", func(t *testing.T) {
		scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)
		rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/account-forensics?user=acme", scoped.Token, false)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("status=%d want 403 body=%s", rr.Code, rr.Body.String())
		}
	})
	for _, tc := range []struct {
		q    string
		want int
	}{
		{"user=acme", http.StatusOK},
		{"user=acme&days=30", http.StatusOK},
		{"user=acme&days=x", http.StatusBadRequest},
		{"user=../etc", http.StatusBadRequest},
		{"", http.StatusBadRequest},
		{"user=ghost", http.StatusNotFound},
	} {
		rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/account-forensics?"+tc.q, "admin-secret", false)
		if rr.Code != tc.want {
			t.Errorf("%q: status=%d want %d body=%s", tc.q, rr.Code, tc.want, rr.Body.String())
		}
	}
	rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/account-forensics?user=acme&days=30", "admin-secret", false)
	var rep acctforensics.Report
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != acctforensics.SchemaVersion || rep.WindowDays != 30 || len(rep.Installs) != 1 {
		t.Fatalf("report = %+v", rep)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Error("account data must not be cached")
	}
}

func TestAccountForensicsEndpoint_ConcurrencyCap(t *testing.T) {
	_, h := newSystemStatusTestServer(t)
	for i := 0; i < cap(accountForensicsSlots); i++ {
		accountForensicsSlots <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < cap(accountForensicsSlots); i++ {
			<-accountForensicsSlots
		}
	})
	rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/account-forensics?user=acme", "admin-secret", false)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("status=%d retry-after=%q", rr.Code, rr.Header().Get("Retry-After"))
	}
}
