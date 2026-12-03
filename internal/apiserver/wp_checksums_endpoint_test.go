package apiserver

import (
	"context"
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

type noChecksums struct{}

func (noChecksums) Core(context.Context, string, string) (map[string][]string, error) {
	return nil, nil
}

func (noChecksums) Plugin(context.Context, string, string) (map[string][]string, error) {
	return nil, nil
}

func TestWPChecksumsEndpoint(t *testing.T) {
	store, h := newSystemStatusTestServer(t)
	home := filepath.Join(t.TempDir(), "acme")
	if err := os.MkdirAll(filepath.Join(home, "public_html", "wp-includes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public_html", "wp-includes", "version.php"), []byte("<?php $wp_version = '6.5';"), 0o644); err != nil {
		t.Fatal(err)
	}
	zero := 0
	orig := wpChecksumsScanner
	wpChecksumsScanner = &acctforensics.Scanner{
		MinUID:         &zero,
		ChecksumSource: noChecksums{},
		LookupUser: func(name string) (*user.User, error) {
			if name != "acme" {
				return nil, errors.New("unknown")
			}
			return &user.User{Uid: strconv.Itoa(os.Getuid()), HomeDir: home}, nil
		},
	}
	t.Cleanup(func() { wpChecksumsScanner = orig })

	scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)
	if rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/wp-checksums?user=acme", scoped.Token, false); rr.Code != http.StatusForbidden {
		t.Fatalf("scoped: status=%d want 403", rr.Code)
	}
	for _, tc := range []struct {
		q    string
		want int
	}{
		{"user=acme", http.StatusOK},
		{"user=acme&plugins=false&install=public_html", http.StatusOK},
		{"user=acme&install=nope", http.StatusNotFound},
		{"user=acme&plugins=maybe", http.StatusBadRequest},
		{"user=../etc", http.StatusBadRequest},
		{"user=ghost", http.StatusNotFound},
	} {
		rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/wp-checksums?"+tc.q, "admin-secret", false)
		if rr.Code != tc.want {
			t.Errorf("%q: status=%d want %d body=%s", tc.q, rr.Code, tc.want, rr.Body.String())
		}
	}
	rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/wp-checksums?user=acme", "admin-secret", false)
	var rep acctforensics.ChecksumReport
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != acctforensics.ChecksumSchemaVersion || len(rep.Installs) != 1 || rep.Installs[0].Core.Unverified == "" {
		t.Fatalf("report = %+v", rep)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Error("account data must not be cached")
	}
	// It shares account_forensics' two slots.
	for i := 0; i < cap(accountForensicsSlots); i++ {
		accountForensicsSlots <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(accountForensicsSlots); i++ {
			<-accountForensicsSlots
		}
	}()
	if rr := doSystemStatusReq(h, http.MethodGet, "/api/v1/system/wp-checksums?user=acme", "admin-secret", false); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("full slots: status=%d want 429", rr.Code)
	}
}
