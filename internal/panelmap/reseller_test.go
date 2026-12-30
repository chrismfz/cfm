package panelmap

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeResellerFixtures(t *testing.T, resellers, owners string) {
	t.Helper()
	tmp := t.TempDir()
	oldR, oldO := ResellersPath, TrueUserOwnersPath
	ResellersPath, TrueUserOwnersPath = filepath.Join(tmp, "resellers"), filepath.Join(tmp, "trueuserowners")
	t.Cleanup(func() { ResellersPath, TrueUserOwnersPath = oldR, oldO })
	for path, body := range map[string]string{ResellersPath: resellers, TrueUserOwnersPath: owners} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResellerAccounts(t *testing.T) {
	writeResellerFixtures(t,
		"rita:list-accts,create-acct\nsam:all\nempty:list-accts\n",
		"alice: rita\nbob: rita\ncarol: sam\nrita: root\nsam: rita\nzed: root\nempty: root\n# note\n\nbroken\n")
	for user, want := range map[string][]string{
		"rita": {"alice", "bob", "rita", "sam"}, // sam is her account; sam's own accounts are not
		"RITA": {"alice", "bob", "rita", "sam"},
		"sam":  {"carol", "sam"}, // the "all" privilege widens nothing here
		// a reseller with no accounts yet still has their own
		"empty": {"empty"},
		"root":  nil, // owns zed, and is never a reseller
		"zed":   nil,
		"alice": nil, // an account, not a reseller
		"rit":   nil,
		"":      nil,
	} {
		if got := ResellerAccounts(user); !reflect.DeepEqual(got, want) {
			t.Errorf("ResellerAccounts(%q) = %v, want %v", user, got, want)
		}
	}
}

func TestResellerAccounts_UnreadableFilesGiveNothing(t *testing.T) {
	writeResellerFixtures(t, "rita:list-accts\n", "alice: rita\n")
	owners := TrueUserOwnersPath
	TrueUserOwnersPath = owners + ".gone"
	if got := ResellerAccounts("rita"); got != nil {
		t.Errorf("no owners file: %v, want nil", got)
	}
	TrueUserOwnersPath = owners
	ResellersPath += ".gone"
	if got := ResellerAccounts("rita"); got != nil {
		t.Errorf("no resellers file: %v, want nil", got)
	}
}

func TestDomainsOf(t *testing.T) {
	writeFixtures(t,
		"a.gr: alice==rita==main==a.gr==/home/alice/public_html\nshop.a.gr: alice==rita==sub==a.gr==/x\nz.gr: zed==root==main==z.gr==/z\n",
		"a.gr: alice\nextra.gr: alice\nb.gr: bob\nz.gr: zed\n*: nobody\n")
	got := DomainsOf([]string{"alice", "bob", "nosuch"})
	want := map[string][]string{"alice": {"a.gr", "shop.a.gr"}, "bob": {"b.gr"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DomainsOf = %v, want %v", got, want)
	}
}
