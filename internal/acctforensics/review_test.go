package acctforensics

// review_test.go — the cases a second adversarial review found: a real cPanel
// home layout, a symlinked home, a directory swapped mid-walk, decoy
// wp-config literals, near-miss admin roles, cPanel's database map, and the
// bounds on huge directories and install counts.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestScan_CPanelHomeLayoutIsNotAFinding(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	if err := os.Symlink("/usr/local/apache/domlogs/acme", filepath.Join(f.home, "access-logs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("public_html", filepath.Join(f.home, "www")); err != nil {
		t.Fatal(err)
	}
	// Another account's domlogs, or the same name deeper down, still is one.
	if err := os.Symlink("/usr/local/apache/domlogs/other", filepath.Join(f.home, "public_html", "access-logs")); err != nil {
		t.Fatal(err)
	}
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(r, "symlink_out_of_home", "domlogs/acme") || hasFinding(r, "symlink_out_of_home", "www") {
		t.Fatalf("cPanel's own links are findings: %+v", r.SymlinksOut)
	}
	if !hasFinding(r, "symlink_out_of_home", "domlogs/other") {
		t.Fatalf("a foreign domlogs link must stay a finding: %+v", r.SymlinksOut)
	}
	// Seen by the home walk and the install-root listing: reported once.
	if len(r.SymlinksOut) != 1 {
		t.Fatalf("symlinks = %+v, want 1", r.SymlinksOut)
	}
}

func TestScan_SymlinkedHome(t *testing.T) {
	f := newFixture(t)
	moved := filepath.Join(f.root, "home2", "acme")
	if err := os.MkdirAll(filepath.Dir(moved), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.home, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, f.home); err != nil {
		t.Fatal(err)
	}
	f2 := &fixture{t: t, root: f.root, home: moved, now: f.now}
	f2.wpInstall("public_html", "6.5.2", "acme_wp")

	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if r.HomeResolved != moved || len(r.Installs) != 1 || r.Installs[0].Path != filepath.Join(moved, "public_html") {
		t.Fatalf("home_resolved=%q installs=%+v", r.HomeResolved, r.Installs)
	}
	if hasFinding(r, "symlink_out_of_home", "") {
		t.Fatalf("the home's own link is not a finding: %+v", r.SymlinksOut)
	}
	// A home that resolves to a directory the account does not own is refused,
	// not reported as an empty account.
	if _, err := f.scanner(os.Getuid()+1).Scan(context.Background(), Options{User: "acme"}); !errors.Is(err, ErrNotAccount) {
		t.Fatalf("foreign target: err = %v, want ErrNotAccount", err)
	}
}

// A directory swapped between the listing and the open is never entered:
// not through a symlink, not as a different directory.
func TestOpenDirAt_RefusesASwap(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"a", "elsewhere", "other"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pfd, err := unix.Open(root, dirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, "a", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if fd, err := openDirAt(pfd, "a", &st); err == nil {
		unix.Close(fd)
		t.Fatal("opened through a symlink")
	}
	if err := os.Remove(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "other"), filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if fd, err := openDirAt(pfd, "a", &st); !errors.Is(err, errChanged) {
		if err == nil {
			unix.Close(fd)
		}
		t.Fatalf("swapped directory: err = %v, want errChanged", err)
	}
	// openBeneath refuses a symlink in any component.
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if fd, err := openBeneath(pfd, "link/x"); err == nil {
		unix.Close(fd)
		t.Fatal("openBeneath followed a symlink")
	}
}

func TestReadConfig_DecoysAreReported(t *testing.T) {
	f := newFixture(t)
	f.write("public_html/wp-includes/version.php", "<?php $wp_version = '6.6';")
	f.write("public_html/wp-config.php", `<?php
$note = "define('DB_NAME','acme_decoy'); $table_prefix = 'decoy_';";
define('DB_PASSWORD', 'a/*b');
define('DB_NAME', 'acme_wp');
define('DB_HOST', 'localhost'); # live
$table_prefix = 'wp_';
$table_prefix = 'real_';
`)
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Installs[0].Config
	// The comment marker inside the password cuts nothing; the prefix is the
	// last assignment, as PHP keeps it.
	if c.Error != "" || c.DBHost != "localhost" || c.TablePrefix != "real_" {
		t.Fatalf("config = %+v", c)
	}
	if len(c.Ambiguous) != 2 || !hasFinding(r, "wp_config_ambiguous", "acme_decoy") || !hasFinding(r, "wp_config_ambiguous", "$table_prefix") {
		t.Fatalf("ambiguous = %v, findings = %+v", c.Ambiguous, r.Findings)
	}
}

func TestReadConfig_ParentOnlyWithoutWPSettings(t *testing.T) {
	f := newFixture(t)
	f.write("public_html/blog/wp-includes/version.php", "<?php $wp_version = '6.6';")
	f.write("public_html/wp-config.php", "<?php define('DB_NAME','acme_wp'); $table_prefix='x1_';")
	f.write("public_html/wp-settings.php", "<?php")
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Config; c.Error != "no wp-config.php" {
		t.Fatalf("parent with wp-settings.php: config = %+v, WordPress would not load it", c)
	}
}

func TestScan_AdminRoleIsMatchedExactly(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	stmts := append([]string{}, wpSchema...)
	stmts = append(stmts,
		`INSERT INTO wp_users VALUES (1,'owner','o@example.gr','2020-01-01 10:00:00'),(2,'shop','s@example.gr','2020-01-01 10:00:00'),(3,'off','f@example.gr','2020-01-01 10:00:00')`,
		`INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES
			(1,'wp_capabilities','a:1:{s:13:"administrator";b:1;}'),
			(2,'wp_capabilities','a:1:{s:18:"shop_administrator";s:1:"1";}'),
			(3,'wp_capabilities','a:1:{s:13:"administrator";b:0;}')`,
		`INSERT INTO wp_options (option_name, option_value) VALUES ('siteurl','https://acme.example')`,
	)
	s := f.scanner(os.Getuid())
	s.OpenDB = openWPDB(t, "acme_wp", stmts)
	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	d := r.Installs[0].DB
	if d == nil || d.AdminCount != 2 {
		t.Fatalf("db = %+v", d)
	}
	flags := map[string]string{}
	for _, a := range d.Admins {
		flags[a.Login] = strings.Join(a.Flags, ",")
	}
	if _, ok := flags["shop"]; ok {
		t.Error("shop_administrator is not the administrator role")
	}
	// WP_User takes roles from the keys, so b:0 still grants the role.
	if flags["owner"] != "" || flags["off"] != "caps_not_written_by_wordpress" {
		t.Errorf("flags = %v", flags)
	}
	if hasFinding(r, "db_no_siteurl", "") {
		t.Error("siteurl present")
	}
}

func TestScan_EmptyDecoyDatabaseIsAFinding(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	s := f.scanner(os.Getuid())
	s.OpenDB = openWPDB(t, "acme_wp", wpSchema)
	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(r, "db_no_siteurl", "decoy") {
		t.Fatalf("an empty database must not read as clean: %+v", r.Findings)
	}
}

func TestScan_CPanelMapDecidesOwnership(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	dir := filepath.Join(f.root, "cpanel-databases")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acme.json"), []byte(`{"MYSQL":{"dbs":{"acme_other":"x"},"dbusers":{}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s := f.scanner(os.Getuid())
	// The session is opened for the account's own acme_other (the code stored
	// in it); nothing of acme_wp, which is another's, may be read.
	db := schemaDB(t)
	addTrigger(t, db, "acme_wp", "theirs", "wp_comments", "INSERT", commentTrigger)
	addTrigger(t, db, "acme_other", "own", "wp_comments", "INSERT", commentTrigger)
	s.OpenDB = func(context.Context) (*sql.DB, error) { return db, nil }
	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Installs[0].DB.Skipped, "not one of the account's databases") {
		t.Fatalf("db = %+v", r.Installs[0].DB)
	}
	if len(r.DBCode) != 1 || r.DBCode[0].DB != "acme_other" {
		t.Fatalf("stored code of a database cPanel does not list for the account: %+v", r.DBCode)
	}

}

func TestScan_HugeDirectoryStopsWithinTheBudget(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	dir := filepath.Join(f.home, "public_html", "wp-content", "cache", "x")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := f.scanner(os.Getuid())
	s.Budget = time.Nanosecond
	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	// The check runs every 256 entries, inside a directory too.
	if !r.Truncated || r.TruncatedReason != "time budget spent" || r.EntriesVisited > 256 {
		t.Fatalf("truncated=%v %q visited=%d", r.Truncated, r.TruncatedReason, r.EntriesVisited)
	}
}

func TestScan_InstallsAreCapped(t *testing.T) {
	f := newFixture(t)
	for i := 0; i <= maxInstalls; i++ {
		f.write(filepath.Join("public_html", "s"+strconv.Itoa(i), "wp-includes", "version.php"), "<?php")
	}
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Installs) != maxInstalls || !r.Truncated || !strings.Contains(r.TruncatedReason, "install limit") {
		t.Fatalf("installs=%d truncated=%v %q", len(r.Installs), r.Truncated, r.TruncatedReason)
	}
}

// Third review: the install cap stops discovery only; library locale files
// and CloudLinux selector links are not findings; a big mu-plugins tree does
// not hide a changed implant.
func TestScan_InstallCapKeepsTheChecks(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	f.write("public_html/wp-content/uploads/2026/x.php", "<?php system($_GET['c']);")
	for i := 0; i < maxInstalls; i++ {
		f.write(filepath.Join("public_html", "s"+strconv.Itoa(i), "wp-includes", "version.php"), "<?php")
	}
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Truncated || !hasFinding(r, "php_in_uploads", "uploads/2026/x.php") {
		t.Fatalf("truncated=%v %q; the capped installs must still be checked", r.Truncated, r.TruncatedReason)
	}
}

func TestScan_BenignNamesAndLinks(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	f.write("public_html/wp-content/plugins/events/vendor/nesbot/carbon/src/Carbon/Lang/sh.php", "<?php return [];")
	f.write("public_html/wp-content/plugins/events/languages/sh.php", "<?php return [];")
	f.write("public_html/wp-content/plugins/bad/sh.php", "<?php")
	if err := os.MkdirAll(filepath.Join(f.home, "virtualenv", "app", "3.8", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/alt/python38/bin/python3.8", filepath.Join(f.home, "virtualenv", "app", "3.8", "bin", "python3.8")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(f.home, ".bash_history")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < listCap+10; i++ {
		f.write(filepath.Join("public_html", "wp-content", "mu-plugins", "aaa", strconv.Itoa(i)+".php"), "<?php")
	}
	f.write("public_html/wp-content/mu-plugins/zz-loader.php", "<?php")
	f.recent("public_html/wp-content/mu-plugins/zz-loader.php")
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(r, "ioc_name", "Lang/sh.php") || hasFinding(r, "ioc_name", "languages/sh.php") {
		t.Error("a library locale file is not a webshell")
	}
	if !hasFinding(r, "ioc_name", "plugins/bad/sh.php") {
		t.Error("sh.php outside a vendor/locale dir must stay a finding")
	}
	if len(r.SymlinksOut) != 0 {
		t.Errorf("benign links reported: %+v", r.SymlinksOut)
	}
	if !hasFinding(r, "mu_plugin_changed", "zz-loader.php") {
		t.Error("a changed mu-plugin past the listing cap must still be a finding")
	}
}
