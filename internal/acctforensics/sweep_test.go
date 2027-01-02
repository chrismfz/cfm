package acctforensics

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSweepAccount(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	plug := "public_html/wp-content/plugins/"
	f.write(plug+"wp-rocket/wp-rocket.php", "<?php\n/*\n * Plugin Name: WP Rocket\n * Version: 3.23.5.1\n */")
	f.write(plug+"noversion/main.php", "<?php // nothing")
	f.write(plug+"wp-helper-x/a.php", "<?php\n/*\nPlugin Name: Helper\nVersion: 1\n*/")
	f.write(plug+"hello.php", "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/")
	f.write(plug+"index.php", "<?php // Silence is golden.")
	f.write(plug+"assets/logo.txt", "x")
	f.write("public_html/wp-content/mu-plugins/ea_1.php", "<?php")
	f.write("public_html/wp-content/mu-plugins/own.php", "<?php")
	if err := os.Symlink("/opt/shared/plug", filepath.Join(f.home, plug, "linked")); err != nil {
		t.Fatal(err)
	}
	s := f.scanner(os.Getuid())
	s.OpenDB = openWPDB(t, "acme_wp", append(append([]string{}, wpSchema...),
		"INSERT INTO wp_users VALUES (1,'owner','o@example.gr','2020-01-01 10:00:00'),(7,'cmsuser','','2026-08-30 20:57:12')",
		`INSERT INTO wp_usermeta VALUES (1,1,'wp_capabilities','a:1:{s:13:"administrator";b:1;}'),(2,7,'wp_capabilities','a:1:{s:13:"administrator";s:1:"1";}')`,
		`INSERT INTO wp_options VALUES (1,'siteurl','https://acme.example'),(2,'active_plugins','a:2:{i:0;s:23:"wp-rocket/wp-rocket.php";i:1;s:9:"hello.php";}')`))
	r, err := s.SweepAccount(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if r.Partial != "" || len(r.Installs) != 1 {
		t.Fatalf("report %+v", r)
	}
	in := r.Installs[0]
	if in.WPVersion != "6.5.2" || in.DB != "acme_wp" || in.Prefix != "wp_" || in.SiteURL != "https://acme.example" || !in.AdminsRead || !in.ActiveRead || !in.PluginsRead || in.DBError != "" {
		t.Fatalf("install %+v", in)
	}
	var got []string
	for _, p := range in.Plugins {
		a := ""
		if p.Active {
			a = "*"
		}
		got = append(got, p.Slug+"="+p.Version+a)
	}
	if s := strings.Join(got, " "); s != "akismet= hello.php=1.7.2* linked= noversion= wp-helper-x=1 wp-rocket=3.23.5.1*" {
		t.Errorf("plugins: %s", s)
	}
	if len(in.Admins) != 2 || in.Admins[1].Login != "cmsuser" || !strings.Contains(strings.Join(in.Admins[1].Flags, ","), "no_email") {
		t.Errorf("admins: %+v", in.Admins)
	}
	if len(in.Implants) != 2 {
		t.Errorf("implants: %+v", in.Implants)
	}
}

// What could not be read is unknown, never empty.
func TestSweepAccount_UnknownIsNotEmpty(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "other_wp") // not the account's database
	r, err := f.scanner(os.Getuid()).SweepAccount(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	in := r.Installs[0]
	if in.AdminsRead || in.ActiveRead || in.DBError == "" || !in.PluginsRead {
		t.Fatalf("install %+v", in)
	}
	// A mu-plugins that is a symlink is not followed, and not "no implant".
	if err := os.Symlink("/opt/mu", filepath.Join(f.home, "public_html/wp-content/mu-plugins")); err != nil {
		t.Fatal(err)
	}
	if r, err = f.scanner(os.Getuid()).SweepAccount(context.Background(), "acme"); err != nil || r.Installs[0].PluginsRead || len(r.Installs[0].Plugins) != 1 {
		t.Fatalf("mu-plugins not read: %+v %v", r, err)
	}
	s := f.scanner(os.Getuid())
	s.MaxEntries = 2
	r, err = s.SweepAccount(context.Background(), "acme")
	if err != nil || r.Partial == "" {
		t.Fatalf("a cut walk: %+v %v", r, err)
	}
}

func TestScan_DBCodeFinding(t *testing.T) {
	f := newFixture(t)
	f.wpInstall("public_html", "6.5.2", "acme_wp")
	s := f.scanner(os.Getuid())
	s.OpenDB = openWPDB(t, "acme_wp", wpSchema) // no information_schema here
	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if r.DBCodeError == "" || !hasFinding(r, "db_code_unread", "not read") {
		t.Fatalf("an unread information_schema is not said: %q %+v", r.DBCodeError, r.Findings)
	}
}

// A trigger is found in an account whose site is gone, or has no usable
// wp-config.php.
func TestScan_DBCodeWithoutASite(t *testing.T) {
	f := newFixture(t)
	s := f.scanner(os.Getuid())
	if err := os.MkdirAll(s.CPanelDBDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.CPanelDBDir, "acme.json"), []byte(`{"MYSQL":{"dbs":{"acme_wp":"localhost"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	db := schemaDB(t)
	addTrigger(t, db, "acme_wp", "after_insert_comment", "wp_comments", "INSERT", commentTrigger)
	addTrigger(t, db, "other_wp", "after_insert_comment", "wp_comments", "INSERT", commentTrigger)
	s.OpenDB = func(context.Context) (*sql.DB, error) { return db, nil }
	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil || len(r.Installs) != 0 || r.DBCodeError != "" || len(r.DBCode) != 1 || r.DBCode[0].DB != "acme_wp" {
		t.Fatalf("%v %+v", err, r)
	}
}
