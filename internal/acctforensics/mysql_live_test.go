package acctforensics

// A live run against a real MySQL/MariaDB (the unit tests use SQLite, which
// accepts more than MySQL does). Opt-in: set CFM_ACCTFORENSICS_MYSQL_DSN to a
// DSN with CREATE/DROP rights on acme_wp, e.g.
//   CFM_ACCTFORENSICS_MYSQL_DSN='root@unix(/run/mysqld/mysqld.sock)/' \
//     go test -run LiveMySQL ./internal/acctforensics/

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

func TestLiveMySQL_DatabaseSide(t *testing.T) {
	dsn := os.Getenv("CFM_ACCTFORENSICS_MYSQL_DSN")
	if dsn == "" {
		t.Skip("CFM_ACCTFORENSICS_MYSQL_DSN not set")
	}
	admin, err := sql.Open("mysql", dsn+"?multiStatements=true")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	f := newFixture(t)
	inWindow := f.now.Add(-48 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	setup := `
DROP DATABASE IF EXISTS acme_wp; CREATE DATABASE acme_wp; USE acme_wp;
CREATE TABLE wp_users (ID bigint unsigned PRIMARY KEY AUTO_INCREMENT, user_login varchar(60), user_email varchar(100), user_registered datetime NOT NULL DEFAULT '0000-00-00 00:00:00') DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE wp_usermeta (umeta_id bigint unsigned PRIMARY KEY AUTO_INCREMENT, user_id bigint unsigned, meta_key varchar(255), meta_value longtext) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE wp_options (option_id bigint unsigned PRIMARY KEY AUTO_INCREMENT, option_name varchar(191), option_value longtext) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE wp_posts (ID bigint unsigned PRIMARY KEY AUTO_INCREMENT, post_title text, post_status varchar(20), post_modified datetime, post_content longtext, post_type varchar(20)) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE wp_snippets (id bigint PRIMARY KEY AUTO_INCREMENT, name tinytext, code longtext, active tinyint(1), modified datetime) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT INTO wp_users VALUES (1,'owner','owner@example.gr','2020-01-01 10:00:00'),(2,'Owner','','` + inWindow + `');
INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES
 (1,'wp_capabilities','a:1:{s:13:"administrator";b:1;}'),
 (2,'wp_capabilities','a:1:{s:13:"administrator";s:1:"1";}'),
 (3,'wp_capabilities','a:1:{s:18:"shop_administrator";b:1;}'),
 (1,'_application_passwords','a:1:{i:0;a:1:{s:4:"name";s:3:"app";}}');
INSERT INTO wp_options (option_name, option_value) VALUES ('siteurl','https://acme.example'),
 ('active_plugins','a:1:{i:0;s:39:"wp-file-manager/file_folder_manager.php";}');
INSERT INTO wp_posts VALUES (10,'Backdoor','publish','2023-12-01 00:00:00','<?php eval(base64_decode($_COOKIE["k"]));','wpcode');
INSERT INTO wp_snippets VALUES (1,'Login helper','add_action("init", function(){ wp_set_auth_cookie(1); });',1,'2024-01-01 00:00:00');
`
	if _, err := admin.Exec(setup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE IF EXISTS acme_wp") })

	f.wpInstall("public_html", "6.5.2", "acme_wp")
	s := f.scanner(os.Getuid())
	s.SessionInit = "SET SESSION TRANSACTION READ ONLY"
	s.SessionLimits = []string{"SET SESSION max_statement_time = 1.5", "SET SESSION max_execution_time = 1500"}
	s.OpenDB = func(ctx context.Context) (*sql.DB, error) { return sql.Open("mysql", dsn) }

	// The session the scanner sets up refuses writes.
	ro, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	conn, err := ro.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), s.SessionInit); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "UPDATE acme_wp.wp_users SET user_email='x' WHERE ID=1"); err == nil {
		t.Error("a write succeeded on the read-only session")
	}
	// One of the endpoint's statement limits takes on this server, and it
	// stops a query that runs past it.
	took := 0
	for _, q := range s.SessionLimits {
		if _, err := conn.ExecContext(context.Background(), q); err == nil {
			took++
		}
	}
	if took == 0 {
		t.Error("no session statement limit is understood by this server")
	}
	start := time.Now()
	_, _ = conn.ExecContext(context.Background(), "SELECT SLEEP(5) FROM acme_wp.wp_users")
	if time.Since(start) > 4*time.Second {
		t.Errorf("the statement limit did not stop a long SELECT (%s)", time.Since(start))
	}
	conn.Close()

	r, err := s.Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	d := r.Installs[0].DB
	if d == nil || d.Skipped != "" || len(d.Errors) != 0 {
		t.Fatalf("db = %+v", d)
	}
	if d.SiteURL != "https://acme.example" || len(d.ActivePlugins) != 1 || d.AdminCount != 2 {
		t.Fatalf("db = %+v", d)
	}
	flags := map[string]string{}
	for _, a := range d.Admins {
		flags[a.Login] = strings.Join(a.Flags, ",")
	}
	if flags["owner"] != "duplicate_login,has_application_password" ||
		flags["Owner"] != "no_email,duplicate_login,caps_not_written_by_wordpress,registered_in_window" {
		t.Fatalf("flags = %v", flags)
	}
	if d.WPCode == nil || len(d.WPCode.Suspicious) != 1 || d.CodeSnippets == nil || len(d.CodeSnippets.Suspicious) != 1 ||
		d.CodeSnippets.Suspicious[0].Status != "active" || d.CodeSnippets.Suspicious[0].Matches[0] != "wp_set_auth_cookie" {
		t.Fatalf("snippets = %+v / %+v", d.WPCode, d.CodeSnippets)
	}

	// A store that is absent on MySQL reads as absent, not as an error.
	if _, err := admin.Exec("DROP TABLE acme_wp.wp_snippets"); err != nil {
		t.Fatal(err)
	}
	r, _ = s.Scan(context.Background(), Options{User: "acme"})
	if r.Installs[0].DB.CodeSnippets != nil {
		t.Fatalf("absent snippets table: %+v", r.Installs[0].DB.CodeSnippets)
	}
}
