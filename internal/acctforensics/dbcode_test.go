package acctforensics

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// The two real backdoors (titan and orion, 2026-12-27), with the phrases and
// hashes replaced, and legitimate triggers of the same nodes.
const (
	commentTrigger = "BEGIN\n IF NEW.comment_content LIKE '%phrase%' THEN\n SET @lastInsertWpUsersId = (SELECT MAX(id) FROM `acme_wp`.`wp_users`);\n" +
		" INSERT INTO `acme_wp`.`wp_users` (`ID`, `user_login`, `user_pass`) VALUES (@nextWpUsersID, 'cmsuser', 'x');\n" +
		" INSERT INTO `acme_wp`.`wp_usermeta` (`umeta_id`, `user_id`, `meta_key`, `meta_value`) VALUES (NULL, @nextWpUsersID, 'wp_capabilities', 'x');\n END IF;\n END"
	roleTrigger = "BEGIN DECLARE v_capabilities varchar(50); IF NEW.display_name LIKE '%phrase%' THEN UPDATE `wp_usermeta` SET meta_value = v_capabilities WHERE user_id = NEW.ID; END IF; END"
	magento     = "BEGIN INSERT IGNORE INTO `catalog_product_flat_cl` (`entity_id`) VALUES (NEW.`entity_id`); END"
	erp         = "BEGIN IF new.pd100='phone-01' THEN UPDATE d00 SET d00.p8=new.p01 WHERE d00.nr01=new.p00; END IF; END"
	shop        = "BEGIN IF new.date_created IS NULL THEN SET new.date_created = NOW(); END IF; END"
)

func TestTouchesWPUsers(t *testing.T) {
	for body, want := range map[string]string{
		commentTrigger: "critical",
		roleTrigger:    "critical",
		"BEGIN UPDATE `acme_wp`.`x_usermeta` SET meta_value = 1; END":                                "critical",
		"BEGIN INSERT IGNORE INTO wp_usermeta (user_id) VALUES (1); END":                             "critical",
		"begin insert into `s`.`x_users` (user_login, user_pass) values ('a','b'); end":              "critical",
		"BEGIN UPDATE wp_posts p, wp_usermeta m SET m.meta_value = 1; END":                           "warning",
		"BEGIN INSERT/**/INTO/**/wp_usermeta VALUES (1); END":                                        "warning",
		"BEGIN UPDATE report SET phone = (SELECT meta_value FROM wp_usermeta WHERE umeta_id=1); END": "warning",
		magento: "", erp: "", shop: "",
		"BEGIN UPDATE shop_users SET visits = visits + 1 WHERE id = NEW.uid; END": "",
		"BEGIN SELECT COUNT(*) INTO @n FROM wp_usermeta; END":                     "",
		"BEGIN INSERT INTO log (txt) VALUES ('x'); END":                           "",
	} {
		if got, _ := touchesWPUsers(body); got != want {
			t.Errorf("touchesWPUsers(%.60q) = %q, want %q", body, got, want)
		}
	}
}

// schemaDB serves information_schema from SQLite.
func schemaDB(t *testing.T, stmts ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "main.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, s := range append([]string{
		"ATTACH DATABASE ':memory:' AS information_schema",
		"CREATE TABLE information_schema.TRIGGERS (TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, DEFINER, CREATED, ACTION_STATEMENT)",
		"CREATE TABLE information_schema.EVENTS (EVENT_SCHEMA, EVENT_NAME, DEFINER, CREATED, EVENT_DEFINITION)",
		"CREATE TABLE information_schema.ROUTINES (ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DEFINER, CREATED, ROUTINE_DEFINITION)",
		"CREATE TABLE information_schema.TABLES (TABLE_SCHEMA, TABLE_NAME)",
	}, stmts...) {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

func addTrigger(t *testing.T, db *sql.DB, schema, name, table, ev, body string) {
	t.Helper()
	if _, err := db.Exec("INSERT INTO information_schema.TRIGGERS VALUES (?,?,?,'AFTER',?,'u@localhost','2026-06-04 12:00:00',?)", schema, name, table, ev, body); err != nil {
		t.Fatal(err)
	}
}

func TestReadDBCode(t *testing.T) {
	db := schemaDB(t,
		"INSERT INTO information_schema.TABLES VALUES ('acme_wp','wp_usermeta')",
		"INSERT INTO information_schema.EVENTS VALUES ('acme_wp','nightly','u','2026-01-01','UPDATE wp_usermeta SET meta_value = 1')",
		"INSERT INTO information_schema.ROUTINES VALUES ('acme_wp','sync','PROCEDURE','u','2026-01-01','BEGIN INSERT INTO wp_usermeta VALUES (1); END')",
		"INSERT INTO information_schema.ROUTINES VALUES ('acme_wp','hidden','FUNCTION','u','2026-01-01',NULL)")
	addTrigger(t, db, "acme_old", "after_insert_comment", "wp_comments", "INSERT", commentTrigger) // writes to a sibling database
	addTrigger(t, db, "acme_wp", "wp_hash_password", "wp_users", "UPDATE", roleTrigger)
	addTrigger(t, db, "acme_wp", "counts", "wp_posts", "INSERT", shop)      // unknown, on a WordPress table
	addTrigger(t, db, "other_shop", "trg", "shop_comments", "INSERT", shop) // not a WordPress database
	addTrigger(t, db, "acme_wp", "sub", "wp_2_comments", "INSERT", shop)    // a multisite's second site
	addTrigger(t, db, "other_mage", "trg", "catalog_product", "INSERT", magento)
	addTrigger(t, db, "sys", "x", "wp_users", "UPDATE", roleTrigger)

	got, err := readDBCode(context.Background(), db, nil, codeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range got {
		names = append(names, c.Severity+" "+c.Kind+" "+c.DB+"."+c.Name)
		if strings.Contains(c.Describe(), "phrase") || strings.Contains(c.Describe(), "cmsuser") {
			t.Errorf("the code is quoted: %s", c.Describe())
		}
	}
	want := "critical trigger acme_old.after_insert_comment|critical trigger acme_wp.wp_hash_password|critical event acme_wp.nightly|warning procedure acme_wp.sync|warning trigger acme_wp.counts|warning trigger acme_wp.sub"
	if s := strings.Join(names, "|"); s != want {
		t.Fatalf("got  %s\nwant %s", s, want)
	}

	// Only the given databases; an empty list asks nothing.
	if got, err = readDBCode(context.Background(), db, []string{"acme_old", "other_shop"}, codeTimeout); err != nil || len(got) != 1 {
		t.Fatalf("narrowed: %v %v", got, err)
	}
	if got, err = readDBCode(context.Background(), db, []string{}, codeTimeout); err != nil || len(got) != 0 {
		t.Fatalf("no databases: %v %v", got, err)
	}

	// One part that fails does not hide the others, and is an error.
	if _, err := db.Exec("DROP TABLE information_schema.EVENTS"); err != nil {
		t.Fatal(err)
	}
	if got, err = readDBCode(context.Background(), db, nil, codeTimeout); err == nil || !strings.Contains(err.Error(), "events:") || len(got) != 5 {
		t.Fatalf("a failed part: %v %v", got, err)
	}
}

// One account's crowd of triggers does not hide another's.
func TestReadDBCode_CapIsPerDatabase(t *testing.T) {
	db := schemaDB(t)
	for i := 0; i < maxCodePerDB+10; i++ {
		addTrigger(t, db, "aaa_wp", fmt.Sprintf("t%03d", i), "x", "INSERT", roleTrigger)
	}
	addTrigger(t, db, "zzz_wp", "after_insert_comment", "wp_comments", "INSERT", commentTrigger)
	got, err := readDBCode(context.Background(), db, nil, codeTimeout)
	if len(got) != maxCodePerDB+1 || got[len(got)-1].DB != "zzz_wp" {
		t.Fatalf("%d kept, last %+v", len(got), got[len(got)-1])
	}
	if err == nil || strings.Count(err.Error(), "aaa_wp") != 1 {
		t.Fatalf("the cut is not said once: %v", err)
	}
}
