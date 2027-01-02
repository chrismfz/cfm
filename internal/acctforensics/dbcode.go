package acctforensics

// dbcode.go — code stored in a database: triggers, events and routines.
//
// Why: on 2026-12-27, 24 databases on seven of the fleet's eight hosting
// nodes held a trigger that makes an administrator, some for over a year.
// No file scanner sees them, and a cleanup that deletes the rogue admin and
// resets every password leaves the door in place. Two shapes:
//
//   - AFTER INSERT ON <p>comments: a comment holding a phrase inserts a user
//     and its administrator role;
//   - AFTER UPDATE ON <p>users: a display_name holding a phrase rewrites that
//     user's role.
//
// Both write to a usermeta table, in the same database or a sibling one
// (the trigger of a staging copy wrote to the live site's). None of the
// fleet's legitimate triggers does (read the same week on all eight nodes:
// Magento's changelog triggers, an ERP's, a few shops' own). So the rule is
// what the code writes to, never a trigger's name.

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Severities of stored code (the sweep's finding levels).
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
)

const (
	// codeTimeout bounds one account's read, nodeCodeTimeout the whole
	// node's (information_schema opens every trigger file of every
	// database: 0.5 s on 1,112 databases with a warm cache).
	codeTimeout     = 2 * time.Second
	nodeCodeTimeout = 2 * time.Minute
	// maxCodePerDB bounds what is kept of one database; a database over it is
	// an error, never a silent cut. Per database, so an account that fills
	// its own cannot push another one's trigger out.
	maxCodePerDB = 50
)

// nodeCodeLimits are the server-side statement limits of the node's read,
// under nodeCodeTimeout (MariaDB takes seconds, MySQL milliseconds; each
// refuses the other's).
var nodeCodeLimits = []string{"SET SESSION max_statement_time = 60", "SET SESSION max_execution_time = 60000"}

// DBCode is one trigger, event or routine worth a look.
type DBCode struct {
	Severity string `json:"severity"` // critical | warning
	Kind     string `json:"kind"`     // trigger | event | procedure | function
	DB       string `json:"db"`
	Name     string `json:"name"`
	// Table and When: what a trigger sits on, and when it runs
	// ("AFTER INSERT").
	Table   string `json:"table,omitempty"`
	When    string `json:"when,omitempty"`
	Definer string `json:"definer,omitempty"`
	Created string `json:"created,omitempty"`
	Why     string `json:"why"`
}

// Describe is the finding's one line. The code itself is never quoted: it
// holds the phrase that opens the door and a password hash.
func (c DBCode) Describe() string {
	s := fmt.Sprintf("%s %s.%s", c.Kind, c.DB, c.Name)
	if c.Table != "" {
		s += fmt.Sprintf(" (%s on %s)", c.When, c.Table)
	}
	s += " " + c.Why
	if c.Created != "" {
		s += ", created " + c.Created
	}
	return s
}

var (
	// metaWriteRe: a write whose table is a usermeta one.
	metaWriteRe = regexp.MustCompile("(?is)\\b(insert|replace|update)\\b(\\s+(low_priority|high_priority|delayed|ignore|into))*\\s+[^\\s(;]*usermeta`?(\\W|$)")
	codeWriteRe = regexp.MustCompile(`(?i)\b(insert|replace|update)\b`)
	// wpUsersRe: a WordPress users table. user_pass or user_activation_key
	// next to it tells it from another application's "_users".
	wpUsersRe  = regexp.MustCompile("(?i)[a-z0-9$_]*users\\b")
	wpUserCols = regexp.MustCompile(`(?i)\buser_(pass|activation_key|nicename)\b`)
	// subsiteRe: a multisite's second site has its tables as <p>2_posts, and
	// shares <p>users and <p>usermeta.
	subsiteRe = regexp.MustCompile(`_[0-9]+_$`)
	wpTableRe = regexp.MustCompile(`(?i)^(.*)(comments|users|usermeta|posts|postmeta|options)$`)
)

// touchesWPUsers says how the code touches WordPress's users, and how much
// that weighs ("" for not at all).
func touchesWPUsers(body string) (severity, why string) {
	if !codeWriteRe.MatchString(body) {
		return "", ""
	}
	if metaWriteRe.MatchString(body) {
		return SeverityCritical, "writes to a WordPress usermeta table (where the administrator role is kept)"
	}
	if wpUsersRe.MatchString(body) && wpUserCols.MatchString(body) {
		return SeverityCritical, "writes, and names a WordPress users table's columns"
	}
	// A write written so that the rule above misses it (a comment between
	// the words, two tables in one UPDATE), or code that only reads it.
	if strings.Contains(strings.ToLower(body), "usermeta") {
		return SeverityWarning, "writes, and names a WordPress usermeta table"
	}
	return "", ""
}

var systemSchemas = []string{"mysql", "sys", "information_schema", "performance_schema"}

// readDBCode reads the triggers, events and routines of schemas (nil: every
// database) and keeps those worth a look. A part that fails is an error
// next to what the others found: unknown, never clean.
func readDBCode(ctx context.Context, db querier, schemas []string, timeout time.Duration) ([]DBCode, error) {
	out := []DBCode{}
	if schemas != nil && len(schemas) == 0 {
		return out, nil
	}
	in, args := "NOT IN", anySlice(systemSchemas)
	if schemas != nil {
		in, args = "IN", anySlice(schemas)
	}
	where := func(col string) string {
		return " WHERE " + col + " " + in + " (?" + strings.Repeat(",?", len(args)-1) + ")"
	}
	var errs []string
	// unsure are the triggers on a table named like one of WordPress's:
	// a warning when the database really holds a WordPress.
	var unsure []DBCode
	unsureIn := map[string]int{}
	read := func(what, q string, each func(*sql.Rows) error) {
		if err := queryFor(ctx, db, timeout, each, q, args...); err != nil {
			errs = append(errs, what+": "+err.Error())
		}
	}
	kept := map[string]int{}
	room := func(c DBCode) bool {
		kept[c.DB]++
		if kept[c.DB] == maxCodePerDB+1 {
			errs = append(errs, fmt.Sprintf("database %s holds more than %d of them: only the first were kept", c.DB, maxCodePerDB))
		}
		return kept[c.DB] <= maxCodePerDB
	}
	keep := func(c DBCode) {
		if room(c) {
			out = append(out, c)
		}
	}
	read("triggers", "SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, DEFINER, CREATED, ACTION_STATEMENT FROM information_schema.TRIGGERS"+
		where("TRIGGER_SCHEMA"), func(rows *sql.Rows) error {
		c := DBCode{Kind: "trigger"}
		var timing, ev string
		var definer, created, body sql.NullString
		if err := rows.Scan(&c.DB, &c.Name, &c.Table, &timing, &ev, &definer, &created, &body); err != nil {
			return err
		}
		c.When, c.Definer, c.Created = timing+" "+ev, definer.String, created.String
		if c.Severity, c.Why = touchesWPUsers(body.String); c.Severity != "" {
			keep(c)
		} else if wpTableRe.MatchString(c.Table) && unsureIn[c.DB] < maxCodePerDB {
			unsureIn[c.DB]++
			unsure = append(unsure, c)
		}
		return nil
	})
	read("events", "SELECT EVENT_SCHEMA, EVENT_NAME, DEFINER, CREATED, EVENT_DEFINITION FROM information_schema.EVENTS"+
		where("EVENT_SCHEMA"), func(rows *sql.Rows) error {
		c := DBCode{Kind: "event"}
		var definer, created, body sql.NullString
		if err := rows.Scan(&c.DB, &c.Name, &definer, &created, &body); err != nil {
			return err
		}
		c.Definer, c.Created = definer.String, created.String
		if c.Severity, c.Why = touchesWPUsers(body.String); c.Severity != "" {
			keep(c)
		}
		return nil
	})
	// A routine runs only when something calls it: a warning.
	read("routines", "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DEFINER, CREATED, ROUTINE_DEFINITION FROM information_schema.ROUTINES"+
		where("ROUTINE_SCHEMA"), func(rows *sql.Rows) error {
		var c DBCode
		var definer, created, body sql.NullString
		if err := rows.Scan(&c.DB, &c.Name, &c.Kind, &definer, &created, &body); err != nil {
			return err
		}
		c.Kind, c.Definer, c.Created = strings.ToLower(c.Kind), definer.String, created.String
		if c.Severity, c.Why = touchesWPUsers(body.String); c.Severity != "" {
			c.Severity = SeverityWarning
			keep(c)
		}
		return nil
	})
	for _, c := range unsure {
		prefix := subsiteRe.ReplaceAllString(wpTableRe.FindStringSubmatch(c.Table)[1], "_")
		n := 0
		if err := queryFor(ctx, db, timeout, func(rows *sql.Rows) error { return rows.Scan(&n) },
			"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?", c.DB, prefix+"usermeta"); err != nil {
			errs = append(errs, "tables of "+c.DB+": "+err.Error())
			break
		}
		if n > 0 {
			c.Severity, c.Why = SeverityWarning, "sits on a WordPress table (WordPress itself has no triggers)"
			keep(c)
		}
	}
	if len(errs) > 0 {
		return out, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}

// ScanDBCode reads the code stored in every database of the node. It needs
// no WordPress install on disk: a trigger in a forgotten copy's database
// still fires, and can write to another one's.
func (s *Scanner) ScanDBCode(ctx context.Context) ([]DBCode, error) {
	if s.OpenDB == nil {
		return nil, fmt.Errorf("no database access on this node")
	}
	ctx, cancel := context.WithTimeout(ctx, nodeCodeTimeout)
	defer cancel()
	conn, closeDB, err := s.openSession(ctx, nodeCodeLimits)
	if err != nil {
		return nil, err
	}
	defer closeDB()
	return readDBCode(ctx, conn, nil, nodeCodeTimeout)
}

func anySlice(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
