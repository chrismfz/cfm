package acctforensics

// db.go — the WordPress database side: administrators, application
// passwords, active plugins and code-snippet backdoors. Read-only SELECTs on
// identifiers validated against strict patterns; never a value from the
// database spliced into SQL.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// dbBudget bounds the database part of one scan (all installs together);
// with the walk's DefaultBudget it stays under cfm-web's 20 s node_call.
const (
	dbBudget     = 4 * time.Second
	queryTimeout = 2 * time.Second
	maxAdmins    = 200
	maxSnippets  = 500
)

var (
	identRe    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	serialStrs = regexp.MustCompile(`s:\d+:"([^"]{1,200})"`)
	// strongSnippetRe marks a snippet as a likely backdoor; weakSnippetRe as
	// worth a look (legit snippets read $_GET too).
	strongSnippetRe = regexp.MustCompile(`(?i)\b(eval|assert|create_function|gzinflate|gzuncompress|str_rot13|base64_decode|wp_set_auth_cookie|wp_create_user|wp_insert_user|shell_exec|passthru|proc_open|popen)\s*\(`)
	weakSnippetRe   = regexp.MustCompile(`(?i)(\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[|file_put_contents\s*\(|\bsystem\s*\(|\bexec\s*\(|curl_exec\s*\(|add_role\s*\()`)
)

// DBReport is one install's database view.
type DBReport struct {
	// Skipped says why the database was not read (nothing else is set).
	Skipped string `json:"skipped,omitempty"`
	// Errors are the queries that failed (the rest still ran).
	Errors     []string `json:"errors,omitempty"`
	SiteURL    string   `json:"siteurl,omitempty"`
	Admins     []Admin  `json:"admins"`
	AdminCount int      `json:"admin_count"`
	// AdminCountCapped: the query stopped at maxAdminRows; there are more.
	AdminCountCapped bool           `json:"admin_count_capped,omitempty"`
	DuplicateLogins  []string       `json:"duplicate_logins"`
	ActivePlugins    []string       `json:"active_plugins"`
	WPCode           *SnippetReport `json:"wpcode,omitempty"`
	CodeSnippets     *SnippetReport `json:"code_snippets,omitempty"`
}

// Admin is a user holding the administrator role.
type Admin struct {
	ID         int64    `json:"id"`
	Login      string   `json:"login"`
	Email      string   `json:"email"`
	Registered string   `json:"registered"`
	Flags      []string `json:"flags"`
}

// SnippetReport is one code-snippets store (WPCode posts, Code Snippets table).
type SnippetReport struct {
	// Error: the store exists (or might) but could not be read; its
	// snippets are unknown, not clean.
	Error      string    `json:"error,omitempty"`
	Total      int       `json:"total"`
	Suspicious []Snippet `json:"suspicious"`
}

// Snippet is a stored snippet whose code matched a pattern.
type Snippet struct {
	ID       int64    `json:"id"`
	Title    string   `json:"title"`
	Status   string   `json:"status"`
	Modified string   `json:"modified"`
	Strength string   `json:"strength"` // strong | weak
	Matches  []string `json:"matches"`
	Excerpt  string   `json:"excerpt"`
}

const maxAdminRows = 1000

var defaultCPanelDBDir = "/var/cpanel/databases"

// cpanelDBs reads the account's databases from cPanel's own map
// (/var/cpanel/databases/<user>.json, root-owned). ok is false when there is
// no usable map (not cPanel, or unreadable).
func (s *Scanner) cpanelDBs(user string) (map[string]bool, bool, error) {
	dir := s.CPanelDBDir
	if dir == "" {
		dir = defaultCPanelDBDir
	}
	b, _, err := readSmall(filepath.Join(dir, user+".json"), 8<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var root struct {
		MYSQL struct {
			DBs map[string]json.RawMessage `json:"dbs"`
		} `json:"MYSQL"`
	}
	if err := json.Unmarshal(b, &root); err != nil {
		return nil, false, err
	}
	out := map[string]bool{}
	for db := range root.MYSQL.DBs {
		out[db] = true
	}
	return out, true, nil
}

// dbOwned decides whether the account owns database name: cPanel's map
// when there is one (a name prefix alone is not proof: the 8-character
// prefix of an old account can be another, shorter account's full one);
// without a map, only the full "<user>_" prefix.
func dbOwned(user, name string, cpanel map[string]bool, haveMap bool) bool {
	if haveMap {
		return cpanel[name]
	}
	return strings.HasPrefix(name, user+"_")
}

func localHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return true
	}
	host, _, _ := strings.Cut(h, ":")
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (s *Scanner) scanDatabases(ctx context.Context, rep *Report) {
	// Decide per install first, so a skipped one never needs a connection.
	owned, haveMap, mapErr := s.cpanelDBs(rep.User)
	if mapErr != nil {
		rep.Notes = append(rep.Notes, "cPanel database map unreadable ("+mapErr.Error()+"); database ownership decided by the full <user>_ prefix only")
	}
	var todo []*Install
	for _, in := range rep.Installs {
		c := in.Config
		switch {
		case c == nil || c.Error != "":
			in.DB = &DBReport{Skipped: "no usable wp-config.php"}
		case !identRe.MatchString(c.DBName) || !identRe.MatchString(c.TablePrefix):
			in.DB = &DBReport{Skipped: "database name or table prefix has unexpected characters"}
		case !localHost(c.DBHost):
			in.DB = &DBReport{Skipped: "remote DB_HOST " + c.DBHost}
		case !dbOwned(rep.User, c.DBName, owned, haveMap):
			why := "does not carry the account's prefix"
			if haveMap {
				why = "is not one of the account's databases in cPanel"
			}
			in.DB = &DBReport{Skipped: "database " + c.DBName + " " + why + "; not read"}
		case s.OpenDB == nil:
			in.DB = &DBReport{Skipped: "no database access on this node"}
		default:
			todo = append(todo, in)
		}
	}
	// The code stored in the account's databases is read whatever its sites
	// look like: a trigger stays when a site's files are gone. The node
	// sweep reads every database's in one go (ScanDBCode).
	schemas := map[string]bool{}
	if !s.sweep {
		for _, in := range todo {
			schemas[in.Config.DBName] = true
		}
		for db := range owned {
			schemas[db] = true
		}
		switch {
		case s.OpenDB == nil:
			rep.DBCodeError = "no database access on this node"
			return
		case len(schemas) == 0 && !haveMap && len(rep.Installs) > 0:
			rep.DBCodeError = "the account's databases are not known"
		}
	}
	if len(todo) == 0 && len(schemas) == 0 {
		return
	}
	budget := s.DBBudget
	if budget <= 0 {
		budget = dbBudget
	}
	dctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	conn, closeDB, err := s.openSession(dctx, s.SessionLimits)
	if err != nil {
		for _, in := range todo {
			in.DB = &DBReport{Skipped: err.Error()}
		}
		if !s.sweep {
			rep.DBCodeError = err.Error()
		}
		return
	}
	defer closeDB()
	for _, in := range todo {
		if dctx.Err() != nil {
			in.DB = &DBReport{Skipped: "database time budget spent"}
			rep.Truncated = true
			if rep.TruncatedReason == "" {
				rep.TruncatedReason = "database time budget spent"
			}
			continue
		}
		in.DB = readInstallDB(dctx, conn, in.Config.DBName, in.Config.TablePrefix, rep.Since, !s.sweep)
	}
	if len(schemas) == 0 {
		return
	}
	code, err := readDBCode(dctx, conn, sortedSet(schemas), codeTimeout)
	if err != nil {
		rep.DBCodeError = err.Error()
	}
	rep.DBCode = code
}

// openSession opens the scan's one database connection and sets its session
// up (read-only, the statement limits). Every query runs on it: a dropped
// connection fails the rest, it is never silently replaced by a fresh,
// writable session.
func (s *Scanner) openSession(ctx context.Context, limits []string) (*sql.Conn, func(), error) {
	db, err := s.OpenDB(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("database connection failed: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err == nil && s.SessionInit != "" {
		if _, err = conn.ExecContext(ctx, s.SessionInit); err != nil {
			conn.Close()
		}
	}
	if err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("database session failed: %w", err)
	}
	// Best effort: a server-side statement limit, so a query the client gave
	// up on does not keep running (the driver does not KILL it). Each
	// server knows one of these; the other's error is expected.
	for _, q := range limits {
		_, _ = conn.ExecContext(ctx, q)
	}
	return conn, func() { conn.Close(); db.Close() }, nil
}

// querier is a *sql.Conn in the scan (one session) and a *sql.DB in tests.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type tbl struct{ db, prefix string }

func (t tbl) name(suffix string) string {
	return fmt.Sprintf("`%s`.`%s%s`", t.db, t.prefix, suffix)
}

func readInstallDB(ctx context.Context, db querier, dbName, prefix string, since time.Time, snippets bool) *DBReport {
	r := &DBReport{Admins: []Admin{}, DuplicateLogins: []string{}, ActivePlugins: []string{}}
	t := tbl{dbName, prefix}
	fail := func(what string, err error) {
		r.Errors = append(r.Errors, what+": "+err.Error())
	}

	// Options: site URL and active plugins.
	if err := query(ctx, db, func(rows *sql.Rows) error {
		var n string
		var v sql.NullString
		if err := rows.Scan(&n, &v); err != nil {
			return err
		}
		switch n {
		case "siteurl":
			r.SiteURL = v.String
		case "active_plugins":
			for _, m := range serialStrs.FindAllStringSubmatch(v.String, 300) {
				r.ActivePlugins = append(r.ActivePlugins, m[1])
			}
		}
		return nil
	}, "SELECT option_name, option_value FROM "+t.name("options")+" WHERE option_name IN ('siteurl','active_plugins')"); err != nil {
		fail("options", err)
	}

	// Application passwords, by user.
	appPw := map[int64]bool{}
	if err := query(ctx, db, func(rows *sql.Rows) error {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		appPw[id] = true
		return nil
	}, "SELECT user_id FROM "+t.name("usermeta")+" WHERE meta_key = '_application_passwords' AND meta_value <> '' AND meta_value <> 'a:0:{}'"); err != nil {
		fail("application passwords", err)
	}

	// Duplicate logins across all users (the 2026-11 SQL-injected admins
	// reused existing logins).
	if err := query(ctx, db, func(rows *sql.Rows) error {
		var l string
		var c int
		if err := rows.Scan(&l, &c); err != nil {
			return err
		}
		r.DuplicateLogins = append(r.DuplicateLogins, l)
		return nil
	}, "SELECT LOWER(user_login), COUNT(*) FROM "+t.name("users")+" GROUP BY LOWER(user_login) HAVING COUNT(*) > 1 LIMIT 50"); err != nil {
		fail("duplicate logins", err)
	}
	dup := map[string]bool{}
	for _, l := range r.DuplicateLogins {
		dup[l] = true
	}

	// Administrators.
	sinceStr := since.UTC().Format("2006-01-02 15:04:05")
	if err := query(ctx, db, func(rows *sql.Rows) error {
		var a Admin
		var email, reg, caps sql.NullString
		if err := rows.Scan(&a.ID, &a.Login, &email, &reg, &caps); err != nil {
			return err
		}
		a.Email, a.Registered = email.String, reg.String
		a.Flags = []string{}
		if strings.TrimSpace(a.Email) == "" {
			a.Flags = append(a.Flags, "no_email")
		}
		if dup[strings.ToLower(a.Login)] {
			a.Flags = append(a.Flags, "duplicate_login")
		}
		// WordPress writes the role as b:1; a hand-written s:1:"1" is the
		// signature of the 2026-11 SQL-injected admins. Any value still
		// grants the role (WP_User takes the roles from the keys).
		if !strings.Contains(caps.String, adminCapKey+"b:1;") {
			a.Flags = append(a.Flags, "caps_not_written_by_wordpress")
		}
		if a.Registered >= sinceStr {
			a.Flags = append(a.Flags, "registered_in_window")
		}
		if appPw[a.ID] {
			a.Flags = append(a.Flags, "has_application_password")
		}
		if r.AdminCount >= maxAdminRows {
			r.AdminCountCapped = true // the LIMIT's extra row
			return nil
		}
		r.AdminCount++
		if len(r.Admins) < maxAdmins {
			r.Admins = append(r.Admins, a)
		}
		return nil
	}, "SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value FROM "+t.name("users")+" u JOIN "+t.name("usermeta")+
		" m ON m.user_id = u.ID WHERE m.meta_key = ? AND m.meta_value LIKE ? ORDER BY u.ID LIMIT "+fmt.Sprint(maxAdminRows+1),
		prefix+"capabilities", "%"+adminCapKey+"%"); err != nil {
		fail("administrators", err)
	}

	if !snippets {
		return r
	}
	// WPCode snippets are posts of type wpcode.
	r.WPCode = readSnippets(ctx, db, "SELECT ID, post_title, post_status, post_modified, SUBSTR(post_content, 1, 65536) FROM "+
		t.name("posts")+fmt.Sprintf(" WHERE post_type = 'wpcode' ORDER BY ID LIMIT %d", maxSnippets))
	// Code Snippets keeps its own table; absent when the plugin never ran.
	r.CodeSnippets = readSnippets(ctx, db, "SELECT id, name, CASE WHEN active = 1 THEN 'active' ELSE 'inactive' END, modified, SUBSTR(code, 1, 65536) FROM "+
		t.name("snippets")+fmt.Sprintf(" ORDER BY id LIMIT %d", maxSnippets))
	return r
}

// adminCapKey is the administrator role's key in a serialized capabilities
// array; matching it exactly keeps shop_administrator and the like out.
const adminCapKey = `s:13:"administrator";`

func query(ctx context.Context, db querier, each func(*sql.Rows) error, q string, args ...any) error {
	return queryFor(ctx, db, queryTimeout, each, q, args...)
}

func queryFor(ctx context.Context, db querier, timeout time.Duration, each func(*sql.Rows) error, q string, args ...any) error {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rows, err := db.QueryContext(qctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := each(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// readSnippets returns nil when the store is absent (a plugin that was never
// installed has no table); any other failure is reported in Error.
func readSnippets(ctx context.Context, db querier, q string) *SnippetReport {
	rep := &SnippetReport{Suspicious: []Snippet{}}
	err := query(ctx, db, func(rows *sql.Rows) error {
		var sn Snippet
		var title, status, mod, code sql.NullString
		if err := rows.Scan(&sn.ID, &title, &status, &mod, &code); err != nil {
			return err
		}
		rep.Total++
		sn.Title, sn.Status, sn.Modified = title.String, status.String, mod.String
		strong := strongSnippetRe.FindAllStringSubmatchIndex(code.String, 10)
		weak := weakSnippetRe.FindAllStringIndex(code.String, 10)
		if len(strong) == 0 && len(weak) == 0 {
			return nil
		}
		first := -1
		seen := map[string]bool{}
		sn.Matches = []string{}
		for _, m := range strong {
			k := strings.ToLower(code.String[m[2]:m[3]])
			if !seen[k] {
				seen[k] = true
				sn.Matches = append(sn.Matches, k)
			}
			if first < 0 || m[0] < first {
				first = m[0]
			}
		}
		for _, m := range weak {
			k := strings.ToLower(strings.TrimSpace(strings.TrimRight(code.String[m[0]:m[1]], "([ ")))
			if !seen[k] {
				seen[k] = true
				sn.Matches = append(sn.Matches, k)
			}
			if first < 0 {
				first = m[0]
			}
		}
		sn.Strength = "weak"
		if len(strong) > 0 {
			sn.Strength = "strong"
		}
		sn.Excerpt = excerpt(code.String, first)
		if len(rep.Suspicious) < listCap {
			rep.Suspicious = append(rep.Suspicious, sn)
		}
		return nil
	}, q)
	if err != nil {
		if tableMissing(err) {
			return nil
		}
		rep.Error = err.Error()
	}
	return rep
}

// tableMissing recognises "no such table" from MySQL/MariaDB (error 1146)
// and SQLite (the tests).
func tableMissing(err error) bool {
	m := err.Error()
	return strings.Contains(m, "Error 1146") || strings.Contains(m, "doesn't exist") || strings.Contains(m, "no such table")
}

// excerpt is up to 160 printable characters around position at.
func excerpt(s string, at int) string {
	start := at - 40
	if start < 0 {
		start = 0
	}
	end := start + 160
	if end > len(s) {
		end = len(s)
	}
	out := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s[start:end], ""))
	return out
}
