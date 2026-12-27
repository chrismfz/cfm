package outbound

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HTTP to the node itself is counted apart, trips at the same threshold and
// is no destination of a scan.
func TestAnalyzer_HTTPToSelfIsItsOwnSignal(t *testing.T) {
	a := NewAnalyzer(newTestRuntime()) // http 5, uniq 4
	now := time.Now()
	for i := 0; i < 4; i++ {
		if v := a.Observe(mkEvent(now, 1, SignalHTTPSelf, 443, byte(i))); v != nil {
			t.Fatalf("early: %+v", v)
		}
		if v := a.Observe(mkEvent(now, 1, SignalHTTP, 443, 99)); v != nil {
			t.Fatalf("own fetches added to http: %+v", v)
		}
	}
	v := a.Observe(mkEvent(now, 1, SignalHTTPSelf, 443, 1))
	if v == nil || v.Signal != SignalHTTPSelf || v.Count != 5 || v.UniqueDsts != 1 {
		t.Fatalf("want http_self 5, one outside destination: %+v", v)
	}
}

func TestVerdictCountsItsDestinations(t *testing.T) {
	rt := newTestRuntime()
	rt.HTTPPerWindow, rt.UniqueDstPerWindow = 10, 100
	a := NewAnalyzer(rt)
	now := time.Now()
	a.Observe(mkEvent(now.Add(-2*time.Minute), 1, SignalHTTP, 443, 7)) // out of the window
	a.Observe(mkEvent(now, 1, SignalSMTP, 25, 8))                      // another signal
	var v *Verdict
	for i := 0; i < 10; i++ {
		dst := byte(1)
		if i >= 7 {
			dst = byte(i)
		}
		v = a.Observe(mkEvent(now, 1, SignalHTTP, 443, dst))
	}
	if v == nil {
		t.Fatal("no verdict")
	}
	if got := renderDsts(v.Dsts); got != "10.0.0.1:443*7,10.0.0.7:443*1,10.0.0.8:443*1,10.0.0.9:443*1" {
		t.Fatalf("dsts: %s", got)
	}
}

// The lookups start before the threshold, are bounded per window, and stop
// while the dedup holds the next verdict back.
func TestSampleDue(t *testing.T) {
	rt := newTestRuntime()
	rt.HTTPPerWindow, rt.UniqueDstPerWindow, rt.DedupCooldown = 200, 1000, 5*time.Minute
	a := NewAnalyzer(rt)
	now := time.Now()
	run := func(n int, step time.Duration) (first, samples int, v *Verdict) {
		for i := 1; i <= n; i++ {
			now = now.Add(step)
			ev := mkEvent(now, 1, SignalHTTP, 443, 1)
			if a.SampleDue(ev) {
				if first == 0 {
					first = i
				}
				samples++
				a.AddSample(ev, procSample{at: now})
			}
			if got := a.Observe(ev); got != nil {
				v = got
			}
		}
		return
	}
	first, n, v := run(200, time.Millisecond) // a fast burst
	if first != 50 || n < 5 || n > maxProcSample || v == nil || len(v.Procs) != n {
		t.Fatalf("first %d, samples %d, verdict %+v", first, n, v)
	}
	if _, n, _ := run(200, time.Millisecond); n != 0 {
		t.Fatalf("%d lookups for a verdict nobody will see", n)
	}
	now = now.Add(4*time.Minute + 10*time.Second)
	if _, n, v = run(1200, 100*time.Millisecond); v == nil || n < 5 || len(v.Procs) > maxProcSample {
		t.Fatalf("before the next verdict: %d samples, %+v", n, v)
	}
}

func TestSampleDueForAScan(t *testing.T) {
	rt := newTestRuntime()
	rt.HTTPPerWindow, rt.UniqueDstPerWindow = 1000, 40
	a := NewAnalyzer(rt)
	now := time.Now()
	n := 0
	for i := 0; i < 40; i++ {
		ev := mkEvent(now, 1, SignalHTTP, 443, byte(i))
		if a.SampleDue(ev) {
			n++
			a.AddSample(ev, procSample{at: now})
		}
		if v := a.Observe(ev); v != nil && (v.Signal != SignalUNIQDST || len(v.Procs) == 0) {
			t.Fatalf("want a uniq_dst verdict with its process: %+v", v)
		}
	}
	if n == 0 {
		t.Fatal("never looked up")
	}
}

func fakeProc(t *testing.T, root string, pid int, uids, cmdline, cwd, socket string) {
	t.Helper()
	d := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"status": "Name:\tx\nUid:\t" + uids + "\n", "cmdline": cmdline, "comm": "x\n"} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range map[string]string{"cwd": cwd, "fd/3": socket} {
		if err := os.Symlink(to, filepath.Join(d, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSampleUID(t *testing.T) {
	old := procRoot
	procRoot = t.TempDir()
	t.Cleanup(func() { procRoot = old })
	fakeProc(t, procRoot, 10, "0\t0\t0\t0", "root", "/", "socket:[77]")
	fakeProc(t, procRoot, 11, "1001\t1001\t1001\t1001", "sleep\x001\x00", "/tmp", "socket:[5]")
	fakeProc(t, procRoot, 12, "0\t1001\t0\t1001", "spamd child", "/", "socket:[77]")
	now := time.Now()
	// opened as 1003, held by a process that is root again
	fakeProc(t, procRoot, 14, "0\t0\t0\t0", "daemon", "/", "socket:[8]")
	fakeProc(t, procRoot, 15, "1003\t1003\t1003\t1003", "sleep\x001\x00", "/", "socket:[9]")
	if s := sampleUID(now, 1003, "8"); s.opener == nil || s.opener.PID != 14 || s.running != nil {
		t.Fatalf("holder with another uid: %+v", s)
	}
	fakeProc(t, procRoot, 13, "1002\t1002\t1002\t1002", strings.Repeat("a", 1<<20), "/", "socket:[6]")
	if s := sampleUID(now, 1002, "6"); s.opener == nil || len(s.opener.Cmdline) != maxCmdline {
		t.Fatal("a long command line is kept short")
	}
	s := sampleUID(now, 1001, "77")
	if s.opener == nil || s.opener.PID != 12 || s.opener.label() != "spamd child" {
		t.Fatalf("opener: %+v", s.opener)
	}
	for _, inode := range []string{"", "0", "78"} {
		s = sampleUID(now, 1001, inode)
		if s.opener != nil || len(s.running) != 2 || s.running[0].label() != "sleep 1 in /tmp" {
			t.Fatalf("inode %q: %+v", inode, s)
		}
	}
	if s = sampleUID(now, 4242, "78"); s.opener != nil || len(s.running) != 0 {
		t.Fatalf("no such uid, no such socket: %+v", s)
	}
}

func TestLSPHPScript(t *testing.T) {
	old := lstat
	lstat = func(p string) (os.FileInfo, error) {
		if p == "/home/u/example.gr/index.php" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	t.Cleanup(func() { lstat = old })
	for _, c := range [][3]string{
		{"ser/public_html/shop/wp-cron.php", "/home/siteuser/public_html/shop", "/home/siteuser/public_html/shop/wp-cron.php"},
		{"u/public_html/index.php", "/home/uu/public_html", "/home/uu/public_html/index.php"},
		{"/home/u/example.gr/index.php", "/opt/cpanel/ea-php74/root/usr/bin", "/home/u/example.gr/index.php"},
		{"/example.gr/index.php", "/home/u/example.gr", "/home/u/example.gr/index.php"},
		{"/example.gr/index.php", "/opt/bin", "…/example.gr/index.php"},
		{"ome/u/index.php", "", "…ome/u/index.php"},
		{"index.php", "/home/u", "…index.php"},
	} {
		if got := lsphpScript(c[0], c[1]); got != c[2] {
			t.Errorf("%q in %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestReadSiteRequests(t *testing.T) {
	old := domlogRoot
	domlogRoot = t.TempDir()
	t.Cleanup(func() { domlogRoot = old })
	dir := filepath.Join(domlogRoot, "site")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	line := func(ago time.Duration, ip, path, ua string) string {
		return fmt.Sprintf("%s - - [%s] \"GET %s HTTP/1.1\" 200 12 \"-\" \"%s\"\n", ip, now.Add(-ago).Format("02/Jan/2006:15:04:05 -0700"), path, ua)
	}
	const meta = "Mozilla/5.0 (Macintosh) Chrome/159.0 Safari/537.36 (compatible; meta-externalagent/1.1 (+https://x/y))"
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.gr-ssl_log", line(time.Hour, "192.0.2.9", "/old", meta)+
		line(30*time.Second, "192.0.2.1", "/car/1?x=1", meta)+line(20*time.Second, "192.0.2.2", "/car/1?x=2", meta)+
		"garbage\n"+line(10*time.Second, "2001:db8::5", "/", `Mozilla/5.0 (X11) say \"hi\" \"`)+
		line(5*time.Second, "198.51.100.1", "/img/1.jpg", "-")+
		line(4*time.Second, "127.0.0.1", "/relayed", meta)+
		fmt.Sprintf("192.0.2.3 - - [%s] \"-\" 400 0 \"-\" \"-\"\n", now.Format("02/Jan/2006:15:04:05 -0700")))
	write("a.gr-bytes_log", line(0, "192.0.2.1", "/bytes", "x"))
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	isSelf := func(ip string) bool { return ip == "198.51.100.1" }

	r := readSiteRequests("site", now.Add(-time.Minute), isSelf)
	if got := r.visitors(); got != "4 - a.gr x4; clients: meta-externalagent x2, browsers x1, no user agent x1; pages: /car/1 x2, / x1" {
		t.Fatalf("visitors: %s", got)
	}
	if got := r.ownFetches(); got != "1: a.gr/img/1.jpg x1" {
		t.Fatalf("own: %s", got)
	}

	// more of the window than the tail holds: said, not hidden
	write("a.gr-ssl_log", strings.Repeat(line(time.Second, "192.0.2.1", "/", meta), 2*domlogTail/150))
	if got := readSiteRequests("site", now.Add(-time.Minute), isSelf).visitors(); !strings.HasPrefix(got, "at least ") {
		t.Fatalf("partial: %s", got)
	}
	for _, u := range []string{"", "nobody", "..", "../site", ".x"} {
		if r := readSiteRequests(u, now, isSelf); r != nil || r.visitors() != "" || r.ownFetches() != "" {
			t.Fatalf("%q: %+v", u, r)
		}
	}
}

// The alert log finds an event's website in its sample lines ("host=…"); a
// visitor's URL or a process title must not be able to name one.
func TestLinesCannotForgeAVhost(t *testing.T) {
	c := cause{openedBy: "php host=victim.example", requests: `1: a.gr x1; pages: host=victim.example [hostname "victim.example"] x1`}
	for _, l := range c.lines(nil) {
		if strings.Contains(l, "host=") || strings.Contains(l, "[hostname ") {
			t.Errorf("%s", l)
		}
	}
}

func TestPrintable(t *testing.T) {
	if got := printable("a\nb\x1b[31m\u202ec\u00a0", 40); got != "a?b?[31m?c?" {
		t.Fatalf("%q", got)
	}
	if got := printable("ααα", 2); got != "αα…" {
		t.Fatalf("%q", got)
	}
}

func TestSelfIPsHoldLoopback(t *testing.T) {
	s := newSelfIPs()
	if !s.contains("127.0.0.1") || s.contains("192.0.2.77") || s.last.IsZero() {
		t.Fatal("loopback is the node, TEST-NET is not")
	}
	// a cloud's metadata service, a neighbour's link-local address
	if s.contains("169.254.169.254") || s.contains("fe80::1234:5678:9abc:def0") {
		t.Fatal("a link-local address no interface has is not the node")
	}
}

// Labels are mailed: a command's arguments are not.
func TestLabelLeavesArgumentsOut(t *testing.T) {
	for in, want := range map[string]string{
		"mysqldump -u x -pSECRET db":              "mysqldump …",
		"mysql -p SECRET db":                      "mysql …",
		"curl https://u:SECRET@example.org/":      "curl …",
		"wget SECRET x":                           "wget …",
		"php -q /home/u/x.php --key=SECRET":       "php /home/u/x.php …",
		"/usr/bin/perl /home/u/run --pass SECRET": "/usr/bin/perl /home/u/run …",
		"python3 x.py":                            "python3 x.py",
		"spamd child":                             "spamd child",
		"./miner":                                 "./miner",
	} {
		if got := (procInfo{Cmdline: in}).label(); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The alert store keeps five lines: the cause must be among them.
func TestCauseSurvivesTheAlertStore(t *testing.T) {
	c := cause{openedBy: "x (1 of 1 checks)", requests: "1 - a.gr x1"}
	ls := c.lines(make([]DstCount, topDsts))
	if len(ls) != 5 || !strings.HasPrefix(ls[0], "opened by") || !strings.HasPrefix(ls[1], "visits") {
		t.Fatalf("%q", ls)
	}
}
