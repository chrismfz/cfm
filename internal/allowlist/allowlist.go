package allowlist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	defaultResolverTimeout = 2 * time.Second
	hostLabelPattern       = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

type Kind string

const (
	KindIP       Kind = "ip"
	KindCIDR     Kind = "cidr"
	KindHostname Kind = "hostname"
)

type Entry struct {
	Kind  Kind
	Token string
	IP    net.IP
	CIDR  string
	TTL   *time.Duration
	Until *time.Time
	// BadOption is a "key=value" after the token that is not a valid ttl= or
	// until= ("" for none): the entry then reads as if it had no end.
	BadOption string
	FilePath  string
	Line      int
}

type Meta struct {
	FilePath   string
	Line       int
	Token      string
	Kind       Kind
	ResolvedIP []string
	Note       string
}

type ReadOptions struct {
	ResolveHostnames bool
	ResolverTimeout  time.Duration
	LookupHost       func(ctx context.Context, host string) ([]net.IP, error)
}

type SnapshotSource struct {
	Path             string
	ResolveHostnames bool
}

type SnapshotOptions struct {
	Sources         []SnapshotSource
	ExtraTokens     []string
	ResolverTimeout time.Duration
	LookupHost      func(ctx context.Context, host string) ([]net.IP, error)
}

type Snapshot struct {
	ExactIPs map[string]struct{}
	CIDRNets []*net.IPNet
	Metadata []Meta
}

func ReadEntriesFromFile(ctx context.Context, path string, opts ReadOptions) ([]Entry, []Meta, error) {
	path = filepath.Clean(path)
	b, err := os.ReadFile(path) // #nosec G304 - caller provides config path
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return parseEntries(ctx, string(b), path, opts)
}

// BuildSnapshot reads the sources and tokens into one set of addresses and
// networks. An entry that is Over is left out of it (Metadata still lists its
// line).
func BuildSnapshot(ctx context.Context, opts SnapshotOptions) (Snapshot, error) {
	s := Snapshot{ExactIPs: map[string]struct{}{}}
	lookup := opts.LookupHost
	if lookup == nil {
		lookup = defaultLookupHost
	}
	ropts := ReadOptions{ResolverTimeout: opts.ResolverTimeout, LookupHost: lookup}

	for _, src := range opts.Sources {
		ropts.ResolveHostnames = src.ResolveHostnames
		entries, meta, err := ReadEntriesFromFile(ctx, src.Path, ropts)
		if err != nil {
			return Snapshot{}, err
		}
		s.Metadata = append(s.Metadata, meta...)
		addEntriesToSnapshot(&s, entries, time.Now())
	}

	for _, tok := range opts.ExtraTokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		entries, meta, err := parseEntries(ctx, tok, "<inline>", ReadOptions{
			ResolveHostnames: true,
			ResolverTimeout:  opts.ResolverTimeout,
			LookupHost:       lookup,
		})
		if err != nil {
			return Snapshot{}, err
		}
		s.Metadata = append(s.Metadata, meta...)
		addEntriesToSnapshot(&s, entries, time.Now())
	}

	sort.Slice(s.CIDRNets, func(i, j int) bool {
		return s.CIDRNets[i].String() < s.CIDRNets[j].String()
	})

	return s, nil
}

func parseEntries(ctx context.Context, content, filePath string, opts ReadOptions) ([]Entry, []Meta, error) {
	lookup := opts.LookupHost
	if lookup == nil {
		lookup = defaultLookupHost
	}
	resolveTimeout := opts.ResolverTimeout
	if resolveTimeout <= 0 {
		resolveTimeout = defaultResolverTimeout
	}

	var out []Entry
	var meta []Meta
	sc := bufio.NewScanner(strings.NewReader(content))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		head := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		fields := strings.Fields(head)
		if len(fields) == 0 {
			continue
		}

		token := strings.TrimSpace(fields[0])
		ttl, until := parseTTLUntil(fields[1:])
		bad := badOption(fields[1:])

		if strings.ContainsRune(token, '/') {
			if _, nw, err := net.ParseCIDR(token); err == nil {
				nw.IP = nw.IP.Mask(nw.Mask)
				out = append(out, Entry{Kind: KindCIDR, Token: token, CIDR: nw.String(), TTL: ttl, Until: until, BadOption: bad, FilePath: filePath, Line: lineNo})
				meta = append(meta, Meta{FilePath: filePath, Line: lineNo, Token: token, Kind: KindCIDR})
			}
			continue
		}

		if ip := net.ParseIP(token); ip != nil {
			out = append(out, Entry{Kind: KindIP, Token: token, IP: ip, TTL: ttl, Until: until, BadOption: bad, FilePath: filePath, Line: lineNo})
			meta = append(meta, Meta{FilePath: filePath, Line: lineNo, Token: token, Kind: KindIP, ResolvedIP: []string{canonicalIP(ip)}})
			continue
		}

		if !opts.ResolveHostnames {
			continue
		}
		host, ok := normalizeAndValidateHostname(token)
		if !ok {
			meta = append(meta, Meta{FilePath: filePath, Line: lineNo, Token: token, Kind: KindHostname, Note: "ignored: invalid hostname"})
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		ips, err := lookup(lctx, host)
		cancel()
		if err != nil {
			meta = append(meta, Meta{FilePath: filePath, Line: lineNo, Token: host, Kind: KindHostname, Note: fmt.Sprintf("lookup failed: %v", err)})
			continue
		}
		var resolved []string
		for _, ip := range ips {
			if ip == nil {
				continue
			}
			out = append(out, Entry{Kind: KindHostname, Token: host, IP: ip, TTL: ttl, Until: until, BadOption: bad, FilePath: filePath, Line: lineNo})
			resolved = append(resolved, canonicalIP(ip))
		}
		meta = append(meta, Meta{FilePath: filePath, Line: lineNo, Token: host, Kind: KindHostname, ResolvedIP: dedupStrings(resolved)})
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return out, meta, nil
}

func addEntriesToSnapshot(s *Snapshot, entries []Entry, now time.Time) {
	for _, e := range entries {
		if e.Over(now) {
			continue
		}
		switch e.Kind {
		case KindCIDR:
			_, nw, err := net.ParseCIDR(e.CIDR)
			if err != nil {
				continue
			}
			s.CIDRNets = append(s.CIDRNets, nw)
		default:
			if e.IP == nil {
				continue
			}
			s.ExactIPs[canonicalIP(e.IP)] = struct{}{}
		}
	}
}

func parseTTLUntil(fields []string) (*time.Duration, *time.Time) {
	var ttl *time.Duration
	var until *time.Time
	for _, f := range fields {
		if strings.HasPrefix(f, "ttl=") {
			if d, err := time.ParseDuration(strings.TrimPrefix(f, "ttl=")); err == nil && d > 0 {
				ttl = &d
			}
			continue
		}
		if strings.HasPrefix(f, "until=") {
			if t, err := time.Parse(time.RFC3339, strings.TrimPrefix(f, "until=")); err == nil {
				until = &t
			}
		}
	}
	return ttl, until
}

// badOption returns the first key=value field parseTTLUntil takes nothing from.
func badOption(fields []string) string {
	for _, f := range fields {
		if !strings.Contains(f, "=") {
			continue
		}
		if ttl, until := parseTTLUntil([]string{f}); ttl == nil && until == nil {
			return f
		}
	}
	return ""
}

// Over reports whether the entry's until= has passed: the entry is no longer
// in force, and every reader of a list skips it. A ttl= entry is never over:
// its time runs from when it is applied, not from when it was written.
func (e Entry) Over(now time.Time) bool {
	return e.Until != nil && !now.Before(*e.Until)
}

// FieldsOver is Entry.Over for a reader that splits the lines itself: fields
// is what follows the address, comment cut.
func FieldsOver(fields []string, now time.Time) bool {
	_, until := parseTTLUntil(fields)
	return Entry{Until: until}.Over(now)
}

// minEntryTTL is the shortest time an entry is applied for. The backends drop
// what is under their unit (a second for nft, a millisecond for netlink), and
// a timeout of 0 is a permanent element.
const minEntryTTL = time.Second

// DurationFromEntryNow is how long to apply the entry for, from now. nil means
// permanent, and only an entry with neither until= nor ttl= gets it. The
// caller skips an entry that is Over first; one that slips through gets
// minEntryTTL, never a permanent element.
func DurationFromEntryNow(e Entry, now time.Time) *time.Duration {
	var d time.Duration
	switch {
	case e.Until != nil:
		d = e.Until.Sub(now)
	case e.TTL != nil:
		d = *e.TTL
	default:
		return nil
	}
	d = max(d, minEntryTTL)
	return &d
}

func normalizeAndValidateHostname(host string) (string, bool) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /:@") {
		return "", false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		if !hostLabelPattern.MatchString(label) {
			return "", false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
	}
	return strings.ToLower(host), true
}

func defaultLookupHost(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("lookup timeout for %q", host)
		}
		return nil, err
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.IP)
	}
	return out, nil
}

func canonicalIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func dedupStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
