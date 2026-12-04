package configio

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
)

type Notifier struct {
	Enabled                                      bool
	DefaultCooldown, JSONLPath, HostnameOverride string
	RateLimitPerMin                              int
	SubjectTemplate, BodyTemplate                string
	MaxEntries                                   int
	MaxAge                                       string
}
type Dedupe struct{ Key, Cooldown string }
type Channel struct {
	ID, Type                                 string
	Enabled                                  bool
	To                                       []string
	From, Path, Host, User, Pass             string
	StartTLS, InsecureSkipVerify             bool
	WebhookURL, Mention, Username, IconEmoji string
}
type DetectorOverride struct {
	Name                  string
	Notify                bool
	Cooldown, MinSeverity string
	Channels              []string
}
type Config struct {
	Notifier  Notifier
	Dedupe    Dedupe
	Channels  []Channel
	Detectors []DetectorOverride
	Doc       *Document
}
type Document struct {
	Preamble []string
	Order    []SectionRef
	Sections map[string]*Section
	// EnvTyped names the settings that are a switch, a number or a channel
	// type AND are written as a ${ENV:VAR} reference ("[channel \"smtp\"]
	// enabled"). The editor cannot hold such a value (it reads as off / 0),
	// so a save would write `enabled = false` over the reference: saves are
	// refused while the list is not empty (EnvTypedError).
	EnvTyped []string
}

// EnvTypedError is the reason a file cannot be saved from the editor, nil
// when it can.
func (d *Document) EnvTypedError() error {
	if d == nil || len(d.EnvTyped) == 0 {
		return nil
	}
	return fmt.Errorf("notify.conf sets %s from an ${ENV:…} reference, which this editor cannot keep: edit the file by hand", strings.Join(d.EnvTyped, ", "))
}

// SectionRef is one section in file order. Name is the header as the file
// spells it (a detector's Key is lower-cased, its header may not be).
type SectionRef struct{ Kind, Key, Name string }
type Section struct {
	Name   string
	Raw    []string
	Extras []string
}

func defaultConfig() Config {
	return Config{Notifier: Notifier{Enabled: false, DefaultCooldown: "5m", JSONLPath: "/var/lib/cfm/notify.log.jsonl"}, Dedupe: Dedupe{Key: "{{.Host}}|{{.Kind}}|{{.SrcIP}}|{{.Reason}}", Cooldown: "5m"}, Channels: []Channel{}, Detectors: []DetectorOverride{}, Doc: &Document{Sections: map[string]*Section{}}}
}

// ParseFile reads notify.conf to EDIT it: ${ENV:VAR} references stay as
// written, because what is read here is written back. Resolved, a save put
// the SMTP password of `pass = ${ENV:CFM_SMTP_PASS}` into the file in clear
// (and showed it on the Notifier page). A setting that is a switch or a
// number reads as off / 0 when it is such a reference.
func ParseFile(path string) (Config, error) { return parseFile(path, false) }

// ParseFileResolved reads notify.conf to RUN it: every ${ENV:VAR} reference
// is replaced by the variable's value. Never save what it returns.
func ParseFileResolved(path string) (Config, error) { return parseFile(path, true) }

func parseFile(path string, resolve bool) (Config, error) {
	// #nosec G304 -- path is controlled by cfm config location resolution.
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	return parse(f, resolve)
}

// Parse reads a config to edit it (see ParseFile).
func Parse(r io.Reader) (Config, error) { return parse(r, false) }

func parse(r io.Reader, resolve bool) (Config, error) {
	cfg := defaultConfig()
	doc := &Document{Sections: map[string]*Section{}}
	cfg.Doc = doc
	sc := bufio.NewScanner(r)
	cur := ""
	firstOf := map[string]string{}
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			if idx := strings.IndexRune(line, ']'); idx > 1 {
				cur = strings.TrimSpace(line[1:idx])
				k, key := classifySection(cur)
				// A second header for the same channel or detector
				// (`[detector "SSH"]` after `[detector "ssh"]`) continues
				// the first: as sections of their own, which one's settings
				// won was the order of a map, and the other's lines were
				// dropped by the next save.
				if first, ok := firstOf[k+"\x00"+key]; ok && (k == "channel" || k == "detector") {
					cur = first
					continue
				}
				if _, ok := doc.Sections[cur]; !ok {
					doc.Sections[cur] = &Section{Name: cur}
					doc.Order = append(doc.Order, SectionRef{Kind: k, Key: key, Name: cur})
					firstOf[k+"\x00"+key] = cur
				}
				continue
			}
		}
		if cur == "" {
			doc.Preamble = append(doc.Preamble, raw)
			continue
		}
		doc.Sections[cur].Raw = append(doc.Sections[cur].Raw, raw)
	}
	if err := sc.Err(); err != nil {
		return Config{}, err
	}
	parseKnown(doc, &cfg, resolve)
	return cfg, nil
}

func classifySection(name string) (kind, key string) {
	if name == "notifier" {
		return "notifier", "notifier"
	}
	if name == "dedupe" {
		return "dedupe", "dedupe"
	}
	if strings.HasPrefix(name, `channel "`) {
		id := between(name, `channel "`, `"`)
		if id != "" {
			return "channel", id
		}
	}
	if strings.HasPrefix(name, `detector "`) {
		id := strings.ToLower(strings.TrimSpace(between(name, `detector "`, `"`)))
		if id != "" {
			return "detector", id
		}
	}
	return "unknown", name
}

// noteEnvTyped records the typed settings of a section that are ${ENV:…}
// references (edit reads only: resolved, they are ordinary values).
func noteEnvTyped(doc *Document, section string, m map[string]string, resolve bool, keys ...string) {
	if resolve {
		return
	}
	for _, k := range keys {
		if strings.Contains(m[k], "${ENV:") {
			doc.EnvTyped = append(doc.EnvTyped, "["+section+"] "+k)
		}
	}
	sort.Strings(doc.EnvTyped)
}

func parseKnown(doc *Document, cfg *Config, resolve bool) {
	if s := doc.Sections["notifier"]; s != nil {
		m, e := parseKV(s.Raw, resolve)
		s.Extras = e
		noteEnvTyped(doc, "notifier", m, resolve, "enabled", "rate_limit_per_min", "max_entries")
		cfg.Notifier.Enabled = parseBool(m["enabled"], true)
		cfg.Notifier.DefaultCooldown = zv(m["default_cooldown"], cfg.Notifier.DefaultCooldown)
		if p := strings.TrimSpace(m["jsonl_path"]); p != "" {
			cfg.Notifier.JSONLPath = p
		}
		cfg.Notifier.HostnameOverride = strings.TrimSpace(m["hostname_override"])
		cfg.Notifier.RateLimitPerMin = atoiPos(m["rate_limit_per_min"])
		cfg.Notifier.SubjectTemplate = strings.TrimSpace(m["subject_template"])
		cfg.Notifier.BodyTemplate = strings.TrimSpace(m["body_template"])
		cfg.Notifier.MaxEntries = atoiPos(m["max_entries"])
		cfg.Notifier.MaxAge = strings.TrimSpace(m["max_age"])
	}
	if s := doc.Sections["dedupe"]; s != nil {
		m, e := parseKV(s.Raw, resolve)
		s.Extras = e
		if v := strings.TrimSpace(m["key"]); v != "" {
			cfg.Dedupe.Key = v
		}
		if v := strings.TrimSpace(m["cooldown"]); v != "" {
			cfg.Dedupe.Cooldown = v
		}
	}
	for name, sec := range doc.Sections {
		if strings.HasPrefix(name, `channel "`) {
			id := between(name, `channel "`, `"`)
			if id == "" {
				continue
			}
			m, e := parseKV(sec.Raw, resolve)
			sec.Extras = e
			noteEnvTyped(doc, name, m, resolve, "enabled", "type", "starttls", "insecure_skip_verify")
			cfg.Channels = append(cfg.Channels, Channel{ID: id, Type: strings.TrimSpace(m["type"]), Enabled: parseBool(m["enabled"], true), To: splitCSV(m["to"]), From: strings.TrimSpace(m["from"]), Path: strings.TrimSpace(m["path"]), Host: strings.TrimSpace(m["host"]), User: strings.TrimSpace(m["user"]), Pass: strings.TrimSpace(m["pass"]), StartTLS: parseBool(m["starttls"], true), InsecureSkipVerify: parseBool(m["insecure_skip_verify"], false), WebhookURL: strings.TrimSpace(m["webhook_url"]), Mention: strings.TrimSpace(m["mention"]), Username: strings.TrimSpace(m["username"]), IconEmoji: strings.TrimSpace(m["icon_emoji"])})
		}
		if strings.HasPrefix(name, `detector "`) {
			id := strings.ToLower(strings.TrimSpace(between(name, `detector "`, `"`)))
			if id == "" {
				continue
			}
			m, e := parseKV(sec.Raw, resolve)
			sec.Extras = e
			noteEnvTyped(doc, name, m, resolve, "notify")
			cfg.Detectors = append(cfg.Detectors, DetectorOverride{Name: id, Notify: parseBool(m["notify"], true), Cooldown: strings.TrimSpace(m["cooldown"]), MinSeverity: LowerUnlessEnv(strings.TrimSpace(m["min_severity"])), Channels: splitCSV(m["channels"])})
		}
	}
	sort.Slice(cfg.Channels, func(i, j int) bool { return cfg.Channels[i].ID < cfg.Channels[j].ID })
	sort.Slice(cfg.Detectors, func(i, j int) bool { return cfg.Detectors[i].Name < cfg.Detectors[j].Name })
}

func SerializeDeterministic(cfg Config) string {
	doc := cfg.Doc
	if doc == nil {
		doc = &Document{Sections: map[string]*Section{}}
	}
	byChan := map[string]Channel{}
	for _, c := range cfg.Channels {
		if id := strings.TrimSpace(c.ID); id != "" {
			byChan[id] = c
		}
	}
	byDet := map[string]DetectorOverride{}
	for _, d := range cfg.Detectors {
		id := strings.ToLower(strings.TrimSpace(d.Name))
		if id != "" {
			d.Name = id
			byDet[id] = d
		}
	}
	var b strings.Builder
	for _, l := range doc.Preamble {
		b.WriteString(l + "\n")
	}
	if len(doc.Preamble) > 0 && strings.TrimSpace(doc.Preamble[len(doc.Preamble)-1]) != "" {
		b.WriteString("\n")
	}
	rendered := map[string]bool{}
	// emit writes one section, once: two headers that name the same channel
	// or detector (`[detector "A"]` and `[detector "a"]`) are one section to
	// the parser and were written twice.
	emit := func(kind, key, name string) {
		id := kind
		if kind == "channel" || kind == "detector" {
			id = kind + ":" + key
		}
		if rendered[id] {
			return
		}
		switch kind {
		case "notifier":
			b.WriteString("[notifier]\n")
			b.WriteString(fmt.Sprintf("enabled = %t\n", cfg.Notifier.Enabled))
			writeIf(&b, "default_cooldown", cfg.Notifier.DefaultCooldown)
			writeIf(&b, "jsonl_path", cfg.Notifier.JSONLPath)
			writeIf(&b, "hostname_override", cfg.Notifier.HostnameOverride)
			if cfg.Notifier.RateLimitPerMin > 0 {
				b.WriteString(fmt.Sprintf("rate_limit_per_min = %d\n", cfg.Notifier.RateLimitPerMin))
			}
			writeIf(&b, "subject_template", cfg.Notifier.SubjectTemplate)
			writeIf(&b, "body_template", cfg.Notifier.BodyTemplate)
			if cfg.Notifier.MaxEntries > 0 {
				b.WriteString(fmt.Sprintf("max_entries = %d\n", cfg.Notifier.MaxEntries))
			}
			writeIf(&b, "max_age", cfg.Notifier.MaxAge)
			appendExtras(&b, doc.Sections["notifier"])
			rendered["notifier"] = true
		case "dedupe":
			b.WriteString("[dedupe]\n")
			writeIf(&b, "key", cfg.Dedupe.Key)
			writeIf(&b, "cooldown", cfg.Dedupe.Cooldown)
			appendExtras(&b, doc.Sections["dedupe"])
			rendered["dedupe"] = true
		case "channel":
			ch, ok := byChan[key]
			if !ok {
				return
			}
			renderChannel(&b, ch)
			appendExtras(&b, doc.Sections[name])
			rendered["channel:"+key] = true
		case "detector":
			d, ok := byDet[key]
			if !ok {
				return
			}
			renderDetector(&b, d)
			appendExtras(&b, doc.Sections[name])
			rendered["detector:"+key] = true
		}
		b.WriteString("\n")
	}
	for _, ref := range doc.Order {
		if ref.Kind == "unknown" {
			if s := doc.Sections[ref.Key]; s != nil {
				b.WriteString("[" + s.Name + "]\n")
				raw := s.Raw
				for len(raw) > 0 && strings.TrimSpace(raw[len(raw)-1]) == "" {
					raw = raw[:len(raw)-1]
				}
				for _, l := range raw {
					b.WriteString(l + "\n")
				}
				b.WriteString("\n")
			}
			continue
		}
		emit(ref.Kind, ref.Key, ref.Name)
	}
	emit("notifier", "notifier", "notifier")
	emit("dedupe", "dedupe", "dedupe")
	chIDs := make([]string, 0, len(byChan))
	for k := range byChan {
		chIDs = append(chIDs, k)
	}
	sort.Strings(chIDs)
	for _, id := range chIDs {
		emit("channel", id, "")
	}
	dIDs := make([]string, 0, len(byDet))
	for k := range byDet {
		dIDs = append(dIDs, k)
	}
	sort.Strings(dIDs)
	for _, id := range dIDs {
		emit("detector", id, "")
	}
	return strings.TrimSpace(b.String()) + "\n"
}

func WriteFile(path string, payload []byte) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	// #nosec G304 -- lock path is derived from validated notify.conf path.
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer lf.Close()
	fd, err := fileFD(lf)
	if err != nil {
		return "", err
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return "", err
	}
	defer syscall.Flock(fd, syscall.LOCK_UN) //nolint:errcheck
	backupPath := ""
	if _, err := os.Stat(path); err == nil {
		stamp := strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000000"), ".", "")
		backupPath = fmt.Sprintf("%s.bak-%s", path, stamp)
		if err := copyFile(path, backupPath); err != nil {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return backupPath, nil
}

func fileFD(f *os.File) (int, error) {
	fd := f.Fd()
	if fd > math.MaxInt {
		return 0, fmt.Errorf("file descriptor overflow")
	}
	return int(fd), nil
}
func copyFile(src, dst string) error {
	// #nosec G304 -- source path is computed from existing target config path.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// #nosec G304 -- destination backup path is derived from target config path.
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
func parseKV(lines []string, resolve bool) (map[string]string, []string) {
	m := map[string]string{}
	extras := []string{}
	known := map[string]struct{}{"enabled": {}, "default_cooldown": {}, "jsonl_path": {}, "hostname_override": {}, "rate_limit_per_min": {}, "subject_template": {}, "body_template": {}, "max_entries": {}, "max_age": {}, "key": {}, "cooldown": {}, "type": {}, "to": {}, "from": {}, "path": {}, "host": {}, "user": {}, "pass": {}, "starttls": {}, "insecure_skip_verify": {}, "webhook_url": {}, "mention": {}, "username": {}, "icon_emoji": {}, "notify": {}, "min_severity": {}, "channels": {}}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			extras = append(extras, raw)
			continue
		}
		i := strings.Index(line, "=")
		if i <= 0 {
			extras = append(extras, raw)
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:i]))
		m[k] = decodeValue(line[i+1:], resolve)
		if _, ok := known[k]; !ok {
			extras = append(extras, raw)
		}
	}
	return m, extras
}
func appendExtras(b *strings.Builder, s *Section) {
	if s == nil {
		return
	}
	// Without the blank lines that end the section: the writer puts one
	// after every section itself, and kept, they added a blank line per
	// section on every save.
	extras := s.Extras
	for len(extras) > 0 && strings.TrimSpace(extras[len(extras)-1]) == "" {
		extras = extras[:len(extras)-1]
	}
	for _, l := range extras {
		b.WriteString(l + "\n")
	}
}
func renderChannel(b *strings.Builder, ch Channel) {
	// A name that cannot stand in a header is not written: raw, a line break
	// in it would add sections and settings of its own to the file. The API
	// refuses such a name before it gets here.
	if !ValidSectionName(ch.ID) {
		return
	}
	// Not %q: Go quoting writes a backslash as two, and the id then grew one
	// with every save.
	b.WriteString("[channel \"" + strings.TrimSpace(ch.ID) + "\"]\n")
	b.WriteString(fmt.Sprintf("enabled = %t\n", ch.Enabled))
	writeIf(b, "type", ch.Type)
	writeIf(b, "to", strings.Join(ch.To, ","))
	writeIf(b, "from", ch.From)
	writeIf(b, "path", ch.Path)
	writeIf(b, "host", ch.Host)
	writeIf(b, "user", ch.User)
	writeIf(b, "pass", ch.Pass)
	if strings.TrimSpace(ch.Type) == "smtp" {
		b.WriteString(fmt.Sprintf("starttls = %t\n", ch.StartTLS))
		b.WriteString(fmt.Sprintf("insecure_skip_verify = %t\n", ch.InsecureSkipVerify))
	}
	writeIf(b, "webhook_url", ch.WebhookURL)
	writeIf(b, "mention", ch.Mention)
	writeIf(b, "username", ch.Username)
	writeIf(b, "icon_emoji", ch.IconEmoji)
}
func renderDetector(b *strings.Builder, d DetectorOverride) {
	id := strings.ToLower(strings.TrimSpace(d.Name))
	if id == "" || !ValidSectionName(id) {
		return
	}
	b.WriteString("[detector \"" + id + "\"]\n")
	b.WriteString(fmt.Sprintf("notify = %t\n", d.Notify))
	writeIf(b, "cooldown", d.Cooldown)
	writeIf(b, "min_severity", LowerUnlessEnv(d.MinSeverity))
	writeIf(b, "channels", strings.Join(d.Channels, ","))
}
func writeIf(b *strings.Builder, key, value string) {
	if v := strings.TrimSpace(value); v != "" {
		enc, _ := EncodeValue(v)
		b.WriteString(key + " = " + enc + "\n")
	}
}

// decodeValue is how the text after `key =` is read: an unquoted ` #` or ` ;`
// starts a comment, then one pair of surrounding quotes is dropped.
func decodeValue(raw string, resolve bool) string {
	v := stripInlineComments(strings.TrimSpace(raw))
	if resolve {
		v = expandEnvRef(v)
	}
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		v = v[1 : len(v)-1]
	}
	return strings.TrimSpace(v)
}

// EncodeValue is the text to write after `key =` so that the file reads back
// as value: as it is when that round-trips, in quotes when it holds ` #`,
// ` ;` or its own surrounding quotes (written bare, `[CFM] alert #1 on
// {{.Host}}` came back as `[CFM] alert`). ok is false when no spelling reads
// back the same (a line break, or quotes neither wrapping survives): the
// caller must refuse the value, the bare text is returned only as a last
// resort.
func EncodeValue(value string) (enc string, ok bool) {
	v := strings.TrimSpace(value)
	if len(v) > MaxValueLen {
		return v, false
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(v), false
	}
	for _, c := range []string{v, `"` + v + `"`, "'" + v + "'"} {
		if decodeValue(c, false) == v {
			return c, true
		}
	}
	return v, false
}

// LowerUnlessEnv lower-cases a value, but not one that holds an ${ENV:VAR}
// reference: the variable's name is case-sensitive.
func LowerUnlessEnv(s string) string {
	if strings.Contains(s, "${ENV:") {
		return s
	}
	return strings.ToLower(s)
}

// HasEnvRef reports whether a value holds an ${ENV:VAR} reference, whose
// meaning is known only when the notifier loads the file.
func HasEnvRef(s string) bool { return strings.Contains(s, "${ENV:") }

// MaxValueLen is the longest value a save may write: the reader takes a line
// of at most 64 KB, and a longer one made the whole file unreadable.
const MaxValueLen = 16 << 10

// ExpandEnv resolves the ${ENV:VAR} references of a value, as the notifier
// does when it loads the file.
func ExpandEnv(s string) string { return expandEnvRef(s) }

// ValidSectionName reports whether a channel id or detector name can stand
// in a `[channel "…"]` header: the header ends at the first `]` and the name
// at the first `"`, and a header is one line.
func ValidSectionName(name string) bool {
	return !strings.ContainsAny(name, "\"]\r\n\x00")
}
func parseBool(s string, d bool) bool {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" {
		return d
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}
func zv(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return strings.TrimSpace(s)
}
func atoiPos(s string) int {
	s = strings.TrimSpace(s)
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	if n > 0 {
		return n
	}
	return 0
}
func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	p := strings.Split(s, ",")
	out := make([]string, 0, len(p))
	for _, x := range p {
		if v := strings.TrimSpace(x); v != "" {
			out = append(out, v)
		}
	}
	return out
}
func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	i += len(a)
	j := strings.Index(s[i:], b)
	if j < 0 {
		return ""
	}
	return s[i : i+j]
}
func stripInlineComments(s string) string {
	in := []rune(s)
	var out []rune
	quote := rune(0)
	for i, r := range in {
		if quote == 0 && (r == '"' || r == '\'') {
			quote = r
			out = append(out, r)
			continue
		}
		if quote != 0 {
			out = append(out, r)
			if r == quote {
				quote = 0
			}
			continue
		}
		if (r == ';' || r == '#') && (i == 0 || unicode.IsSpace(in[i-1])) {
			break
		}
		out = append(out, r)
	}
	return strings.TrimSpace(string(out))
}
func expandEnvRef(s string) string {
	for {
		start := strings.Index(s, "${ENV:")
		if start < 0 {
			break
		}
		end := strings.Index(s[start:], "}")
		if end < 0 {
			break
		}
		end = start + end
		key := s[start+6 : end]
		s = s[:start] + os.Getenv(strings.TrimSpace(key)) + s[end+1:]
	}
	return s
}
