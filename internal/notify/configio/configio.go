package configio

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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

// Section is one section as the file holds it: Header is its header line and
// Raw every line under it, both as written. The writer changes only the lines
// of the settings that changed.
type Section struct {
	Name   string
	Header string
	Raw    []string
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
					doc.Sections[cur] = &Section{Name: cur, Header: raw}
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
		id := strings.TrimSpace(between(name, `channel "`, `"`))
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
		m := parseKV(s.Raw, resolve)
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
		m := parseKV(s.Raw, resolve)
		if v := strings.TrimSpace(m["key"]); v != "" {
			cfg.Dedupe.Key = v
		}
		if v := strings.TrimSpace(m["cooldown"]); v != "" {
			cfg.Dedupe.Cooldown = v
		}
	}
	for name, sec := range doc.Sections {
		if strings.HasPrefix(name, `channel "`) {
			id := strings.TrimSpace(between(name, `channel "`, `"`))
			if id == "" {
				continue
			}
			m := parseKV(sec.Raw, resolve)
			noteEnvTyped(doc, name, m, resolve, "enabled", "type", "starttls", "insecure_skip_verify")
			cfg.Channels = append(cfg.Channels, Channel{ID: id, Type: strings.TrimSpace(m["type"]), Enabled: parseBool(m["enabled"], true), To: splitCSV(m["to"]), From: strings.TrimSpace(m["from"]), Path: strings.TrimSpace(m["path"]), Host: strings.TrimSpace(m["host"]), User: strings.TrimSpace(m["user"]), Pass: strings.TrimSpace(m["pass"]), StartTLS: parseBool(m["starttls"], true), InsecureSkipVerify: parseBool(m["insecure_skip_verify"], false), WebhookURL: strings.TrimSpace(m["webhook_url"]), Mention: strings.TrimSpace(m["mention"]), Username: strings.TrimSpace(m["username"]), IconEmoji: strings.TrimSpace(m["icon_emoji"])})
		}
		if strings.HasPrefix(name, `detector "`) {
			id := strings.ToLower(strings.TrimSpace(between(name, `detector "`, `"`)))
			if id == "" {
				continue
			}
			m := parseKV(sec.Raw, resolve)
			noteEnvTyped(doc, name, m, resolve, "notify")
			cfg.Detectors = append(cfg.Detectors, DetectorOverride{Name: id, Notify: parseBool(m["notify"], true), Cooldown: strings.TrimSpace(m["cooldown"]), MinSeverity: LowerUnlessEnv(strings.TrimSpace(m["min_severity"])), Channels: splitCSV(m["channels"])})
		}
	}
	sort.Slice(cfg.Channels, func(i, j int) bool { return cfg.Channels[i].ID < cfg.Channels[j].ID })
	sort.Slice(cfg.Detectors, func(i, j int) bool { return cfg.Detectors[i].Name < cfg.Detectors[j].Name })
}

// field is one known setting of a section as a save wants it. want is its
// canonical text ("" = not set); kind says how a line's value compares with
// it: 's' text, 'b' switch, 'i' positive number, 'l' comma list, 'm' severity.
// def is what the reader takes when the file has no line for the key. omit
// marks a setting that does not apply (starttls on a channel that is not
// SMTP): its lines go and none is written.
type field struct {
	key, want, def string
	kind           byte
	omit           bool
}

func boolText(b bool) string { return strconv.FormatBool(b) }
func intText(n int) string {
	if n > 0 {
		return strconv.Itoa(n)
	}
	return ""
}
func listText(l []string) string { return strings.Join(splitCSV(strings.Join(l, ",")), ",") }

// canon is the canonical text of the value a line holds (v, decoded), the
// same form field.want is in.
func (f field) canon(v string) string {
	v = strings.TrimSpace(v)
	switch f.kind {
	case 'b':
		return boolText(parseBool(v, f.def == "true"))
	case 'i':
		return intText(atoiPos(v))
	case 'l':
		return listText([]string{v})
	case 'm':
		return LowerUnlessEnv(v)
	}
	return zv(v, f.def)
}

func notifierFields(n Notifier) []field {
	return []field{
		{key: "enabled", want: boolText(n.Enabled), def: "true", kind: 'b'},
		{key: "default_cooldown", want: strings.TrimSpace(n.DefaultCooldown), def: "5m", kind: 's'},
		{key: "jsonl_path", want: strings.TrimSpace(n.JSONLPath), def: defaultConfig().Notifier.JSONLPath, kind: 's'},
		{key: "hostname_override", want: strings.TrimSpace(n.HostnameOverride), kind: 's'},
		{key: "rate_limit_per_min", want: intText(n.RateLimitPerMin), kind: 'i'},
		{key: "subject_template", want: strings.TrimSpace(n.SubjectTemplate), kind: 's'},
		{key: "body_template", want: strings.TrimSpace(n.BodyTemplate), kind: 's'},
		{key: "max_entries", want: intText(n.MaxEntries), kind: 'i'},
		{key: "max_age", want: strings.TrimSpace(n.MaxAge), kind: 's'},
	}
}

func dedupeFields(d Dedupe) []field {
	def := defaultConfig().Dedupe
	return []field{
		{key: "key", want: strings.TrimSpace(d.Key), def: def.Key, kind: 's'},
		{key: "cooldown", want: strings.TrimSpace(d.Cooldown), def: def.Cooldown, kind: 's'},
	}
}

func channelFields(ch Channel) []field {
	smtp := strings.TrimSpace(ch.Type) == "smtp"
	return []field{
		{key: "enabled", want: boolText(ch.Enabled), def: "true", kind: 'b'},
		{key: "type", want: strings.TrimSpace(ch.Type), kind: 's'},
		{key: "to", want: listText(ch.To), kind: 'l'},
		{key: "from", want: strings.TrimSpace(ch.From), kind: 's'},
		{key: "path", want: strings.TrimSpace(ch.Path), kind: 's'},
		{key: "host", want: strings.TrimSpace(ch.Host), kind: 's'},
		{key: "user", want: strings.TrimSpace(ch.User), kind: 's'},
		{key: "pass", want: strings.TrimSpace(ch.Pass), kind: 's'},
		{key: "starttls", want: boolText(ch.StartTLS), def: "true", kind: 'b', omit: !smtp},
		{key: "insecure_skip_verify", want: boolText(ch.InsecureSkipVerify), def: "false", kind: 'b', omit: !smtp},
		{key: "webhook_url", want: strings.TrimSpace(ch.WebhookURL), kind: 's'},
		{key: "mention", want: strings.TrimSpace(ch.Mention), kind: 's'},
		{key: "username", want: strings.TrimSpace(ch.Username), kind: 's'},
		{key: "icon_emoji", want: strings.TrimSpace(ch.IconEmoji), kind: 's'},
	}
}

func detectorFields(d DetectorOverride) []field {
	return []field{
		{key: "notify", want: boolText(d.Notify), def: "true", kind: 'b'},
		{key: "cooldown", want: strings.TrimSpace(d.Cooldown), kind: 's'},
		{key: "min_severity", want: LowerUnlessEnv(strings.TrimSpace(d.MinSeverity)), kind: 'm'},
		{key: "channels", want: listText(d.Channels), kind: 'l'},
	}
}

// settingLine is a new `key = value` line.
func settingLine(key, want string) string {
	enc, _ := EncodeValue(want)
	return key + " = " + enc
}

// rewriteLine is raw with its value replaced: the indentation, the key as
// spelled and the comment at the end of the line stay.
func rewriteLine(raw, want string) string {
	eq := strings.Index(raw, "=")
	head := strings.TrimRight(raw[:eq], " \t") + " = "
	rest := raw[eq+1:]
	if i := commentStart(rest); i >= 0 {
		// The comment is kept only behind a spelling of the value that still
		// reads back as the value: after `pass = S3cr"et!` the quote is open,
		// and the comment was read as part of the password.
		comment := "  " + strings.TrimSpace(rest[i:])
		for _, enc := range []string{want, `"` + want + `"`, "'" + want + "'"} {
			if decodeValue(enc+comment, false) == want {
				return head + enc + comment
			}
		}
	}
	enc, _ := EncodeValue(want)
	return head + enc
}

// mergeLines is a section's lines with the settings of fields applied, and
// nothing else touched: a line whose value already reads as wanted stays as
// written (spelling, spacing, its comment), every comment, blank line and
// setting the editor does not know stays where it is. A changed setting is
// rewritten in place (its last line: the reader takes the last, the earlier
// ones go), a cleared one loses its lines, and a new one is added after the
// section's last setting, so never below the comment block that introduces
// the next section. A setting whose line is absent and whose wanted value is
// the reader's default for it is not added.
//
// Before this, a save wrote the known settings first and everything else
// after them: every comment moved below the settings it explained and the
// comment at the end of a known setting's line was dropped.
func mergeLines(raw []string, fields []field) []string {
	last := map[string]int{}
	lastSetting := -1
	for i, l := range raw {
		if k, _, ok := splitSetting(l); ok {
			last[k] = i
			lastSetting = i
		}
	}
	drop := map[string]bool{}
	replace := map[int]string{}
	var add []string
	for _, f := range fields {
		i, present := last[f.key]
		cur := ""
		if present {
			_, v, _ := splitSetting(raw[i])
			cur = decodeValue(v, false)
		}
		switch {
		case f.omit:
			drop[f.key] = present
		case f.canon(cur) == f.want:
			// reads as wanted: every line of it stays
		case f.want == "":
			drop[f.key] = present
		case present:
			drop[f.key] = true
			replace[i] = rewriteLine(raw[i], f.want)
		default:
			add = append(add, settingLine(f.key, f.want))
		}
	}
	out := make([]string, 0, len(raw)+len(add))
	flush := func() {
		out = append(out, add...)
		add = nil
	}
	if lastSetting < 0 {
		flush()
	}
	for i, l := range raw {
		if r, ok := replace[i]; ok {
			out = append(out, r)
		} else if k, _, ok := splitSetting(l); !ok || !drop[k] {
			out = append(out, l)
		}
		if i == lastSetting {
			flush()
		}
	}
	return out
}

// freshLines is a section the file does not have yet: every switch and every
// setting that has a value.
func freshLines(fields []field) []string {
	var out []string
	for _, f := range fields {
		if f.omit || (f.want == "" && f.kind != 'b') {
			continue
		}
		out = append(out, settingLine(f.key, f.want))
	}
	return out
}

// orphanTail is what stays of a removed section: the lines after the first
// blank line that follows its last setting. That is where the comment block
// introducing the NEXT section sits (it is read as part of this one).
func orphanTail(raw []string) []string {
	lastSetting := -1
	for i, l := range raw {
		if _, _, ok := splitSetting(l); ok {
			lastSetting = i
		}
	}
	for i := lastSetting + 1; i < len(raw); i++ {
		if strings.TrimSpace(raw[i]) == "" {
			return raw[i:]
		}
	}
	return nil
}

// RenameSection gives a channel or detector section a new name, keeping its
// lines: without it a rename is a removed section plus a new one, and the
// comments and unknown settings of the old one are lost. A section that
// already has the new name is the one being replaced: it is removed. A no-op
// when there is no section of the old name.
func (d *Document) RenameSection(kind, oldKey, newKey string) {
	if d == nil || oldKey == newKey || !ValidSectionName(newKey) || newKey == "" {
		return
	}
	at, taken := -1, -1
	for i, ref := range d.Order {
		if ref.Kind != kind {
			continue
		}
		if ref.Key == newKey {
			taken = i
		}
		if ref.Key == oldKey {
			at = i
		}
	}
	if at < 0 {
		return
	}
	if taken >= 0 {
		d.Order[taken].Kind = "removed"
	}
	d.Order[at].Key = newKey
	if s := d.Sections[d.Order[at].Name]; s != nil {
		s.Header = "[" + kind + " \"" + newKey + "\"]"
	}
}

// reads reports whether a section's lines already hold every setting of
// fields as wanted.
func reads(raw []string, fields []field) bool {
	m := parseKV(raw, false)
	for _, f := range fields {
		if !f.omit && f.canon(m[f.key]) != f.want {
			return false
		}
	}
	return true
}

// inferRename finds the rename a whole-config save carries no word of (the
// Notifier page sends the config, not what was done to it): exactly one
// section of kind is gone, exactly one is new, and the gone one's lines read
// as the new one's settings. Anything less certain stays a removed section
// plus a new one.
func inferRename(doc *Document, kind string, wanted map[string][]field) {
	gone, held := "", map[string]bool{}
	for _, ref := range doc.Order {
		if ref.Kind != kind {
			continue
		}
		held[ref.Key] = true
		if _, ok := wanted[ref.Key]; !ok {
			if gone != "" {
				return
			}
			gone = ref.Key
		}
	}
	added := ""
	for id := range wanted {
		if !held[id] {
			if added != "" {
				return
			}
			added = id
		}
	}
	if gone == "" || added == "" {
		return
	}
	for _, ref := range doc.Order {
		if ref.Kind == kind && ref.Key == gone {
			if s := doc.Sections[ref.Name]; s != nil && reads(s.Raw, wanted[added]) {
				doc.RenameSection(kind, gone, added)
			}
			return
		}
	}
}

// SerializeDeterministic is the file to write for cfg. With cfg.Doc (the file
// as it was read) it is that file, line for line, with only the changed
// settings rewritten (mergeLines), removed sections gone and new ones added
// at the end: an unchanged config writes the file back as it was.
func SerializeDeterministic(cfg Config) string {
	doc := cfg.Doc
	if doc == nil {
		doc = &Document{Sections: map[string]*Section{}}
	}
	byChan := map[string]Channel{}
	for _, c := range cfg.Channels {
		if id := strings.TrimSpace(c.ID); id != "" && ValidSectionName(id) {
			byChan[id] = c
		}
	}
	byDet := map[string]DetectorOverride{}
	for _, d := range cfg.Detectors {
		id := strings.ToLower(strings.TrimSpace(d.Name))
		if id != "" && ValidSectionName(id) {
			d.Name = id
			byDet[id] = d
		}
	}
	chFields := map[string][]field{}
	for id, c := range byChan {
		chFields[id] = channelFields(c)
	}
	inferRename(doc, "channel", chFields)
	detFields := map[string][]field{}
	for id, d := range byDet {
		detFields[id] = detectorFields(d)
	}
	inferRename(doc, "detector", detFields)
	out := append([]string{}, doc.Preamble...)
	rendered := map[string]bool{}
	for _, ref := range doc.Order {
		s := doc.Sections[ref.Name]
		if s == nil {
			continue
		}
		var fields []field
		switch ref.Kind {
		case "notifier":
			fields = notifierFields(cfg.Notifier)
		case "dedupe":
			fields = dedupeFields(cfg.Dedupe)
		case "channel":
			ch, ok := byChan[ref.Key]
			if !ok {
				out = append(out, orphanTail(s.Raw)...)
				continue
			}
			fields = channelFields(ch)
		case "detector":
			d, ok := byDet[ref.Key]
			if !ok {
				out = append(out, orphanTail(s.Raw)...)
				continue
			}
			fields = detectorFields(d)
		case "removed":
			out = append(out, orphanTail(s.Raw)...)
			continue
		default:
			out = append(append(out, s.Header), s.Raw...)
			continue
		}
		rendered[ref.Kind+":"+ref.Key] = true
		out = append(append(out, s.Header), mergeLines(s.Raw, fields)...)
	}
	fresh := func(id, header string, fields []field) {
		if rendered[id] {
			return
		}
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}
		out = append(append(out, header), freshLines(fields)...)
	}
	if len(doc.Order) == 0 && len(doc.Preamble) == 0 {
		fresh("notifier:notifier", "[notifier]", notifierFields(cfg.Notifier))
		fresh("dedupe:dedupe", "[dedupe]", dedupeFields(cfg.Dedupe))
	} else {
		// A file that has no [notifier] or [dedupe] gets one only for a
		// setting that differs from what the reader takes without it (the
		// notifier is off without its section).
		nf := notifierFields(cfg.Notifier)
		nf[0].def = "false"
		missing := func(id, header string, fields []field) {
			if lines := mergeLines(nil, fields); !rendered[id] && len(lines) > 0 {
				if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
					out = append(out, "")
				}
				out = append(append(out, header), lines...)
			}
		}
		missing("notifier:notifier", "[notifier]", nf)
		missing("dedupe:dedupe", "[dedupe]", dedupeFields(cfg.Dedupe))
	}
	chIDs := make([]string, 0, len(byChan))
	for k := range byChan {
		chIDs = append(chIDs, k)
	}
	sort.Strings(chIDs)
	for _, id := range chIDs {
		// Not %q: Go quoting writes a backslash as two, and the id then grew
		// one with every save.
		fresh("channel:"+id, "[channel \""+id+"\"]", channelFields(byChan[id]))
	}
	dIDs := make([]string, 0, len(byDet))
	for k := range byDet {
		dIDs = append(dIDs, k)
	}
	sort.Strings(dIDs)
	for _, id := range dIDs {
		fresh("detector:"+id, "[detector \""+id+"\"]", detectorFields(byDet[id]))
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n") + "\n"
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

// parseKV reads a section's settings: the last line of a key wins.
func parseKV(lines []string, resolve bool) map[string]string {
	m := map[string]string{}
	for _, raw := range lines {
		if k, v, ok := splitSetting(raw); ok {
			m[k] = decodeValue(v, resolve)
		}
	}
	return m
}

// splitSetting splits a `key = value` line: ok is false for a blank line, a
// comment and a line without `=`. The value is the raw text after the `=`.
func splitSetting(raw string) (key, value string, ok bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return "", "", false
	}
	i := strings.Index(line, "=")
	if i <= 0 {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(line[:i])), line[i+1:], true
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
	if i := commentStart(s); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// commentStart is the byte index where the comment of a value begins (a `#`
// or `;` outside quotes, at the start or after white space), -1 without one.
func commentStart(s string) int {
	quote := rune(0)
	prev := rune(' ')
	for i, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case (r == ';' || r == '#') && unicode.IsSpace(prev):
			return i
		}
		prev = r
	}
	return -1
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
