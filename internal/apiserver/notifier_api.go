package apiserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"cfm/internal/alerts"
	"cfm/internal/notify"
	"cfm/internal/notify/configio"
)

func RegisterNotifierEndpoints(m *http.ServeMux, cfgDir string) {
	if m == nil {
		return
	}

	m.Handle("/api/v1/notifier/config", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierConfig(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/reload", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierReload(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/test", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierTest(w, r)
	})))
	m.Handle("/api/v1/notifier/metrics", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierMetrics(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/status", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierStatus(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/history", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierHistory(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/history/truncate", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierHistoryTruncate(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/validate", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierValidate(w, r)
	})))
	m.Handle("/api/v1/notifier/preview", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierPreview(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/backups", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierBackups(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/backups/diff", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierBackupDiff(w, r, cfgDir)
	})))
	m.Handle("/api/v1/notifier/backups/restore", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNotifierBackupRestore(w, r, cfgDir)
	})))
}

func handleNotifierConfig(w http.ResponseWriter, r *http.Request, cfgDir string) {
	switch r.Method {
	case http.MethodGet:
		cfg, path, err := notify.LoadAdminConfig(cfgDir)
		if err != nil {
			writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeNotifierJSON(w, http.StatusOK, map[string]any{"config": cfg, "path": path})
	case http.MethodPut:
		var req struct {
			Config            *notify.AdminConfig            `json:"config"`
			Enabled           *bool                          `json:"enabled,omitempty"`
			Notifier          *notify.AdminNotifierConfig    `json:"notifier,omitempty"`
			Dedupe            *notify.AdminDedupeConfig      `json:"dedupe,omitempty"`
			ChannelMutations  []notify.AdminChannelMutation  `json:"channel_mutations,omitempty"`
			DetectorMutations []notify.AdminDetectorMutation `json:"detector_mutations,omitempty"`
			DeleteChannels    []string                       `json:"delete_channels,omitempty"`
			DeleteDetectors   []string                       `json:"delete_detectors,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
		if len(req.ChannelMutations) > 0 || len(req.DetectorMutations) > 0 || len(req.DeleteChannels) > 0 || len(req.DeleteDetectors) > 0 || req.Notifier != nil || req.Dedupe != nil || req.Enabled != nil {
			if err := validateNotifierMutations(req.ChannelMutations, req.DetectorMutations); err != nil {
				writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			path, backupID, err := notify.SaveAdminConfigMutationsWithBackup(cfgDir, notify.AdminMutations{
				NotifierEnabled:     req.Enabled,
				Notifier:            req.Notifier,
				Dedupe:              req.Dedupe,
				Channels:            req.ChannelMutations,
				Detectors:           req.DetectorMutations,
				DeleteChannelIDs:    req.DeleteChannels,
				DeleteDetectorNames: req.DeleteDetectors,
			})
			if err != nil {
				writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "backup_id": backupID})
			return
		}
		// A body with neither a mutation nor a config is refused: read as an
		// empty config, it replaced notify.conf with one that has no channel.
		if req.Config == nil || reflect.DeepEqual(*req.Config, notify.AdminConfig{}) {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "config is required"})
			return
		}
		if err := validateNotifierConfig(*req.Config); err != nil {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		// The same checks /notifier/validate runs. The page's pre-save call to
		// it validated an EMPTY config for a long time (it posted the draft
		// under a key the handler does not read), so the save is checked here
		// whatever the page sent first: a cooldown the notifier cannot parse is
		// dropped for its default without a word.
		if errs := validateNotifierDraft(*req.Config); len(errs) > 0 {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "validation failed: " + errs[0].Path + ": " + errs[0].Message, "errors": errs})
			return
		}
		path, backupID, err := notify.SaveAdminConfigWithBackup(cfgDir, *req.Config)
		if err != nil {
			writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "backup_id": backupID})
	default:
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func validateNotifierMutations(chMut []notify.AdminChannelMutation, detMut []notify.AdminDetectorMutation) error {
	for _, m := range chMut {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			return errors.New("channel mutation id is required")
		}
		// The name is written as a `[channel "<id>"]` header.
		if !configio.ValidSectionName(id) || (m.NewID != nil && !configio.ValidSectionName(*m.NewID)) {
			return errors.New(`a channel name cannot hold ", ] or a line break`)
		}
		if m.Delete {
			continue
		}
		if m.Type != nil {
			typ := strings.TrimSpace(*m.Type)
			switch typ {
			case "sendmail", "smtp", "slack", "slack_webhook":
			default:
				return errors.New("unsupported channel type: " + typ)
			}
		}
	}
	for _, m := range detMut {
		if strings.TrimSpace(m.Name) == "" {
			return errors.New("detector mutation name is required")
		}
		if !configio.ValidSectionName(m.Name) || (m.NewName != nil && !configio.ValidSectionName(*m.NewName)) {
			return errors.New(`a detector name cannot hold ", ] or a line break`)
		}
	}
	return nil
}

func handleNotifierReload(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if err := notify.Reload(cfgDir); err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func handleNotifierTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Channel  string         `json:"channel"`
		Channels []string       `json:"channels"`
		Payload  map[string]any `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}

	channels := req.Channels
	if channel := strings.TrimSpace(req.Channel); channel != "" {
		channels = append(channels, channel)
	}
	if len(channels) == 0 {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "channel is required"})
		return
	}
	ev := notify.BuildSyntheticTestEventFromPayload(req.Payload)
	results, err := notify.SendSyntheticTest(ev, channels)
	if err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{
		"results": results,
	})
}

func handleNotifierStatus(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	runtime := notify.RuntimeStatus()
	// Resolved: the retention shown is the one the notifier runs with.
	adminCfg, _, err := notify.LoadResolvedConfig(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	path := notify.ResolvedJSONLPath(adminCfg)
	if path == "" {
		path = "/var/lib/cfm/notify.log.jsonl"
	}
	usage, err := notify.JSONLUsage(path)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{
		"loaded_at":         runtime.LoadedAt,
		"reloaded_at":       runtime.ReloadedAt,
		"config_path":       runtime.ConfigPath,
		"config_hash":       runtime.ConfigHash,
		"last_load_ok":      runtime.LastLoadOK,
		"last_load_error":   runtime.LastLoadError,
		"last_reload_error": runtime.LastReloadError,
		"retention": map[string]any{
			"max_entries": adminCfg.Notifier.MaxEntries,
			"max_age":     adminCfg.Notifier.MaxAge,
		},
		"usage": usage,
	})
}

func writeNotifierJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type notifierValidationError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

func handleNotifierValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Config    *notify.AdminConfig                   `json:"config,omitempty"`
		Notifier  notify.AdminNotifierConfig            `json:"notifier"`
		Dedupe    notify.AdminDedupeConfig              `json:"dedupe"`
		Channels  []notify.AdminChannelConfig           `json:"channels"`
		Detectors map[string]notify.AdminDetectorConfig `json:"detectors"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	cfg := notify.AdminConfig{
		Notifier:  req.Notifier,
		Dedupe:    req.Dedupe,
		Channels:  req.Channels,
		Detectors: req.Detectors,
	}
	if req.Config != nil {
		cfg = *req.Config
	}
	errs := validateNotifierDraft(cfg)
	writeNotifierJSON(w, http.StatusOK, map[string]any{
		"ok":     len(errs) == 0,
		"errors": errs,
	})
}

func validateNotifierDraft(c notify.AdminConfig) []notifierValidationError {
	errs := make([]notifierValidationError, 0)
	pushErr := func(path, message, code string) {
		errs = append(errs, notifierValidationError{Path: path, Message: message, Code: code})
	}

	validateDuration := func(path, raw string) {
		v := strings.TrimSpace(raw)
		// A ${ENV:VAR} reference is resolved when the notifier loads the
		// file: its value is not known here, and a live file may hold one.
		if v == "" || configio.HasEnvRef(v) {
			return
		}
		// 0 passes: the notifier reads it (no cooldown), and this check now
		// gates the save, so it must not refuse what a live file may hold.
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			pushErr(path, "invalid duration", "invalid_duration")
		}
	}

	// writable: a value notify.conf cannot hold is refused, not written. The
	// file is one `key = value` per line, so a template with a line break
	// (the page's template fields are multi-line) put its later lines into
	// the file as settings of their own: a body ending in "enabled = false"
	// switched the notifier off. A live file cannot hold such a value, so
	// this refuses nothing a node runs today.
	writable := func(path, value string) {
		if _, ok := configio.EncodeValue(value); !ok {
			if len(strings.TrimSpace(value)) > configio.MaxValueLen {
				pushErr(path, "is too long for notify.conf (16 KB at most)", "invalid_value")
			} else if strings.ContainsAny(value, "\r\n") {
				pushErr(path, "must be one line (notify.conf holds one value per line)", "invalid_value")
			} else {
				pushErr(path, "cannot be written to notify.conf as it is (its quotes do not read back)", "invalid_value")
			}
		}
	}
	writable("notifier.default_cooldown", c.Notifier.DefaultCooldown)
	writable("notifier.jsonl_path", c.Notifier.JSONLPath)
	writable("notifier.hostname_override", c.Notifier.HostnameOverride)
	writable("notifier.subject_template", c.Notifier.SubjectTemplate)
	writable("notifier.body_template", c.Notifier.BodyTemplate)
	writable("notifier.max_age", c.Notifier.MaxAge)
	writable("dedupe.key", c.Dedupe.Key)
	writable("dedupe.cooldown", c.Dedupe.Cooldown)
	if c.Notifier.RateLimitPerMin < 0 {
		pushErr("notifier.rate_limit_per_min", "must be a whole number, 0 or more", "invalid_range")
	}

	validateDuration("notifier.default_cooldown", c.Notifier.DefaultCooldown)
	validateDuration("dedupe.cooldown", c.Dedupe.Cooldown)
	if c.Notifier.MaxEntries < 0 {
		pushErr("notifier.max_entries", "must be a whole number, 0 or more", "invalid_range")
	}
	if v := strings.TrimSpace(c.Notifier.MaxAge); v != "" && !configio.HasEnvRef(v) {
		if _, err := parseNotifierRetentionAge(v); err != nil {
			pushErr("notifier.max_age", "invalid duration", "invalid_duration")
		}
	}

	channelSeen := map[string]int{}
	channelExists := map[string]struct{}{}
	for i, ch := range c.Channels {
		id := strings.TrimSpace(ch.ID)
		base := "channels[" + strconv.Itoa(i) + "]"
		if id == "" {
			pushErr(base+".id", "channel id is required", "required")
			continue
		}
		// The id is written as `[channel "<id>"]`: the header ends at the first
		// `]` and the id at the first `"`.
		if !configio.ValidSectionName(id) {
			pushErr(base+".id", `a channel name cannot hold " or ]`, "invalid_value")
		}
		for _, f := range []struct{ name, value string }{
			{"type", ch.Type}, {"from", ch.From}, {"path", ch.Path}, {"host", ch.Host}, {"user", ch.User}, {"pass", ch.Pass},
			{"webhook_url", ch.WebhookURL}, {"mention", ch.Mention}, {"username", ch.Username}, {"icon_emoji", ch.IconEmoji},
		} {
			writable(base+"."+f.name, f.value)
		}
		toBad := false
		for _, to := range ch.To {
			// `to` is written as one comma-separated line.
			if _, ok := configio.EncodeValue(to); !ok || strings.Contains(to, ",") {
				toBad = true
			}
		}
		// The line as a whole must read back too (a quote opened in one
		// address and closed in the next).
		if _, ok := configio.EncodeValue(strings.Join(ch.To, ",")); !ok || toBad {
			pushErr(base+".to", "an address cannot hold a comma, a line break or unbalanced quotes", "invalid_value")
		}
		idKey := strings.ToLower(id)
		if prev, ok := channelSeen[idKey]; ok {
			pushErr(base+".id", "duplicate channel id (already used at channels["+strconv.Itoa(prev)+"].id)", "duplicate")
		} else {
			channelSeen[idKey] = i
		}
		channelExists[idKey] = struct{}{}

		typ := strings.ToLower(strings.TrimSpace(ch.Type))
		// These checks gate the save, so they ask only for what the notifier
		// itself needs: a disabled channel is skipped by it (a half-filled one
		// is a draft, not an error), and a sendmail channel without a path
		// runs /usr/sbin/sendmail.
		need := func(field, value string) {
			if ch.Enabled && strings.TrimSpace(value) == "" {
				pushErr(base+"."+field, typ+" "+field+" is required", "required")
			}
		}
		switch typ {
		case "sendmail":
		case "smtp":
			need("host", ch.Host)
			need("from", ch.From)
			if ch.Enabled && len(ch.To) == 0 {
				pushErr(base+".to", "smtp to is required", "required")
			}
		case "slack", "slack_webhook":
			need("webhook_url", ch.WebhookURL)
		default:
			// A ${ENV:…} type is refused by the save itself, with its reason.
			if !configio.HasEnvRef(typ) {
				pushErr(base+".type", "unsupported channel type", "unsupported_type")
			}
		}
	}

	for detectorName, d := range c.Detectors {
		if _, ok := configio.EncodeValue(strings.Join(d.Channels, ",")); !ok {
			pushErr("detectors['"+detectorName+"'].channels", "the channel list cannot be written to notify.conf as it is", "invalid_value")
		}
		detPath := "detectors['" + detectorName + "']"
		if !configio.ValidSectionName(detectorName) {
			pushErr(detPath+".name", `a route's name cannot hold " or ]`, "invalid_value")
		}
		writable(detPath+".cooldown", d.Cooldown)
		writable(detPath+".min_severity", d.MinSeverity)
		validateDuration(detPath+".cooldown", d.Cooldown)
		// The notifier ranks min_severity with alerts.SeverityRank and reads
		// a word it does not know as info (no filter at all): refuse exactly
		// those, not a second list of words (it lacked "crit" and "notice").
		if ms := strings.TrimSpace(d.MinSeverity); ms != "" && !configio.HasEnvRef(ms) && alerts.SeverityRank(ms) == 0 {
			pushErr(detPath+".min_severity", "unsupported min_severity (use info, warning or critical)", "invalid_min_severity")
		}
		for i, chID := range d.Channels {
			// `channels` is one comma-separated line: a name with a comma in
			// it reads back as two channels.
			if _, ok := configio.EncodeValue(chID); !ok || strings.Contains(chID, ",") {
				pushErr(detPath+".channels["+strconv.Itoa(i)+"]", "a channel reference cannot hold a comma or a line break", "invalid_value")
				continue
			}
			if configio.HasEnvRef(chID) {
				continue
			}
			if _, ok := channelExists[strings.ToLower(strings.TrimSpace(chID))]; !ok {
				pushErr(detPath+".channels["+strconv.Itoa(i)+"]", "channel reference does not exist", "unknown_channel")
			}
		}
	}

	return errs
}

func validateNotifierConfig(c notify.AdminConfig) error {
	seen := map[string]struct{}{}
	for _, ch := range c.Channels {
		id := strings.TrimSpace(ch.ID)
		if id == "" {
			return errors.New("channel id is required")
		}
		if _, ok := seen[id]; ok {
			return errors.New("duplicate channel id: " + id)
		}
		seen[id] = struct{}{}
		typ := strings.TrimSpace(ch.Type)
		switch typ {
		case "sendmail", "smtp", "slack", "slack_webhook":
		default:
			return errors.New("unsupported channel type: " + typ)
		}
	}
	return nil
}

func parseNotifierRetentionAge(raw string) (time.Duration, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d, nil
	}
	if strings.HasSuffix(v, "d") {
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(v, "d")))
		if err != nil || n <= 0 {
			return 0, errors.New("invalid max_age")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return 0, errors.New("invalid max_age")
}

func handleNotifierPreview(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Config notify.AdminConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	currentCfg, _, err := notify.LoadAdminConfig(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	currentText, err := notify.RenderAdminConfig(cfgDir, currentCfg)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	draftText, err := notify.RenderAdminConfig(cfgDir, req.Config)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{
		"diff": unifiedTextDiff("notify.conf", currentText, draftText),
	})
}

func unifiedTextDiff(fileName, before, after string) string {
	if before == after {
		return "--- " + fileName + "\n+++ " + fileName + "\n@@ -1,0 +1,0 @@\n"
	}
	a := strings.Split(strings.TrimSuffix(before, "\n"), "\n")
	b := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var out strings.Builder
	out.WriteString("--- " + fileName + "\n")
	out.WriteString("+++ " + fileName + "\n")
	out.WriteString("@@ -1," + strconv.Itoa(len(a)) + " +1," + strconv.Itoa(len(b)) + " @@\n")
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			out.WriteString(" " + a[i] + "\n")
			i++
			j++
			continue
		}
		if dp[i+1][j] >= dp[i][j+1] {
			out.WriteString("-" + a[i] + "\n")
			i++
		} else {
			out.WriteString("+" + b[j] + "\n")
			j++
		}
	}
	for i < len(a) {
		out.WriteString("-" + a[i] + "\n")
		i++
	}
	for j < len(b) {
		out.WriteString("+" + b[j] + "\n")
		j++
	}
	return out.String()
}

func handleNotifierBackups(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	backups, err := notify.ListAdminConfigBackups(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"backups": backups})
}

func handleNotifierBackupDiff(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "backup id is required"})
		return
	}
	backupText, err := notify.ReadAdminConfigBackup(cfgDir, id)
	if err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	currentCfg, _, err := notify.LoadAdminConfig(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	currentText, err := notify.RenderAdminConfig(cfgDir, currentCfg)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{
		"id":   id,
		"diff": unifiedTextDiff("notify.conf", backupText, currentText),
	})
}

func handleNotifierBackupRestore(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	path, restoreBackupID, err := notify.RestoreAdminConfigBackup(cfgDir, req.ID)
	if err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := notify.Reload(cfgDir); err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"path":              path,
		"restored_id":       strings.TrimSpace(req.ID),
		"backup_id":         restoreBackupID,
		"reloaded_notifier": true,
	})
}
