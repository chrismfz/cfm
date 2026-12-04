// notifier-model.js — the Notifier page's logic that needs no DOM: the config
// as the page holds it, what changed against the saved file, where a server
// validation error belongs, and the small formatters. Tested by
// notifier-model.test.js (make test-js).

export const TABS = ['overview', 'channels', 'routing', 'templates', 'test'];
export const CHANNEL_TYPES = ['sendmail', 'smtp', 'slack_webhook'];
export const SEVERITIES = ['info', 'warning', 'critical'];

// The fields a channel of each type shows. `list` is a list of addresses,
// `secret` a password field, `bool` a switch.
export const CHANNEL_FIELDS = {
  sendmail: [
    { key: 'to', label: 'To', list: true, hint: 'ops@example.com, noc@example.com' },
    { key: 'from', label: 'From', hint: 'cfm@example.com' },
    { key: 'path', label: 'sendmail path', hint: '/usr/sbin/sendmail' },
  ],
  smtp: [
    { key: 'host', label: 'Host', hint: 'smtp.example.com:587' },
    { key: 'from', label: 'From', hint: 'cfm@example.com' },
    { key: 'to', label: 'To', list: true, hint: 'ops@example.com' },
    { key: 'user', label: 'User' },
    { key: 'pass', label: 'Password', secret: true },
    { key: 'starttls', label: 'STARTTLS', bool: true },
    { key: 'insecure_skip_verify', label: 'Accept any TLS certificate', bool: true, hint: 'The server\'s certificate is not checked: for a test server only.' },
  ],
  slack_webhook: [
    { key: 'webhook_url', label: 'Webhook URL', hint: 'https://hooks.slack.com/services/…' },
    { key: 'mention', label: 'Mention', hint: '@ops' },
    { key: 'username', label: 'Username' },
    { key: 'icon_emoji', label: 'Icon emoji', hint: ':shield:' },
  ],
};
export function channelFields(type) {
  const t = String(type || '').trim().toLowerCase();
  return CHANNEL_FIELDS[t === 'slack' ? 'slack_webhook' : t] || [];
}

function clone(v) { return JSON.parse(JSON.stringify(v ?? null)); }
function clean(v) { return String(v ?? '').trim(); }

const lower = (v) => clean(v).toLowerCase();

// A route's key is whatever the operator typed, so the detectors map is only
// read and written as OWN properties: `constructor` is a legal key, and
// obj.__proto__ = … would set the prototype instead of adding a route.
export function hasRoute(cfg, key) { return Object.hasOwn(cfg.detectors, key); }
export function getRoute(cfg, key) { return hasRoute(cfg, key) ? cfg.detectors[key] : undefined; }
export function setRoute(cfg, key, route) {
  Object.defineProperty(cfg.detectors, key, { value: route, enumerable: true, writable: true, configurable: true });
}

// normalizeConfig: the config as the page edits it. Channels always carry an
// id and a `to` list; detectors are a map (an older daemon sent a list). A
// route's channel references take the channel's own spelling: the notifier
// matches them in any case, so `Mail` in a route IS the channel `mail`.
export function normalizeConfig(input) {
  const cfg = input && typeof input === 'object' ? clone(input) : {};
  cfg.notifier = cfg.notifier && typeof cfg.notifier === 'object' ? cfg.notifier : {};
  cfg.dedupe = cfg.dedupe && typeof cfg.dedupe === 'object' ? cfg.dedupe : {};
  cfg.channels = Array.isArray(cfg.channels) ? cfg.channels.filter((c) => c && typeof c === 'object').map((c) => ({
    ...c, id: clean(c.id || c.name), type: clean(c.type), enabled: c.enabled !== false, to: Array.isArray(c.to) ? c.to.map(clean).filter(Boolean) : [],
  })) : [];
  const spelled = new Map();
  for (const c of cfg.channels) if (c.id && !spelled.has(lower(c.id))) spelled.set(lower(c.id), c.id);
  let det = cfg.detectors;
  if (Array.isArray(det)) {
    const rows = det;
    det = {};
    for (const row of rows) {
      const key = clean(row?.key || row?.name);
      if (key) Object.defineProperty(det, key, { value: row, enumerable: true, writable: true, configurable: true });
    }
  }
  cfg.detectors = {};
  for (const [key, d] of Object.entries(det && typeof det === 'object' ? det : {})) {
    const channels = [];
    for (const raw of Array.isArray(d?.channels) ? d.channels : []) {
      const id = spelled.get(lower(raw)) || clean(raw);
      if (id && !channels.some((x) => lower(x) === lower(id))) channels.push(id);
    }
    setRoute(cfg, key, { notify: d?.notify !== false, channels, min_severity: clean(d?.min_severity), cooldown: clean(d?.cooldown) });
  }
  return cfg;
}

// parseList: addresses typed with commas, spaces or new lines between them.
export function parseList(text) {
  const out = [];
  for (const part of String(text ?? '').split(/[\s,;]+/)) {
    if (part && !out.includes(part)) out.push(part);
  }
  return out;
}

export function uniqueName(base, taken) {
  const have = new Set([...taken].map((t) => String(t).toLowerCase()));
  if (!have.has(base.toLowerCase())) return base;
  let i = 2;
  while (have.has(`${base}-${i}`.toLowerCase())) i += 1;
  return `${base}-${i}`;
}

// newChannel: off until it is filled in. On, a half-filled channel either
// fails the save (smtp, Slack) or is skipped without a word by the notifier
// (sendmail with nobody to send to). STARTTLS is on, as in a file that does
// not set it.
export function newChannel(type, taken) {
  const ch = { id: uniqueName(type === 'slack_webhook' ? 'slack' : type, taken), type, enabled: false, to: [] };
  if (type === 'smtp') ch.starttls = true;
  return ch;
}

const ALL_FIELD_KEYS = [...new Set(Object.values(CHANNEL_FIELDS).flat().map((f) => f.key))];

// retypeChannel: a channel's new type keeps only the fields that type has.
// The other type's stayed in the draft, unseen, and were written to the file
// (a Slack channel with an SMTP password).
export function retypeChannel(ch, type) {
  const keep = new Set(channelFields(type).map((f) => f.key));
  const was = ch.type;
  ch.type = type;
  for (const key of ALL_FIELD_KEYS) {
    if (keep.has(key)) continue;
    if (key === 'to') ch.to = []; else delete ch[key];
  }
  if (type === 'smtp' && was !== 'smtp' && ch.starttls === undefined) ch.starttls = true;
  return ch;
}

// channelRefs: per channel (by index), the name the routes use for it now.
// It trails the channel's id while a rename is typed; followRenames moves
// the routes over once the new name is free.
export function channelRefs(cfg) { return cfg.channels.map((c) => c.id); }

// followRenames: the routes follow a channel to its new name. A rename is
// held back while the new name is empty (half typed) or is what the routes
// call ANOTHER channel (moved then, the two channels' routes could no longer
// be told apart: typing "mail3" over "mail" passes through "mail2"), and
// taken up later, when the name is free. Returns whether a route changed.
export function followRenames(cfg, refs) {
  let changed = false;
  for (let again = true; again;) {
    again = false;
    cfg.channels.forEach((ch, i) => {
      const from = refs[i];
      const to = ch.id;
      if (!to || from === to) return;
      if (refs.some((r, j) => j !== i && (lower(r) === lower(to) || (from && lower(r) === lower(from))))) return;
      for (const d of Object.values(cfg.detectors)) {
        const at = d.channels.findIndex((x) => lower(x) === lower(from));
        if (!from || at < 0) continue;
        if (d.channels.some((x, k) => k !== at && lower(x) === lower(to))) d.channels.splice(at, 1); else d.channels[at] = to;
        changed = true;
      }
      refs[i] = to;
      again = true;
    });
  }
  return changed;
}

// removeChannel drops the channel and what the routes call it.
export function removeChannel(cfg, index, refs = channelRefs(cfg)) {
  // Not splice(-1): an index that is not there removes nothing.
  if (!Number.isInteger(index) || index < 0 || index >= cfg.channels.length) return;
  const [gone] = cfg.channels.splice(index, 1);
  const [ref] = refs.splice(index, 1);
  if (!gone || !ref || refs.some((r) => lower(r) === lower(ref))) return;
  for (const d of Object.values(cfg.detectors)) d.channels = d.channels.filter((id) => lower(id) !== lower(ref));
}

// renameRoute moves a route to a new key (lower case, as notify.conf keeps
// them). Returns '' when done, else why not.
export function renameRoute(cfg, from, to) {
  const next = lower(to);
  if (!next || next === from) return '';
  if (hasRoute(cfg, next)) return `There is already a route for ${next}.`;
  setRoute(cfg, next, getRoute(cfg, from));
  delete cfg.detectors[from];
  return '';
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// canon: a value as the file would hold it. An empty string, false, 0 and an
// empty list are how "not set" reaches the page or leaves a field, so they
// compare equal to an absent key (a field typed in and cleared again is not
// a change).
function canon(v) {
  if (Array.isArray(v)) return v.map(canon).filter((x) => x !== undefined);
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      const c = canon(v[k]);
      if (c !== undefined && !(Array.isArray(c) && !c.length)) out[k] = c;
    }
    return out;
  }
  if (typeof v === 'string') return v.trim() || undefined;
  if (v === false || v === 0 || v === null) return undefined;
  return v;
}
const same = (a, b) => JSON.stringify(canon(a) ?? null) === JSON.stringify(canon(b) ?? null);

// changeSummary: what differs between the saved config and the draft, counted
// the way an operator would: a channel, a route, the templates, a setting.
// Channels are matched by name, not by position (the file keeps them sorted,
// so a rename moved every channel after it), and a renamed one counts once.
export function changeSummary(saved, draft) {
  const a = normalizeConfig(saved);
  const b = normalizeConfig(draft);
  const left = [...b.channels];
  let channels = 0;
  let gone = 0;
  for (const ch of a.channels) {
    const at = left.findIndex((x) => lower(x.id) === lower(ch.id));
    if (at < 0) { gone += 1; continue; }
    if (!same(ch, left[at])) channels += 1;
    left.splice(at, 1);
  }
  channels += Math.max(gone, left.length);
  let routes = 0;
  for (const k of new Set([...Object.keys(a.detectors), ...Object.keys(b.detectors)])) {
    if (!same(getRoute(a, k), getRoute(b, k)) || hasRoute(a, k) !== hasRoute(b, k)) routes += 1;
  }
  const tplKeys = ['subject_template', 'body_template', 'default_cooldown'];
  let templates = 0;
  for (const k of tplKeys) if (clean(a.notifier[k]) !== clean(b.notifier[k])) templates += 1;
  for (const k of ['key', 'cooldown']) if (clean(a.dedupe[k]) !== clean(b.dedupe[k])) templates += 1;
  let settings = 0;
  for (const k of new Set([...Object.keys(a.notifier), ...Object.keys(b.notifier)])) {
    if (!tplKeys.includes(k) && !same(a.notifier[k], b.notifier[k])) settings += 1;
  }
  const parts = [];
  if (channels) parts.push(plural(channels, 'channel'));
  if (routes) parts.push(plural(routes, 'route'));
  if (templates) parts.push('templates & dedupe');
  if (settings) parts.push(plural(settings, 'setting'));
  const count = channels + routes + templates + settings;
  return { count, parts, text: plural(count, 'unsaved change') };
}

// The settings the "Templates & settings" tab has a field for.
const SETTING_PATHS = [
  'notifier.subject_template', 'notifier.body_template', 'notifier.default_cooldown', 'notifier.hostname_override',
  'notifier.rate_limit_per_min', 'notifier.max_entries', 'notifier.max_age', 'dedupe.key', 'dedupe.cooldown',
];

// errorTarget: where a validation error of the server belongs on the page.
// `path` is the field's key on the page (a route's channel list is one field,
// so its index is dropped); `tab` is the tab that field is on, '' when the
// page has no field for it.
export function errorTarget(path) {
  const p = clean(path);
  let m = /^channels\[(\d+)\]\.([a-z_]+)$/.exec(p);
  if (m) return { tab: 'channels', path: p, index: Number(m[1]), field: m[2] };
  m = /^detectors\['(.*)'\]\.(name|cooldown|min_severity|channels)(?:\[\d+\])?$/.exec(p);
  if (m) return { tab: 'routing', path: `detectors['${m[1]}'].${m[2]}`, key: m[1], field: m[2] };
  if (SETTING_PATHS.includes(p)) return { tab: 'templates', path: p };
  return { tab: '', path: p };
}

// errorsByPath: the messages per page field, in the server's order, each once.
export function errorsByPath(errors) {
  const out = new Map();
  for (const e of Array.isArray(errors) ? errors : []) {
    const t = errorTarget(typeof e === 'string' ? '' : e?.path);
    const msg = typeof e === 'string' ? e : clean(e?.message) || 'invalid';
    const list = out.get(t.path) || [];
    if (!list.includes(msg)) list.push(msg);
    out.set(t.path, list);
  }
  return out;
}

// enabledBody: the request that switches the notifier on or off. It names
// the flag alone; the server changes that one line of the file. (It used to
// carry the page's copy of the whole [notifier] section, and a stale or empty
// copy reverted or wiped the other settings.)
export function enabledBody(enabled) { return { enabled: Boolean(enabled) }; }

// maskSecret: a line of the save dialog's diff, with a password or webhook
// URL hidden (the dialog is read over a shoulder, or pasted into a ticket).
// A ${ENV:VAR} reference is not a secret and stays.
export function maskSecret(line) {
  const m = /^(\s*(?:pass|webhook_url)\s*=\s*)(.+)$/i.exec(String(line ?? ''));
  if (!m || /^["']?\$\{ENV:[^}]*\}["']?$/.test(m[2].trim())) return String(line ?? '');
  return `${m[1]}•••••• (hidden)`;
}

// testBody: a test send. The handler reads the event from `payload`; a custom
// subject or body rides in it.
export function testBody(channels, subject, body) {
  const payload = { severity: 'info', src_ip: '203.0.113.10', reason: 'Manual test from the Notifier page' };
  if (clean(subject)) payload.subject = clean(subject);
  if (clean(body)) payload.body = clean(body);
  return { channels: [...channels], payload };
}

export const SAMPLE_EVENT = { Host: 'edge-1', Kind: 'NOTIFIER/TEST', SrcIP: '203.0.113.10', Reason: 'Manual test', Severity: 'info' };

// applyTemplate: a rough preview of a Go template's plain {{.Field}}
// references. Anything else ({{if}}, a pipeline) is left as written.
export function applyTemplate(tpl, sample = SAMPLE_EVENT) {
  return String(tpl ?? '').replace(/\{\{\s*\.([A-Za-z0-9_]+)\s*\}\}/g, (all, k) => (k in sample ? String(sample[k]) : all));
}

export function sparkline(points) {
  const chars = '▁▂▃▄▅▆▇█';
  const nums = (points || []).map((v) => Number(v) || 0);
  const max = Math.max(0, ...nums);
  if (max <= 0) return '';
  return nums.map((v) => chars[Math.max(0, Math.min(chars.length - 1, Math.round((v / max) * (chars.length - 1))))]).join('');
}

export function relativeAge(ts, nowMs = Date.now()) {
  const at = Date.parse(ts || '');
  if (!at) return '';
  const sec = Math.max(0, Math.floor((nowMs - at) / 1000));
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

export function fmtBytes(n) {
  let v = Number(n || 0);
  if (!Number.isFinite(v) || v <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function tabFromHash(hash) {
  const t = new URLSearchParams(String(hash || '').replace(/^#/, '')).get('tab') || '';
  return TABS.includes(t) ? t : 'overview';
}
