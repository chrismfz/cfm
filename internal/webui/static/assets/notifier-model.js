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

// normalizeConfig: the config as the page edits it. Channels always carry an
// id and a `to` list; detectors are a map (an older daemon sent a list).
export function normalizeConfig(input) {
  const cfg = input && typeof input === 'object' ? clone(input) : {};
  cfg.notifier = cfg.notifier && typeof cfg.notifier === 'object' ? cfg.notifier : {};
  cfg.dedupe = cfg.dedupe && typeof cfg.dedupe === 'object' ? cfg.dedupe : {};
  cfg.channels = Array.isArray(cfg.channels) ? cfg.channels.filter((c) => c && typeof c === 'object').map((c) => ({
    ...c, id: clean(c.id || c.name), type: clean(c.type), enabled: c.enabled !== false, to: Array.isArray(c.to) ? c.to.map(clean).filter(Boolean) : [],
  })) : [];
  let det = cfg.detectors;
  if (Array.isArray(det)) {
    const map = {};
    for (const row of det) {
      const key = clean(row?.key || row?.name);
      if (key) map[key] = row;
    }
    det = map;
  }
  cfg.detectors = {};
  for (const [key, d] of Object.entries(det && typeof det === 'object' ? det : {})) {
    cfg.detectors[key] = {
      notify: d?.notify !== false,
      channels: Array.isArray(d?.channels) ? d.channels.map(clean).filter(Boolean) : [],
      min_severity: clean(d?.min_severity),
      cooldown: clean(d?.cooldown),
    };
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

// renameChannel: a channel's new name follows into the routes that send to
// it. Not when either name belongs to another channel too (then the routes
// cannot be told apart) and not for an empty name (a half-typed one).
export function renameChannel(cfg, from, to) {
  if (!from || !to || from === to) return false;
  const others = cfg.channels.filter((c) => c.id === from || c.id === to).length;
  if (others > 1) return false;
  let changed = false;
  for (const d of Object.values(cfg.detectors)) {
    const i = d.channels.indexOf(from);
    if (i < 0) continue;
    if (d.channels.includes(to)) d.channels.splice(i, 1); else d.channels[i] = to;
    changed = true;
  }
  return changed;
}

export function removeChannel(cfg, index) {
  const [gone] = cfg.channels.splice(index, 1);
  if (!gone || cfg.channels.some((c) => c.id === gone.id)) return;
  for (const d of Object.values(cfg.detectors)) d.channels = d.channels.filter((id) => id !== gone.id);
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// changeSummary: what differs between the saved config and the draft, counted
// the way an operator would: a channel, a route, the templates, a setting.
export function changeSummary(saved, draft) {
  const a = normalizeConfig(saved);
  const b = normalizeConfig(draft);
  let channels = 0;
  const n = Math.max(a.channels.length, b.channels.length);
  for (let i = 0; i < n; i++) if (!same(a.channels[i], b.channels[i])) channels += 1;
  let routes = 0;
  for (const k of new Set([...Object.keys(a.detectors), ...Object.keys(b.detectors)])) {
    if (!same(a.detectors[k], b.detectors[k])) routes += 1;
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

// errorTarget: where a validation error of the server belongs on the page.
// `path` is the field's key on the page (a route's channel list is one field,
// so its index is dropped); `tab` is the tab that field is on, '' when the
// page has no field for it.
export function errorTarget(path) {
  const p = clean(path);
  let m = /^channels\[(\d+)\]\.([a-z_]+)$/.exec(p);
  if (m) return { tab: 'channels', path: p, index: Number(m[1]), field: m[2] };
  m = /^detectors\['(.*)'\]\.(cooldown|min_severity|channels)(?:\[\d+\])?$/.exec(p);
  if (m) return { tab: 'routing', path: `detectors['${m[1]}'].${m[2]}`, key: m[1], field: m[2] };
  if (p === 'notifier.default_cooldown' || p === 'dedupe.cooldown') return { tab: 'templates', path: p };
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

// enabledMutation: the body that switches the notifier on or off and nothing
// else: the SAVED notifier section with the flag changed, so the switch never
// writes the draft's other edits.
export function enabledMutation(saved, enabled) {
  return { notifier: { ...normalizeConfig(saved).notifier, enabled: Boolean(enabled) } };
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
