// alerts-model.js — the Alerts page's logic that needs no DOM: the filters
// and their URL hash, the filter chips, what a click on a group narrows to,
// the per-hour bars, and an alert as plain text. Tested by
// alerts-model.test.js (make test-js).

export const HOUR_CHOICES = ['1', '6', '24', '168', '720'];
export const DEFAULT_HOURS = '24';

// "Anything but notified": the API's negation, which is exactly what the
// "Not delivered" tally counts (a fixed list of the other outcomes would miss
// one a newer daemon adds).
export const NOT_DELIVERED = '!notified';
export const DELIVERIES = ['notified', 'send_failed', 'deduped', 'notifier_off', 'no_channels', 'muted', 'below_severity', 'queue_full'];

export const GROUP_DIMS = ['kind', 'category', 'country', 'asn', 'ip', 'vhost', 'reason', 'severity', 'delivery', 'mode', 'hour', 'day'];
const GROUP_LABELS = { asn: 'network', mode: 'ban mode' };
export function groupLabel(dim) { return GROUP_LABELS[dim] || dim; }

// The filters a chip can show and "Add filter" can set. `options` makes the
// value a list; without it the value is free text.
export const FILTER_FIELDS = [
  { key: 'category', label: 'category' },
  { key: 'kind', label: 'kind', hint: 'WAF/SQLI' },
  { key: 'severity', label: 'severity', options: ['critical', 'warning', 'info'] },
  { key: 'min_severity', label: 'severity at least', options: ['warning', 'critical'] },
  { key: 'ip', label: 'ip' },
  { key: 'country', label: 'country', hint: 'GR or a name' },
  { key: 'asn', label: 'network', hint: '6799 or a name' },
  { key: 'vhost', label: 'vhost' },
  { key: 'delivery', label: 'delivery', options: DELIVERIES },
  { key: 'mode', label: 'ban mode', options: ['ttl', 'permanent'] },
];
const FILTER_KEYS = FILTER_FIELDS.map((f) => f.key);

function clean(v) { return String(v ?? '').trim(); }

// normalizeFilters keeps the keys the page knows, with values it can use: an
// unknown window becomes the default, from/to are kept only as a pair of
// plain unix seconds with to > from, a severity floor or ban mode only when
// the API knows the word (a chip must never state what the API ignores), a
// group_by only of known dimensions (two at most, no repeat). The window
// stays next to a from/to bucket: removing the bucket returns to it.
export function normalizeFilters(raw) {
  const f = {};
  const src = raw || {};
  for (const k of [...FILTER_KEYS, 'q']) {
    const v = clean(src[k]);
    if (v) f[k] = v;
  }
  if (f.min_severity && !['warning', 'critical'].includes(f.min_severity)) delete f.min_severity;
  if (f.mode && !['ttl', 'permanent', '-'].includes(f.mode)) delete f.mode;
  const isSeconds = (v) => /^\d{1,11}$/.test(clean(v));
  const from = Number(src.from);
  const to = Number(src.to);
  if (isSeconds(src.from) && isSeconds(src.to) && from > 0 && to > from) {
    f.from = String(from);
    f.to = String(to);
  }
  f.hours = HOUR_CHOICES.includes(clean(src.hours)) ? clean(src.hours) : DEFAULT_HOURS;
  const dims = [];
  for (const raw of clean(src.group_by).split(',')) {
    const d = raw.trim().toLowerCase();
    if (GROUP_DIMS.includes(d) && !dims.includes(d) && dims.length < 2) dims.push(d);
  }
  // A time bucket is only a first dimension.
  if (dims.length === 2 && (dims[1] === 'hour' || dims[1] === 'day')) dims.pop();
  if (dims.length) f.group_by = dims.join(',');
  return f;
}

export function filtersFromHash(hash) {
  const raw = {};
  for (const [k, v] of new URLSearchParams(String(hash ?? '').replace(/^#/, ''))) raw[k] = v;
  return normalizeFilters(raw);
}

// filtersToHash: '' for the default view, so the plain page address is it.
export function filtersToHash(filters) {
  const f = normalizeFilters(filters);
  if (f.hours === DEFAULT_HOURS) delete f.hours;
  return new URLSearchParams(f).toString();
}

// apiQuery: the query string for the list / overview / summary endpoints.
// group_by is sent only when `extra` carries one, and the window only when no
// from/to bucket replaces it.
export function apiQuery(filters, extra = {}) {
  const f = normalizeFilters(filters);
  delete f.group_by;
  if (f.from) delete f.hours;
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...f, ...extra })) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  return p.toString();
}

// filterChips: the active filters as { key, label }, in a fixed order. The
// window (hours) and the grouping are not chips: they have their own controls.
// fmtTime turns unix seconds into the page's time text.
export function filterChips(filters, fmtTime = (s) => new Date(s * 1000).toISOString()) {
  const f = normalizeFilters(filters);
  const chips = [];
  if (f.from) chips.push({ key: 'from', label: `time: ${fmtTime(Number(f.from))} – ${fmtTime(Number(f.to))}` });
  for (const field of FILTER_FIELDS) {
    const v = f[field.key];
    if (!v) continue;
    let text = v === '-' ? 'none' : v;
    if (field.key === 'min_severity') {
      chips.push({ key: field.key, label: v === 'critical' ? 'severity: critical' : `severity: ${v} and above` });
      continue;
    }
    if (field.key === 'delivery' && v === NOT_DELIVERED) text = 'not delivered';
    chips.push({ key: field.key, label: `${field.label}: ${text}` });
  }
  if (f.q) chips.push({ key: 'q', label: `search: ${f.q}` });
  return chips;
}

// withoutFilter drops one chip's filter; the time chip drops the from/to pair
// and the view is the window again.
export function withoutFilter(filters, key) {
  const f = { ...normalizeFilters(filters) };
  if (key === 'from') { delete f.from; delete f.to; } else delete f[key];
  return normalizeFilters(f);
}

// withFilter sets one filter. An exact severity and a severity floor exclude
// each other: the newer one wins.
export function withFilter(filters, key, value) {
  const f = { ...normalizeFilters(filters) };
  const v = clean(value);
  if (v) f[key] = v; else delete f[key];
  if (v && key === 'severity') delete f.min_severity;
  if (v && key === 'min_severity') delete f.severity;
  return normalizeFilters(f);
}

export function withHours(filters, hours) {
  const f = { ...normalizeFilters(filters) };
  delete f.from;
  delete f.to;
  f.hours = hours;
  return normalizeFilters(f);
}

// clearedFilters keeps the window and the grouping, drops everything else.
export function clearedFilters(filters) {
  const f = normalizeFilters(filters);
  const out = {};
  if (f.hours) out.hours = f.hours;
  if (f.group_by) out.group_by = f.group_by;
  return normalizeFilters(out);
}

// drillInto: the filters after a click on one group of a summary. Each
// dimension of the group becomes a filter for that group, and the view goes
// back to rows. A group with no value (key '' or ASN '0') is the API's "-".
// When a dimension cannot be narrowed to its group (an empty kind, category,
// delivery or reason: the API has no filter for that), nothing changes: the
// grouped view stays, rather than a list of everything.
export function drillInto(filters, dims, key) {
  const before = normalizeFilters(filters);
  const f = { ...before };
  delete f.group_by;
  for (const d of dims || []) {
    const v = clean(key?.[d]);
    if (d === 'hour' || d === 'day') {
      const from = Math.floor(Date.parse(d === 'day' ? `${v}T00:00:00Z` : v) / 1000);
      if (!(from > 0)) return before;
      f.from = String(from);
      f.to = String(from + (d === 'day' ? 86400 : 3600));
    } else if (d === 'reason') {
      // No exact reason filter in the API: the search is the closest.
      if (!v) return before;
      f.q = v;
    } else if (d === 'severity') {
      delete f.min_severity;
      f.severity = v || '-';
    } else if (d === 'category' || d === 'kind' || d === 'delivery') {
      if (!v) return before;
      f[d] = v;
    } else if (FILTER_KEYS.includes(d)) {
      f[d] = !v || (d === 'asn' && v === '0') ? '-' : v;
    }
  }
  return normalizeFilters(f);
}

export function fmtTTL(sec) {
  const n = Number(sec || 0);
  if (!n) return '';
  if (n % 86400 === 0) return `${n / 86400}d`;
  if (n % 3600 === 0) return `${n / 3600}h`;
  if (n % 60 === 0) return `${n / 60}m`;
  return `${n}s`;
}

// actionText: what was done to the client, '' when nothing was.
export function actionText(row) {
  const ttl = fmtTTL(row?.ttl_sec);
  const mode = clean(row?.mode);
  if (mode === 'permanent') return 'ban permanent';
  if (mode === 'ttl' || (!mode && ttl)) return ttl ? `ban ${ttl}` : 'ban';
  return [mode, ttl].filter(Boolean).join(' ');
}

// bucketStep: the bar width for a window, an hour up to 7 days, else a day.
export function bucketStep(fromUnix, toUnix) {
  return toUnix - fromUnix > 168 * 3600 ? 'day' : 'hour';
}

// timeBuckets lays a summary grouped by hour or day out as consecutive
// buckets over [fromUnix, toUnix): [{ from, count }], empty ones included, so
// a quiet hour shows as a gap and not as nothing at all.
export function timeBuckets(groups, fromUnix, toUnix, step) {
  const size = step === 'day' ? 86400 : 3600;
  const counts = new Map();
  for (const g of groups || []) {
    const raw = clean(g?.key?.[step]);
    const at = Math.floor(Date.parse(step === 'day' ? `${raw}T00:00:00Z` : raw) / 1000);
    if (at > 0) counts.set(at, (counts.get(at) || 0) + Number(g.count || 0));
  }
  const out = [];
  const start = Math.floor(fromUnix / size) * size;
  // Up to the newest bucket the server counted: the page's own clock (the
  // caller's toUnix for an open window) may be behind the server's.
  let end = toUnix;
  for (const at of counts.keys()) end = Math.max(end, at + 1);
  for (let t = start; t < end && out.length < 800; t += size) out.push({ from: t, count: counts.get(t) || 0 });
  return out;
}

// alertAsText: one alert as plain text, for a ticket or a chat.
export function alertAsText(row) {
  const r = row || {};
  const lines = [
    `${clean(r.kind) || 'alert'}${r.severity ? ` (${r.severity})` : ''} at ${clean(r.time) || new Date(Number(r.ts_unix || 0) * 1000).toISOString()}`,
  ];
  const add = (label, v) => { if (clean(v)) lines.push(`${label}: ${clean(v)}`); };
  add('IP', r.ip);
  add('Country', [r.country, r.country_iso].map(clean).filter(Boolean).join(' · '));
  add('Network', r.asn);
  add('PTR', r.ptr);
  add('Vhost', r.vhost);
  add('Reason', r.reason);
  add('Action', actionText(r));
  add('Delivery', r.delivery);
  const samples = (r.samples || []).map(clean).filter(Boolean);
  if (samples.length) lines.push('Sample lines:', ...samples.map((s) => `  ${s}`));
  return lines.join('\n');
}
