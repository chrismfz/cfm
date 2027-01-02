// detectors-model.js — the Detectors page's logic that needs no DOM: what
// changed between the saved config and the draft, a section's state for the
// section list, the list filter, and the simple-duration split the duration
// control uses. Tested by detectors-model.test.js (make test-js).

const ON_WORDS = ['1', 'true', 'yes', 'on'];

// isOn reads a bool value the way the daemon does for the words it knows.
// A value with an inline comment (`1 ; note`) is cleaned by the caller.
export function isOn(v) {
  return ON_WORDS.includes(String(v ?? '').trim().toLowerCase());
}

const OFF_WORDS = ['0', 'no', 'false', 'off'];

// enabledOn: is a section on, as the daemon reads its ENABLED: on unless the
// value says off. A missing or unreadable ENABLED is on (the reader's
// default), so it must not show as off.
export function enabledOn(v) {
  return !OFF_WORDS.includes(String(v ?? '').trim().toLowerCase());
}

function keysOf(sec) {
  return sec && sec.keys && typeof sec.keys === 'object' ? sec.keys : {};
}

function sectionMap(list) {
  const m = new Map();
  (Array.isArray(list) ? list : []).forEach((sec) => {
    const name = String(sec?.name ?? '');
    if (!m.has(name)) m.set(name, sec);
  });
  return m;
}

// keyChanges lists the keys that differ between two key maps.
// kind: 'changed' | 'added' | 'removed'.
export function keyChanges(before = {}, after = {}) {
  const out = [];
  Object.keys(after).forEach((k) => {
    if (!Object.prototype.hasOwnProperty.call(before, k)) out.push({ key: k, kind: 'added' });
    else if (String(before[k] ?? '') !== String(after[k] ?? '')) out.push({ key: k, kind: 'changed' });
  });
  Object.keys(before).forEach((k) => {
    if (!Object.prototype.hasOwnProperty.call(after, k)) out.push({ key: k, kind: 'removed' });
  });
  return out;
}

// countChanges compares the saved config with the draft.
// Returns { total, sections: [{ id, name, kind, count, added }] } where id is
// the section-list id (see sectionId) and count the number of changed keys
// (1 for a raw block whose text changed or a removed section; a new section
// counts each of its keys).
export function countChanges(original, draft) {
  const sections = [];
  const push = (id, name, kind, count, added = false) => {
    if (count > 0) sections.push({ id, name, kind, count, added });
  };
  const o = original || {};
  const d = draft || {};

  push('global', 'Global', 'global', keyChanges(o.global || {}, d.global || {}).length);

  ['core', 'leniency'].forEach((kind) => {
    const before = sectionMap(o[kind]);
    const after = sectionMap(d[kind]);
    after.forEach((sec, name) => {
      const prev = before.get(name);
      if (!prev) {
        push(sectionId(kind, name), name, kind, Math.max(1, Object.keys(keysOf(sec)).length), true);
        return;
      }
      push(sectionId(kind, name), name, kind, keyChanges(keysOf(prev), keysOf(sec)).length);
    });
    before.forEach((sec, name) => {
      if (!after.has(name)) push(sectionId(kind, name), name, kind, 1);
    });
  });

  const rawText = (sec) => (Array.isArray(sec?.raw_lines) ? sec.raw_lines.join('\n') : '');
  const beforeAdv = sectionMap(o.advanced);
  const afterAdv = sectionMap(d.advanced);
  let advCount = 0;
  afterAdv.forEach((sec, name) => {
    if (!beforeAdv.has(name) || rawText(beforeAdv.get(name)) !== rawText(sec)) advCount += 1;
  });
  beforeAdv.forEach((_sec, name) => { if (!afterAdv.has(name)) advCount += 1; });
  push('advanced', 'Raw blocks', 'advanced', advCount);

  return { total: sections.reduce((n, s) => n + s.count, 0), sections };
}

// sectionId is the id a section has in the list and in the URL hash.
export function sectionId(kind, name) {
  return `${kind}:${name}`;
}

export function parseSectionId(id) {
  const s = String(id ?? '');
  const i = s.indexOf(':');
  if (i < 0) return { kind: s, name: '' };
  return { kind: s.slice(0, i), name: s.slice(i + 1) };
}

// sectionState is what the list shows for a core section: on/off from the
// draft, and whether its BLOCK or DRY_RUN makes it a dry run.
export function sectionState(sec, clean = (v) => String(v ?? '').trim()) {
  const keys = keysOf(sec);
  const on = enabledOn(clean(keys.ENABLED));
  const block = clean(keys.BLOCK).toLowerCase();
  const dryRun = on && (block === 'dryrun' || isOn(clean(keys.DRY_RUN)));
  return { on, dryRun };
}

// headerCounts: sections, how many are on, how many of those are a dry run.
export function headerCounts(draft, clean) {
  const core = Array.isArray(draft?.core) ? draft.core : [];
  let on = 0;
  let dryRun = 0;
  core.forEach((sec) => {
    const st = sectionState(sec, clean);
    if (st.on) on += 1;
    if (st.dryRun) dryRun += 1;
  });
  return {
    sections: core.length + (Array.isArray(draft?.leniency) ? draft.leniency.length : 0),
    on,
    dryRun,
  };
}

// matchesQuery: a section matches when the query is in its name or in one of
// its key names. An empty query matches everything.
export function matchesQuery(sec, query) {
  const q = String(query ?? '').trim().toLowerCase();
  if (q === '') return true;
  if (String(sec?.name ?? '').toLowerCase().includes(q)) return true;
  return Object.keys(keysOf(sec)).some((k) => k.toLowerCase().includes(q));
}

// matchingKeys: the key names of a section the query hits (for highlighting).
export function matchingKeys(sec, query) {
  const q = String(query ?? '').trim().toLowerCase();
  if (q === '') return [];
  return Object.keys(keysOf(sec)).filter((k) => k.toLowerCase().includes(q));
}

export const DURATION_UNITS = [
  { unit: 's', label: 'seconds' },
  { unit: 'm', label: 'minutes' },
  { unit: 'h', label: 'hours' },
  { unit: 'd', label: 'days' },
];

// splitDuration returns { n, unit } for a duration the number + unit control
// can show without losing anything ("10m", "90s", "7d"), else null: a
// compound ("1h30m"), a fraction, a quoted value, one with an inline comment,
// a bare 0 or an empty value stays a text field, so a save writes back
// exactly what the file held.
export function splitDuration(raw) {
  const m = /^(\d+)(s|m|h|d)$/.exec(String(raw ?? ''));
  if (!m) return null;
  return { n: m[1], unit: m[2] };
}

// joinDuration is the inverse; an empty number gives an empty value (the
// daemon's built-in default), never a bare unit.
export function joinDuration(n, unit) {
  const s = String(n ?? '').trim();
  if (s === '') return '';
  return `${s}${unit}`;
}

// compactDiff turns the server's preview (a unified diff that holds the WHOLE
// file as one hunk) into the changed lines with a little context each:
// [{ section, line, lines: [{ kind: ' ' | '+' | '-', text }] }]. `section` is
// the [section] the hunk's first change sits in ('' above the first one) and
// `line` the first shown line's number in the current file. No change gives
// an empty list.
export function compactDiff(diff, context = 2) {
  const rows = [];
  let section = '';
  let oldLine = 0;
  let started = false;
  for (const raw of String(diff ?? '').split('\n')) {
    if (!started) {
      if (raw.startsWith('@@')) started = true;
      continue;
    }
    const kind = raw[0];
    if (kind !== ' ' && kind !== '+' && kind !== '-') continue;
    const text = raw.slice(1);
    if (kind !== '+') oldLine += 1;
    const m = /^\s*\[([^\]]+)\]\s*$/.exec(text);
    if (m) section = m[1];
    rows.push({ kind, text, section, line: kind === '+' ? oldLine + 1 : oldLine });
  }
  const keep = new Array(rows.length).fill(false);
  rows.forEach((r, i) => {
    if (r.kind === ' ') return;
    for (let j = Math.max(0, i - context); j <= Math.min(rows.length - 1, i + context); j += 1) keep[j] = true;
  });
  const hunks = [];
  let cur = null;
  rows.forEach((r, i) => {
    if (!keep[i]) { cur = null; return; }
    if (!cur) { cur = { section: '', line: r.line, lines: [], named: false }; hunks.push(cur); }
    if (r.kind !== ' ' && !cur.named) { cur.section = r.section; cur.named = true; }
    cur.lines.push({ kind: r.kind, text: r.text });
  });
  return hunks.map(({ section: s, line, lines }) => ({ section: s, line, lines }));
}

// newSectionKeys: what a new section of this type starts with. It is off, and a detector that would block says so only, unless its template has it
// otherwise. [waf] is no detector: a BLOCK there is no setting, and the daemon refuses the whole file for it.
export function newSectionKeys(typeKey, template) {
  const keys = { ENABLED: '0', ...(typeKey === 'waf' ? {} : { BLOCK: 'dryrun' }), ...(template || {}) };
  return keys;
}

// sectionTypes: which types a section may be of, the surest first: its name, without its companion's ending or its instance, and the word before the first
// underscore. So [waf_security.leniency] is of waf_security, and not of waf.
export function sectionTypes(name) {
  const n = String(name || '').trim().toLowerCase();
  const base = n.split(/[.:\s]/)[0];
  return [...new Set([n, base, base.split('_')[0]])].filter(Boolean);
}
