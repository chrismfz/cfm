// Notifier page: notify.conf (channels, routing by alert kind, templates and
// dedupe), the notifier's runtime state and a test send. What needs no DOM is
// in notifier-model.js.
//
// Edits go to a draft; the save bar appears with the first change and holds
// Discard and "Review and save". The draft is checked by the server
// (/notifier/validate, the same checks the save runs) a moment after every
// change, and an error is shown under its own field. Typing in a field never
// re-renders the form (the caret would jump).
// Every value from the config or the server is written with textContent.
import {
  TABS, CHANNEL_TYPES, SEVERITIES, channelFields, normalizeConfig, parseList, uniqueName, renameChannel,
  removeChannel, changeSummary, errorTarget, errorsByPath, enabledMutation, testBody, applyTemplate,
  SAMPLE_EVENT, sparkline, relativeAge, fmtBytes, tabFromHash,
} from './notifier-model.js';
import { compactDiff } from './detectors-model.js';

const API = '/cfm-admin/api/v1/notifier';
const empty = () => normalizeConfig({});

// saved: notify.conf as last read or written. draft: what the page edits.
// errors: the server's verdict on the draft (path → messages); validateSeq
// drops an answer about an older draft.
const state = {
  saved: empty(), draft: empty(), path: '', tab: 'overview', runtime: null, metricsAt: '',
  errors: new Map(), rawErrors: [], validateSeq: 0, validateTimer: null, recent: [], saving: false, reviewed: '',
};
const byId = (id) => document.getElementById(id);

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'text') n.textContent = String(v);
    else if (k === 'class') n.className = v;
    else n.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children) if (c !== null && c !== undefined) n.append(c);
  return n;
}

async function request(path, opts = {}) {
  const res = await fetch(path, { credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, ...opts });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(payload.error || `Request failed (${res.status})`);
    err.errors = payload.errors;
    throw err;
  }
  return payload;
}
const post = (path, body) => request(path, { method: 'POST', body: JSON.stringify(body ?? {}) });

function showStatus(msg, bad = false) {
  const p = byId('notifierStatus');
  p.textContent = msg || '';
  p.classList.toggle('bad', Boolean(msg) && bad);
}

function fmtWhen(ts) {
  const d = new Date(ts || '');
  if (!ts || Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return '';
  return d.toLocaleString();
}

function recent(action, result, ok = true) {
  state.recent.unshift({ at: new Date().toLocaleTimeString(), action, result, ok });
  state.recent = state.recent.slice(0, 12);
  renderRecent();
}

function renderRecent() {
  const list = byId('notifierRecentActionsList');
  list.replaceChildren();
  if (!state.recent.length) list.append(el('li', { class: 'muted', text: 'Nothing yet on this page.' }));
  for (const r of state.recent) list.append(el('li', { class: r.ok ? '' : 'danger-text', text: `${r.at} · ${r.action}: ${r.result}` }));
}

// ── dialogs ────────────────────────────────────────────────────────────────
let modalOpener = null;
function setModal(id, open, focusId) {
  byId(id).style.display = open ? 'flex' : 'none';
  const shell = document.querySelector('.shell');
  if (open) {
    modalOpener = document.activeElement;
    shell.setAttribute('inert', '');
    byId(focusId)?.focus();
  } else {
    shell.removeAttribute('inert');
    if (modalOpener && document.contains(modalOpener)) modalOpener.focus();
    modalOpener = null;
  }
}

let confirmAction = null;
function askConfirm(title, text, okText, action) {
  byId('notifierConfirmTitle').textContent = title;
  byId('notifierConfirmText').textContent = text;
  byId('notifierConfirmOk').textContent = okText;
  confirmAction = action;
  // Cancel has the focus: Enter on a destructive dialog must not confirm it.
  setModal('notifierConfirmModal', true, 'notifierConfirmCancel');
}
function closeConfirm(run) {
  const action = confirmAction;
  confirmAction = null;
  setModal('notifierConfirmModal', false);
  if (run && action) action();
}

// ── draft, save bar, validation ────────────────────────────────────────────
function summary() { return changeSummary(state.saved, state.draft); }
function isDirty() { return summary().count > 0; }

function renderSaveBar() {
  const s = summary();
  byId('notifierSaveBar').style.display = s.count ? '' : 'none';
  byId('notifierSaveBarCount').textContent = s.text;
  byId('notifierSaveBarParts').textContent = s.parts.join(' · ');
  const onPage = [...state.errors.keys()].filter((p) => errorTarget(p).tab).length;
  const btn = byId('notifierSaveBarErrors');
  btn.style.display = onPage ? '' : 'none';
  btn.textContent = `${onPage} ${onPage === 1 ? 'problem' : 'problems'}: show the first`;
  // A problem in a setting this page has no field for is named here.
  const other = [...state.errors].filter(([p]) => !errorTarget(p).tab).map(([p, msgs]) => `${p ? `${p}: ` : ''}${msgs.join(', ')}`);
  byId('notifierSaveBarOther').textContent = other.join(' · ');
}

// changed: after every edit of the draft.
function changed() {
  renderSaveBar();
  renderTemplatePreview();
  clearTimeout(state.validateTimer);
  state.validateTimer = setTimeout(() => validate().catch(() => {}), 350);
}

async function validate() {
  clearTimeout(state.validateTimer);
  const seq = ++state.validateSeq;
  if (!isDirty()) { setErrors([]); return true; }
  const res = await post(`${API}/validate`, { config: state.draft });
  if (seq !== state.validateSeq) return state.errors.size === 0;
  setErrors(res.ok ? [] : (res.errors || []));
  return state.errors.size === 0;
}

function setErrors(list) {
  state.rawErrors = Array.isArray(list) ? list : [];
  state.errors = errorsByPath(state.rawErrors);
  applyErrors();
  renderSaveBar();
}

// applyErrors writes each message under its field (a wrapper with data-path)
// and marks the field's controls; the tabs that hold a problem get a dot.
function applyErrors() {
  document.querySelectorAll('.nt-layout [data-path]').forEach((wrap) => {
    const msgs = state.errors.get(wrap.dataset.path) || [];
    const box = wrap.querySelector('.det-error');
    if (box) box.textContent = msgs.join(' · ');
    wrap.querySelectorAll('input, select, textarea').forEach((c) => {
      if (msgs.length) c.setAttribute('aria-invalid', 'true'); else c.removeAttribute('aria-invalid');
    });
  });
  const bad = new Set([...state.errors.keys()].map((p) => errorTarget(p).tab));
  byId('notifierTabs').querySelectorAll('button').forEach((b) => {
    const has = bad.has(b.dataset.tab);
    b.classList.toggle('nt-bad', has);
    b.title = has ? 'This section has a problem' : '';
  });
}

function jumpToFirstError() {
  for (const path of state.errors.keys()) {
    const t = errorTarget(path);
    if (!t.tab) continue;
    setTab(t.tab);
    const wrap = [...document.querySelectorAll('.nt-layout [data-path]')].find((w) => w.dataset.path === t.path);
    wrap?.querySelector('input, select, textarea')?.focus();
    wrap?.scrollIntoView({ block: 'center' });
    return;
  }
}

// ── tabs ───────────────────────────────────────────────────────────────────
function setTab(tab, write = true) {
  state.tab = TABS.includes(tab) ? tab : 'overview';
  byId('notifierTabs').querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.tab === state.tab)));
  document.querySelectorAll('.nt-panel').forEach((p) => { p.style.display = p.dataset.tab === state.tab ? '' : 'none'; });
  if (write && tabFromHash(location.hash) !== state.tab) history.replaceState(null, '', state.tab === 'overview' ? location.pathname + location.search : `#tab=${state.tab}`);
}

// ── overview ───────────────────────────────────────────────────────────────
function renderOverview() {
  const on = state.saved.notifier.enabled !== false;
  byId('notifierEnabled').checked = on;
  byId('notifierEnabledWord').textContent = on ? 'Notifier on' : 'Notifier off';
  const rt = state.runtime;
  const dl = byId('notifierRuntime');
  dl.replaceChildren();
  const row = (k, v, bad = false) => dl.append(el('dt', { text: k }), el('dd', { text: v, class: bad ? 'danger-text' : '' }));
  if (!rt) { row('Runtime', 'not read yet'); return; }
  const loadErr = rt.last_reload_error || (rt.last_load_ok === false ? (rt.last_load_error || 'the config did not load') : '');
  row('Config', loadErr ? `not loaded: ${loadErr}` : 'loaded', Boolean(loadErr));
  row('File', rt.config_path || state.path || '—');
  row('Loaded', fmtWhen(rt.loaded_at) || '—');
  row('Last reload', fmtWhen(rt.reloaded_at) || 'not reloaded since the daemon started');
  const u = rt.usage || {};
  const span = [fmtWhen(u.oldest), fmtWhen(u.newest)].filter(Boolean).join(' – ');
  const usage = `${Number(u.entries || 0).toLocaleString()} rows · ${fmtBytes(u.approx_size_bytes)}${span ? ` · ${span}` : ''}`;
  row('Delivery log', usage);
  const keep = [rt.retention?.max_entries ? `${Number(rt.retention.max_entries).toLocaleString()} rows` : '', rt.retention?.max_age || ''].filter(Boolean).join(' or ');
  row('Log kept', keep || 'no limit set');
  byId('notifierLogUsage').textContent = usage;
}

function renderMetricsMeta() {
  byId('notifierMetricsMeta').textContent = state.metricsAt ? `read ${relativeAge(state.metricsAt)}` : '';
}

async function loadMetrics() {
  const [h1, h24] = await Promise.all([request(`${API}/metrics?window=1h`), request(`${API}/metrics?window=24h`)]);
  const line = (m) => {
    const n = Number(m.total_attempts || 0);
    if (!n) return 'no deliveries';
    const bad = Number(m.error_count || 0);
    return `${n.toLocaleString()} ${n === 1 ? 'attempt' : 'attempts'}${bad ? ` · ${bad.toLocaleString()} failed` : ''}`;
  };
  byId('notifierH1').textContent = line(h1);
  byId('notifierH24').textContent = line(h24);
  const series = (Array.isArray(h24.series) ? h24.series : []).map((b) => Number(b.attempts || 0));
  const trend = byId('notifierTrend');
  trend.textContent = sparkline(series) || '—';
  const peak = Math.max(0, ...series);
  trend.setAttribute('aria-label', peak ? `Deliveries over 24 hours: the busiest of ${series.length} intervals had ${peak}.` : 'No deliveries in 24 hours.');
  const names = [...new Set([...Object.keys(h1.per_channel || {}), ...Object.keys(h24.per_channel || {})])].sort();
  const body = byId('notifierCountersBody');
  body.replaceChildren();
  for (const name of names) {
    body.append(el('tr', {}, el('td', { text: name }), el('td', { text: Number(h1.per_channel?.[name] || 0).toLocaleString() }), el('td', { text: Number(h24.per_channel?.[name] || 0).toLocaleString() })));
  }
  if (!names.length) body.append(el('tr', {}, el('td', { text: 'No deliveries in the last 24 hours.', class: 'muted', colspan: '3' })));
  const warn = byId('notifierMetricsWarning');
  const degraded = Boolean(h1.degraded || h24.degraded);
  warn.style.display = degraded ? '' : 'none';
  warn.textContent = degraded ? `The counters are incomplete. ${[...(h1.warnings || []), ...(h24.warnings || [])].join('; ')}` : '';
  state.metricsAt = h1.generated_at || new Date().toISOString();
  renderMetricsMeta();
}

async function loadRuntime() {
  state.runtime = await request(`${API}/status`);
  renderOverview();
}

async function loadBackups() {
  const list = byId('notifierBackups');
  let backups = [];
  try {
    backups = (await request(`${API}/backups`)).backups || [];
  } catch (e) {
    list.replaceChildren(el('li', { class: 'danger-text', text: `The backups could not be listed: ${e.message}` }));
    return;
  }
  list.replaceChildren();
  if (!backups.length) list.append(el('li', { class: 'muted', text: 'No backup yet.' }));
  for (const b of backups.slice(0, 20)) {
    const btn = el('button', { type: 'button', class: 'btn-quiet btn-sm', text: 'Restore' });
    btn.addEventListener('click', () => askConfirm('Restore this backup?',
      `notify.conf is replaced by the backup of ${fmtWhen(b.created) || b.id} and the notifier reloads.${isDirty() ? ' The unsaved edits on this page are dropped.' : ''}`,
      'Restore', () => restoreBackup(b.id)));
    list.append(el('li', {}, el('code', { text: b.id }), el('span', { class: 'muted', text: `${fmtWhen(b.created)} · ${fmtBytes(b.size)}` }), btn));
  }
  if (backups.length > 20) list.append(el('li', { class: 'muted', text: `and ${backups.length - 20} older` }));
}

async function restoreBackup(id) {
  try {
    await post(`${API}/backups/restore`, { id });
    recent('restore backup', id, true);
    await loadAll();
    showStatus(`Restored the backup ${id}; the notifier reloaded.`);
  } catch (e) {
    recent('restore backup', e.message, false);
    showStatus(`The backup was not restored: ${e.message}`, true);
  }
}

async function truncateLog() {
  const box = byId('notifierTruncateConfirm');
  const confirmation = box.value.trim().toUpperCase();
  if (confirmation !== 'TRUNCATE') { showStatus('Type TRUNCATE in the field to clear the delivery log.', true); box.focus(); return; }
  try {
    const res = await post(`${API}/history/truncate`, { confirmation });
    const n = Number(res.deleted_count || 0);
    box.value = '';
    recent('clear delivery log', `${n} rows deleted`, true);
    showStatus(`The delivery log is cleared (${n.toLocaleString()} rows deleted).`);
    await Promise.all([loadRuntime(), loadMetrics()]);
  } catch (e) {
    recent('clear delivery log', e.message, false);
    showStatus(`The delivery log was not cleared: ${e.message}`, true);
  }
}

// The switch writes ONLY the flag, into the saved file, and reloads: it never
// carries the draft's other edits with it.
async function setEnabled(target) {
  const note = byId('notifierEnabledNote');
  note.textContent = 'saving…';
  try {
    await request(`${API}/config`, { method: 'PUT', body: JSON.stringify(enabledMutation(state.saved, target)) });
  } catch (e) {
    note.textContent = '';
    renderOverview();
    recent(target ? 'notifier on' : 'notifier off', e.message, false);
    showStatus(`Not saved: ${e.message}`, true);
    return;
  }
  state.saved.notifier.enabled = target;
  state.draft.notifier.enabled = target;
  renderOverview();
  renderSaveBar();
  try {
    await post(`${API}/reload`);
    note.textContent = '';
    recent(target ? 'notifier on' : 'notifier off', 'saved and reloaded', true);
    showStatus(target ? 'The notifier is on.' : 'The notifier is off: no alert is sent until it is switched on again.');
  } catch (e) {
    note.textContent = '';
    recent(target ? 'notifier on' : 'notifier off', `saved, reload failed: ${e.message}`, false);
    showStatus(`Saved, but the notifier did not reload: ${e.message}`, true);
  }
  await Promise.all([loadRuntime(), loadBackups()]).catch(() => {});
}

// ── channels ───────────────────────────────────────────────────────────────
let idSeq = 0;
function field(label, control, path, help) {
  const id = `ntf${++idSeq}`;
  control.id = id;
  const wrap = el('div', { class: 'nt-field', 'data-path': path }, el('label', { for: id, text: label }), control);
  if (help) wrap.append(el('p', { class: 'nt-help', text: help }));
  wrap.append(el('p', { class: 'det-error' }));
  return wrap;
}

function textInput(value, placeholder, type = 'text') {
  return el('input', { class: 'input', type, value: value ?? '', placeholder: placeholder || undefined, autocomplete: type === 'password' ? 'new-password' : 'off', spellcheck: 'false' });
}

function switchBox(checked, word, onChange) {
  const box = el('input', { type: 'checkbox' });
  box.checked = checked;
  const text = el('span', { text: word(checked) });
  box.addEventListener('change', () => { text.textContent = word(box.checked); onChange(box.checked); });
  return el('label', { class: 'det-switch' }, box, el('span', { class: 'det-switch-track' }), text);
}

function renderChannels() {
  const host = byId('notifierChannels');
  host.replaceChildren();
  if (!state.draft.channels.length) host.append(el('p', { class: 'muted', text: 'No channel yet: without one, no alert is sent anywhere.' }));
  state.draft.channels.forEach((ch, i) => {
    const base = `channels[${i}]`;
    const card = el('div', { class: `nt-channel${ch.enabled ? '' : ' off'}` });

    const name = textInput(ch.id, 'name');
    let lastName = ch.id;
    name.addEventListener('input', () => {
      ch.id = name.value.trim();
      // The routes that send to this channel follow its new name.
      if (ch.id && renameChannel(state.draft, lastName, ch.id)) lastName = ch.id;
      else if (ch.id && !state.draft.channels.some((c, j) => j !== i && c.id === lastName)) lastName = ch.id;
      renderDetectors(); renderTestChannels(); changed();
    });

    const type = el('select', { class: 'input' });
    const types = CHANNEL_TYPES.includes(ch.type) || !ch.type ? CHANNEL_TYPES : [...CHANNEL_TYPES, ch.type];
    for (const t of types) type.append(el('option', { value: t, text: t === 'slack_webhook' ? 'Slack webhook' : t }));
    type.value = ch.type || 'sendmail';
    type.addEventListener('change', () => { ch.type = type.value; renderChannels(); applyErrors(); changed(); });

    const enabled = switchBox(ch.enabled, (on) => (on ? 'On' : 'Off'), (on) => { ch.enabled = on; card.classList.toggle('off', !on); changed(); });

    const testNote = el('span', { class: 'muted', role: 'status' });
    const testBtn = el('button', { type: 'button', class: 'btn-quiet btn-sm', text: 'Send test', title: 'Through this channel as the notifier runs it now (the saved one)' });
    testBtn.addEventListener('click', async () => {
      testNote.textContent = 'sending…';
      const rows = await runTest([ch.id]);
      const r = rows?.[0];
      testNote.textContent = !rows ? 'not sent' : !r ? 'the running notifier has no such channel (save and reload first)' : r.success ? `sent (${r.latency || 'ok'})` : `failed: ${r.error || r.status}`;
    });
    const del = el('button', { type: 'button', class: 'btn-danger btn-sm', text: 'Delete' });
    del.addEventListener('click', () => askConfirm('Delete this channel?', `"${ch.id || '(no name)'}" is removed from the draft, and from the routes that send to it. Nothing changes in the file until you save.`, 'Delete', () => {
      removeChannel(state.draft, i);
      renderChannels(); renderDetectors(); renderTestChannels(); applyErrors(); changed();
    }));

    card.append(el('div', { class: 'nt-channel-head' }, field('Name', name, `${base}.id`), field('Type', type, `${base}.type`), enabled,
      el('span', { class: 'toolbar-gap' }), testNote, testBtn, del));

    const grid = el('div', { class: 'nt-grid' });
    for (const f of channelFields(ch.type)) {
      if (f.bool) {
        grid.append(el('div', { class: 'nt-field', 'data-path': `${base}.${f.key}` }, switchBox(Boolean(ch[f.key]), () => f.label, (on) => { ch[f.key] = on; changed(); })));
        continue;
      }
      const input = textInput(f.list ? ch.to.join(', ') : ch[f.key], f.hint, f.secret ? 'password' : 'text');
      input.addEventListener('input', () => {
        if (f.list) ch[f.key] = parseList(input.value); else ch[f.key] = input.value.trim();
        changed();
      });
      grid.append(field(f.label, input, `${base}.${f.key}`, f.list ? 'Several addresses: separate them with commas.' : ''));
    }
    card.append(grid);
    host.append(card);
  });
}

function addChannel() {
  const type = byId('notifierNewChannelType').value || 'sendmail';
  const id = uniqueName(type === 'slack_webhook' ? 'slack' : type, state.draft.channels.map((c) => c.id));
  // Off until it is filled in: a half-filled channel that is on fails the save.
  state.draft.channels.push({ id, type, enabled: type === 'sendmail', to: [] });
  renderChannels(); renderDetectors(); renderTestChannels(); applyErrors(); changed();
  const cards = byId('notifierChannels').querySelectorAll('.nt-channel');
  cards[cards.length - 1]?.querySelector('input')?.select();
}

// ── routing ────────────────────────────────────────────────────────────────
function cell(path, ...children) {
  const td = el('td', path ? { 'data-path': path } : {}, ...children);
  if (path) td.append(el('p', { class: 'det-error' }));
  return td;
}

function renderDetectors(focusKey = '') {
  const body = byId('notifierDetectorsBody');
  body.replaceChildren();
  const channels = state.draft.channels.map((c) => c.id).filter(Boolean);
  const keys = Object.keys(state.draft.detectors).sort();
  for (const key of keys) {
    const d = state.draft.detectors[key];
    const base = `detectors['${key}']`;
    const name = textInput(key, 'waf/sqli or *');
    name.setAttribute('list', 'notifierDetectorKeys');
    name.setAttribute('aria-label', 'Detector or alert kind');
    const nameErr = el('p', { class: 'det-error' });
    name.addEventListener('change', () => {
      // notify.conf keeps the kinds in lower case (they match in any case).
      const next = name.value.trim().toLowerCase();
      if (!next || next === key) { name.value = key; nameErr.textContent = ''; return; }
      if (state.draft.detectors[next]) { nameErr.textContent = `There is already a route for ${next}.`; name.focus(); return; }
      state.draft.detectors[next] = d;
      delete state.draft.detectors[key];
      renderDetectors(next); applyErrors(); changed();
    });

    const notify = switchBox(d.notify, (on) => (on ? 'On' : 'Off'), (on) => { d.notify = on; changed(); });
    notify.querySelector('input').setAttribute('aria-label', `Notify for ${key}`);

    const checks = el('div', { class: 'nt-checks', role: 'group', 'aria-label': `Channels for ${key}` });
    const listed = [...channels, ...d.channels.filter((id) => !channels.includes(id))];
    for (const id of listed) {
      const box = el('input', { type: 'checkbox' });
      box.checked = d.channels.includes(id);
      box.addEventListener('change', () => {
        d.channels = d.channels.filter((x) => x !== id);
        if (box.checked) d.channels.push(id);
        changed();
      });
      checks.append(el('label', {}, box, channels.includes(id) ? id : `${id} (no such channel)`));
    }
    if (!listed.length) checks.append(el('span', { class: 'muted', text: 'no channel yet' }));
    else checks.title = 'None ticked: every channel that is on';

    const sev = el('select', { class: 'input', 'aria-label': `From severity for ${key}` });
    sev.append(el('option', { value: '', text: 'any' }));
    const sevs = !d.min_severity || SEVERITIES.includes(d.min_severity) ? SEVERITIES : [...SEVERITIES, d.min_severity];
    for (const s of sevs) sev.append(el('option', { value: s, text: s }));
    sev.value = d.min_severity || '';
    sev.addEventListener('change', () => { d.min_severity = sev.value; changed(); });

    const cool = textInput(d.cooldown, 'default');
    cool.setAttribute('aria-label', `Cooldown for ${key}`);
    cool.addEventListener('input', () => { d.cooldown = cool.value.trim(); changed(); });

    const del = el('button', { type: 'button', class: 'btn-quiet btn-sm', text: 'Delete', 'aria-label': `Delete the route for ${key}` });
    del.addEventListener('click', () => {
      delete state.draft.detectors[key];
      renderDetectors(); applyErrors(); changed();
      byId('notifierAddDetectorBtn').focus();
    });

    body.append(el('tr', {}, el('td', {}, name, nameErr), el('td', {}, notify), cell(`${base}.channels`, checks),
      cell(`${base}.min_severity`, sev), cell(`${base}.cooldown`, cool), el('td', {}, del)));
    if (focusKey === key) name.select();
  }
  if (!keys.length) body.append(el('tr', {}, el('td', { colspan: '6', class: 'muted', text: 'No route: every alert goes to every channel that is on.' })));
}

function addDetector() {
  const key = state.draft.detectors['*'] ? uniqueName('kind/name', Object.keys(state.draft.detectors)) : '*';
  state.draft.detectors[key] = { notify: true, channels: [], min_severity: '', cooldown: '' };
  renderDetectors(key); applyErrors(); changed();
}

// The detector sections and kinds the node has alerted on, as suggestions
// for a route's key.
async function loadKindHints() {
  const dl = byId('notifierDetectorKeys');
  const kinds = new Set(['*']);
  try {
    for (const dim of ['section', 'kind']) {
      const sum = await request(`/cfm-admin/api/v1/alerts/summary?group_by=${dim}&hours=720&top=200`);
      for (const g of sum.groups || []) if (g.key?.[dim]) kinds.add(String(g.key[dim]).toLowerCase());
    }
  } catch (_) { /* suggestions only */ }
  dl.replaceChildren(...[...kinds].sort().map((k) => el('option', { value: k })));
}

// ── templates ──────────────────────────────────────────────────────────────
const TEMPLATE_INPUTS = [
  ['notifierSubjectTemplate', 'notifier', 'subject_template'], ['notifierBodyTemplate', 'notifier', 'body_template'],
  ['notifierDedupeKey', 'dedupe', 'key'], ['notifierDedupeCooldown', 'dedupe', 'cooldown'], ['notifierDefaultCooldown', 'notifier', 'default_cooldown'],
];

function renderTemplateFields() {
  for (const [id, root, key] of TEMPLATE_INPUTS) byId(id).value = state.draft[root][key] || '';
  renderTemplatePreview();
}

function renderTemplatePreview() {
  const n = state.draft.notifier;
  const d = state.draft.dedupe;
  const part = (label, tpl) => `${label}\n${tpl ? applyTemplate(tpl) : '(empty: the built-in default is used)'}`;
  byId('notifierTemplatePreview').textContent = [
    `Sample event: ${Object.entries(SAMPLE_EVENT).map(([k, v]) => `${k}=${v}`).join('  ')}`,
    part('Subject', n.subject_template), part('Body', n.body_template), part('Dedupe key', d.key),
  ].join('\n\n');
}

// ── test ───────────────────────────────────────────────────────────────────
function renderTestChannels() {
  const wrap = byId('notifierTestChannels');
  const ticked = new Set([...wrap.querySelectorAll('input:checked')].map((x) => x.value));
  wrap.replaceChildren();
  for (const ch of state.draft.channels) {
    if (!ch.id) continue;
    const box = el('input', { type: 'checkbox', value: ch.id });
    box.checked = ticked.has(ch.id);
    wrap.append(el('label', {}, box, ch.enabled ? ch.id : `${ch.id} (off)`));
  }
  if (!wrap.children.length) wrap.append(el('span', { class: 'muted', text: 'No channel to test.' }));
}

// runTest sends a test through the named channels and returns the result
// rows (null when the request itself failed).
async function runTest(channels) {
  try {
    const res = await post(`${API}/test`, testBody(channels, byId('notifierTestSubject').value, byId('notifierTestBody').value));
    const rows = Array.isArray(res.results) ? res.results : [];
    const failed = rows.filter((r) => !r.success).length;
    recent('test', `${channels.join(', ')}: ${rows.length - failed} sent, ${failed} failed`, failed === 0 && rows.length > 0);
    return rows;
  } catch (e) {
    recent('test', e.message, false);
    showStatus(`The test was not sent: ${e.message}`, true);
    return null;
  }
}

async function runTestFromTab() {
  const selected = [...document.querySelectorAll('#notifierTestChannels input:checked')].map((x) => x.value);
  const note = byId('notifierTestNote');
  if (!selected.length) { note.textContent = 'Tick at least one channel.'; return; }
  note.textContent = 'sending…';
  const rows = await runTest(selected);
  const body = byId('notifierTestResult');
  body.replaceChildren();
  byId('notifierTestResultWrap').style.display = rows ? '' : 'none';
  if (!rows) { note.textContent = 'Not sent.'; return; }
  for (const r of rows) {
    body.append(el('tr', {}, el('td', { text: r.channel }), el('td', {}, el('span', { class: r.success ? 'pill ok' : 'pill danger', text: r.success ? 'sent' : (r.status || 'failed') })),
      el('td', { text: r.latency || '' }), el('td', { text: r.error || '' })));
  }
  const missing = selected.filter((id) => !rows.some((r) => String(r.channel).toLowerCase() === id.toLowerCase()));
  for (const id of missing) body.append(el('tr', {}, el('td', { text: id }), el('td', {}, el('span', { class: 'pill warn', text: 'not tried' })), el('td'), el('td', { text: 'The running notifier has no such channel: save and reload first.' })));
  const failed = rows.filter((r) => !r.success).length + missing.length;
  note.textContent = failed ? `${failed} of ${selected.length} not delivered.` : 'Sent.';
}

// ── save ───────────────────────────────────────────────────────────────────
function renderDiff(diff) {
  const box = byId('notifierSaveDiff');
  box.replaceChildren();
  const hunks = compactDiff(diff || '');
  if (!hunks.length) { box.append(el('p', { class: 'muted', text: 'No difference in the file.' })); return; }
  for (const h of hunks) {
    box.append(el('div', { class: 'det-diff-head', text: `${h.section ? `[${h.section}]` : 'top of the file'} · line ${h.line}` }));
    for (const l of h.lines) {
      const cls = l.kind === '+' ? 'det-diff-line det-diff-add' : l.kind === '-' ? 'det-diff-line det-diff-del' : 'det-diff-line';
      box.append(el('div', { class: cls }, el('span', { class: 'det-diff-sign', 'aria-hidden': 'true', text: l.kind === ' ' ? '' : l.kind }),
        el('span', { class: 'det-sr', text: l.kind === '+' ? 'added: ' : l.kind === '-' ? 'removed: ' : '' }), l.text === '' ? ' ' : l.text));
    }
  }
}

async function openSave() {
  if (state.saving) return;
  let ok;
  try { ok = await validate(); } catch (e) { showStatus(`The draft could not be checked: ${e.message}`, true); return; }
  if (!ok) { jumpToFirstError(); return; }
  // What is reviewed is what is saved: the draft as it is now.
  state.reviewed = JSON.stringify({ config: state.draft });
  let diff;
  try { diff = (await request(`${API}/preview`, { method: 'POST', body: state.reviewed })).diff; } catch (e) { showStatus(`The changes could not be previewed: ${e.message}`, true); return; }
  renderDiff(diff);
  byId('notifierSaveError').textContent = '';
  setModal('notifierSaveModal', true, 'notifierSaveConfirmBtn');
}

// The file is saved once the PUT answers: the page takes the reviewed draft
// as saved then, so a reload that fails afterwards does not leave a saved
// draft looking unsaved.
async function save() {
  if (state.saving) return;
  state.saving = true;
  const errBox = byId('notifierSaveError');
  errBox.textContent = '';
  const reload = byId('notifierSaveReload').checked;
  try {
    try {
      await request(`${API}/config`, { method: 'PUT', body: state.reviewed });
    } catch (e) {
      errBox.textContent = `Not saved: ${e.message}`;
      if (Array.isArray(e.errors)) setErrors(e.errors);
      return;
    }
    state.saved = normalizeConfig(JSON.parse(state.reviewed).config);
    state.draft = normalizeConfig(state.saved);
    setErrors([]);
    renderAll();
    // Then the file as the server wrote it (it trims and lower-cases).
    await loadConfig().catch(() => {});
    if (reload) {
      try { await post(`${API}/reload`); } catch (e) {
        errBox.textContent = `Saved, but the notifier did not reload: ${e.message}`;
        recent('save', 'saved, reload failed', false);
        return;
      }
    }
    setModal('notifierSaveModal', false);
    recent('save', reload ? 'saved and reloaded' : 'saved', true);
    showStatus(reload ? 'Saved; the notifier reloaded.' : 'Saved. The notifier runs the previous file until a reload.');
    await Promise.all([loadRuntime(), loadBackups()]).catch(() => {});
  } finally {
    state.saving = false;
  }
}

// ── load ───────────────────────────────────────────────────────────────────
function renderAll() {
  renderOverview(); renderChannels(); renderDetectors(); renderTemplateFields(); renderTestChannels(); applyErrors(); renderSaveBar();
}

async function loadConfig() {
  const payload = await request(`${API}/config`);
  state.saved = normalizeConfig(payload.config || payload);
  state.draft = normalizeConfig(state.saved);
  state.path = payload.path || '';
  state.validateSeq++;
  setErrors([]);
  renderAll();
}

async function loadAll() {
  await loadConfig();
  const rest = await Promise.allSettled([loadRuntime(), loadMetrics(), loadBackups()]);
  const failed = rest.find((r) => r.status === 'rejected');
  if (failed) showStatus(`Part of the page could not be loaded: ${failed.reason?.message || failed.reason}`, true);
}

function discard() {
  state.draft = normalizeConfig(state.saved);
  state.validateSeq++;
  setErrors([]);
  renderAll();
  showStatus('The edits are dropped.');
}

function init() {
  const types = byId('notifierNewChannelType');
  for (const t of CHANNEL_TYPES) types.append(el('option', { value: t, text: t === 'slack_webhook' ? 'Slack webhook' : t }));

  byId('notifierTabs').addEventListener('click', (e) => { const t = e.target.closest('button')?.dataset.tab; if (t) setTab(t); });
  window.addEventListener('hashchange', () => setTab(tabFromHash(location.hash), false));

  byId('notifierAddChannelBtn').addEventListener('click', addChannel);
  byId('notifierAddDetectorBtn').addEventListener('click', addDetector);
  for (const [id, root, key] of TEMPLATE_INPUTS) byId(id).addEventListener('input', (e) => { state.draft[root][key] = e.target.value; changed(); });

  byId('notifierSaveBtn').addEventListener('click', openSave);
  byId('notifierSaveBarErrors').addEventListener('click', jumpToFirstError);
  byId('notifierDiscardBtn').addEventListener('click', () => askConfirm('Discard the edits?', `${summary().text} on this page will be dropped.`, 'Discard', discard));
  byId('notifierSaveConfirmBtn').addEventListener('click', save);
  byId('notifierSaveCancelBtn').addEventListener('click', () => { if (!state.saving) setModal('notifierSaveModal', false); });
  byId('notifierConfirmOk').addEventListener('click', () => closeConfirm(true));
  byId('notifierConfirmCancel').addEventListener('click', () => closeConfirm(false));
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    if (byId('notifierConfirmModal').style.display !== 'none') closeConfirm(false);
    else if (byId('notifierSaveModal').style.display !== 'none' && !state.saving) setModal('notifierSaveModal', false);
  });

  const reloadFile = () => loadAll().then(() => showStatus(`Read ${state.path || 'notify.conf'} again.`)).catch((e) => showStatus(`The config could not be read: ${e.message}`, true));
  byId('notifierReloadFromFileBtn').addEventListener('click', () => (isDirty()
    ? askConfirm('Read the file again?', `${summary().text} on this page will be dropped.`, 'Drop the edits and read', reloadFile) : reloadFile()));
  byId('notifierReloadBtn').addEventListener('click', async () => {
    try {
      await post(`${API}/reload`);
      recent('reload notifier', 'done', true);
      showStatus(isDirty() ? 'The notifier reloaded the saved file (the edits on this page are not saved).' : 'The notifier reloaded.');
    } catch (e) {
      recent('reload notifier', e.message, false);
      showStatus(`The notifier did not reload: ${e.message}`, true);
    }
    loadRuntime().catch(() => {});
  });

  byId('notifierEnabled').addEventListener('change', (e) => {
    const target = e.target.checked;
    if (target) { setEnabled(true); return; }
    // Until confirmed, the switch shows what is saved.
    e.target.checked = true;
    askConfirm('Switch the notifier off?', 'No alert is sent by mail or Slack while it is off. Alerts are still recorded on the Alerts page. This is saved and applied now.', 'Switch off', () => setEnabled(false));
  });
  byId('notifierRefreshMetrics').addEventListener('click', () => Promise.all([loadMetrics(), loadRuntime()]).catch((e) => showStatus(`The counters could not be read: ${e.message}`, true)));
  byId('notifierTruncateBtn').addEventListener('click', truncateLog);
  byId('notifierRunTestBtn').addEventListener('click', runTestFromTab);

  window.addEventListener('beforeunload', (e) => { if (isDirty()) { e.preventDefault(); e.returnValue = ''; } });
  setInterval(renderMetricsMeta, 15000);

  setTab(tabFromHash(location.hash), false);
  renderRecent();
  loadAll().catch((e) => showStatus(`The notifier config could not be loaded: ${e.message}`, true));
  loadKindHints();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
else init();
