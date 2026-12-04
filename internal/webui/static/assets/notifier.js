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
  TABS, CHANNEL_TYPES, SEVERITIES, channelFields, normalizeConfig, parseList, uniqueName, channelRefs, followRenames,
  newChannel, retypeChannel, removeChannel, renameRoute, hasRoute, setRoute, changeSummary, errorTarget, errorsByPath,
  enabledBody, maskSecret, testBody, applyTemplate, SAMPLE_EVENT, sparkline, relativeAge, fmtBytes, tabFromHash,
} from './notifier-model.js';
import { compactDiff } from './detectors-model.js';

const API = '/cfm-admin/api/v1/notifier';
const empty = () => normalizeConfig({});

// saved: notify.conf as last read or written. draft: what the page edits.
// refs: per channel, the name the routes use for it (see followRenames).
// loaded: notify.conf was read; until then nothing can be edited or switched
// (a draft built on an empty config would be saved over the real file).
// errors: the server's verdict on the draft (path → messages); validateSeq
// drops an answer about an older draft. busy: a review or the on/off switch
// is under way, and a second one waits for it.
const state = {
  saved: empty(), draft: empty(), refs: [], loaded: false, path: '', tab: 'overview', runtime: null, metricsAt: '',
  errors: new Map(), rawErrors: [], validateSeq: 0, validateTimer: null, recent: [], saving: false, busy: false, reviewed: '',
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
// One dialog at a time: a second one opened over the first lost the first's
// opener, and closing either made the page live under the other.
let modalOpener = null;
let modalOpen = '';
function setModal(id, open, focusId, opener = document.activeElement) {
  const shell = document.querySelector('.shell');
  if (open) {
    if (modalOpen) return false;
    modalOpen = id;
    modalOpener = opener;
    byId(id).style.display = 'flex';
    shell.setAttribute('inert', '');
    byId(focusId)?.focus();
    return true;
  }
  if (modalOpen !== id) return false;
  modalOpen = '';
  byId(id).style.display = 'none';
  shell.removeAttribute('inert');
  // Back to what opened it; when that is gone or hidden (the save bar after
  // a save, a deleted row), to the current section's tab.
  const back = modalOpener;
  modalOpener = null;
  back?.focus?.();
  if (!back || document.activeElement !== back) focusTab();
  return true;
}

function focusTab() {
  byId('notifierTabs').querySelector(`button[data-tab="${state.tab}"]`)?.focus();
}

let confirmAction = null;
function askConfirm(title, text, okText, action) {
  if (modalOpen || state.busy) return;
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
  const other = otherErrors();
  const onPage = state.errors.size - other.length;
  const btn = byId('notifierSaveBarErrors');
  btn.style.display = onPage ? '' : 'none';
  btn.textContent = `${onPage} ${onPage === 1 ? 'problem' : 'problems'}: show the first`;
  // A problem in a setting this page has no field for is named here.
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
  const before = state.errors.size;
  state.rawErrors = Array.isArray(list) ? list : [];
  state.errors = errorsByPath(state.rawErrors);
  applyErrors();
  renderSaveBar();
  // Said once when the count changes: the messages under the fields are not
  // read out as they appear.
  const n = state.errors.size;
  if (n !== before) byId('notifierErrorLive').textContent = n ? `${n} ${n === 1 ? 'problem' : 'problems'} in the draft. The first: ${[...state.errors.values()][0].join(', ')}` : 'No problem left in the draft.';
}

// applyErrors writes each message under its field (a wrapper with data-path)
// and marks the field's controls; the tabs that hold a problem get a dot.
function applyErrors() {
  document.querySelectorAll('.nt-layout [data-path]').forEach((wrap) => {
    const msgs = state.errors.get(wrap.dataset.path) || [];
    const box = wrap.querySelector('.det-error');
    if (box) {
      box.textContent = msgs.join(' · ');
      if (!box.id) box.id = `nterr${++idSeq}`;
    }
    wrap.querySelectorAll('input, select, textarea').forEach((c) => {
      if (msgs.length) {
        c.setAttribute('aria-invalid', 'true');
        if (box) c.setAttribute('aria-describedby', box.id);
      } else {
        c.removeAttribute('aria-invalid');
        if (box && c.getAttribute('aria-describedby') === box.id) c.removeAttribute('aria-describedby');
      }
    });
  });
  const bad = new Set([...state.errors.keys()].map((p) => errorTarget(p).tab));
  byId('notifierTabs').querySelectorAll('button').forEach((b) => {
    const has = bad.has(b.dataset.tab);
    b.classList.toggle('nt-bad', has);
    b.title = has ? 'This section has a problem' : '';
    // In words too: the mark alone is a coloured dot.
    let word = b.querySelector('.det-sr');
    if (has && !word) b.append(word = el('span', { class: 'det-sr', text: ' (has a problem)' }));
    if (!has && word) word.remove();
  });
}

// jumpToFirstError: to the first problem that has a field. False when none
// has one (the problem is then named in the save bar and the status line).
function jumpToFirstError() {
  for (const path of state.errors.keys()) {
    const t = errorTarget(path);
    if (!t.tab) continue;
    const wrap = [...document.querySelectorAll('.nt-layout [data-path]')].find((w) => w.dataset.path === t.path);
    if (!wrap) continue;
    setTab(t.tab);
    wrap.querySelector('input, select, textarea')?.focus();
    wrap.scrollIntoView({ block: 'center' });
    return true;
  }
  return false;
}

// The problems that have no field on this page, in words.
function otherErrors() {
  const fields = new Set([...document.querySelectorAll('.nt-layout [data-path]')].map((w) => w.dataset.path));
  return [...state.errors].filter(([p]) => !fields.has(errorTarget(p).path)).map(([p, msgs]) => `${p ? `${p}: ` : ''}${msgs.join(', ')}`);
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
  byId('notifierEnabled').checked = state.loaded && on;
  byId('notifierEnabled').disabled = !state.loaded || state.busy;
  byId('notifierEnabledWord').textContent = !state.loaded ? 'Notifier: not read yet' : on ? 'Notifier on' : 'Notifier off';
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

// The deliveries that failed, newest first, with the channel and the error:
// the Alerts page says THAT a delivery failed, only this log says where and
// why (and it alone holds the test sends).
async function loadFailures() {
  const body = byId('notifierFailuresBody');
  let rows;
  try {
    rows = (await request(`${API}/history?status=error&limit=20`)).rows || [];
  } catch (e) {
    body.replaceChildren(el('tr', {}, el('td', { colspan: '4', class: 'danger-text', text: `The delivery log could not be read: ${e.message}` })));
    return;
  }
  body.replaceChildren();
  for (const r of rows) {
    body.append(el('tr', {}, el('td', { text: fmtWhen(r.time) || r.time || '' }), el('td', { text: r.channel || '—' }), el('td', { text: r.kind || '—' }), el('td', { text: r.error || r.status || '' })));
  }
  if (!rows.length) body.append(el('tr', {}, el('td', { colspan: '4', class: 'muted', text: 'No failed delivery in the log.' })));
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
    await Promise.all([loadRuntime(), loadMetrics(), loadFailures()]);
  } catch (e) {
    recent('clear delivery log', e.message, false);
    showStatus(`The delivery log was not cleared: ${e.message}`, true);
  }
}

// The switch writes ONLY the flag: the request names it alone and the server
// changes that one setting of the file, whatever this page holds.
async function setEnabled(target) {
  if (state.busy || !state.loaded) { renderOverview(); return; }
  state.busy = true;
  const note = byId('notifierEnabledNote');
  note.textContent = 'saving…';
  byId('notifierEnabled').disabled = true;
  try {
    try {
      await request(`${API}/config`, { method: 'PUT', body: JSON.stringify(enabledBody(target)) });
    } catch (e) {
      recent(target ? 'notifier on' : 'notifier off', e.message, false);
      showStatus(`Not saved: ${e.message}`, true);
      return;
    }
    state.saved.notifier.enabled = target;
    state.draft.notifier.enabled = target;
    try {
      await post(`${API}/reload`);
      recent(target ? 'notifier on' : 'notifier off', 'saved and reloaded', true);
      showStatus(target ? 'The notifier is on.' : 'The notifier is off: no alert is sent until it is switched on again.');
    } catch (e) {
      recent(target ? 'notifier on' : 'notifier off', `saved, reload failed: ${e.message}`, false);
      showStatus(`Saved, but the notifier did not reload: ${e.message}`, true);
    }
  } finally {
    state.busy = false;
    note.textContent = '';
    renderOverview();
    renderSaveBar();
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

const typeLabel = (t) => (t === 'slack_webhook' ? 'Slack webhook' : t);

function renderChannels() {
  const host = byId('notifierChannels');
  host.replaceChildren();
  if (!state.draft.channels.length) host.append(el('p', { class: 'muted', text: 'No channel yet: without one, no alert is sent anywhere.' }));
  state.draft.channels.forEach((ch, i) => {
    const base = `channels[${i}]`;
    const card = el('div', { class: `nt-channel${ch.enabled ? '' : ' off'}` });

    const enabled = switchBox(ch.enabled, (on) => (on ? 'On' : 'Off'), (on) => { ch.enabled = on; card.classList.toggle('off', !on); changed(); });
    const enabledBox = enabled.querySelector('input');
    const nameIt = () => enabledBox.setAttribute('aria-label', `Channel ${ch.id || '(no name)'} is on`);
    nameIt();

    const name = textInput(ch.id, 'name');
    name.addEventListener('input', () => {
      ch.id = name.value.trim();
      // The routes that send to this channel follow its new name.
      followRenames(state.draft, state.refs);
      nameIt();
      renderDetectors(); renderTestChannels(); applyErrors(); changed();
    });

    // The type as the file has it: one the page does not know, or none, is
    // shown as it is, never as "sendmail".
    const type = el('select', { class: 'input' });
    if (!ch.type) type.append(el('option', { value: '', text: '(not set)' }));
    else if (!CHANNEL_TYPES.includes(ch.type)) type.append(el('option', { value: ch.type, text: ch.type }));
    for (const t of CHANNEL_TYPES) type.append(el('option', { value: t, text: typeLabel(t) }));
    type.value = ch.type;
    type.addEventListener('change', () => {
      retypeChannel(ch, type.value);
      renderChannels(); renderTestChannels(); applyErrors(); changed();
      // The card was rebuilt: back to its type field.
      byId('notifierChannels').querySelectorAll('.nt-channel')[i]?.querySelector('select')?.focus();
    });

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
      removeChannel(state.draft, state.draft.channels.indexOf(ch), state.refs);
      followRenames(state.draft, state.refs);
      renderChannels(); renderDetectors(); renderTestChannels(); applyErrors(); changed();
      byId('notifierAddChannelBtn').focus();
    }));

    card.append(el('div', { class: 'nt-channel-head' }, field('Name', name, `${base}.id`), field('Type', type, `${base}.type`), enabled,
      el('span', { class: 'toolbar-gap' }), testNote, testBtn, del));

    const grid = el('div', { class: 'nt-grid' });
    for (const f of channelFields(ch.type)) {
      if (f.bool) {
        const wrap = el('div', { class: 'nt-field', 'data-path': `${base}.${f.key}` }, switchBox(Boolean(ch[f.key]), () => f.label, (on) => { ch[f.key] = on; changed(); }));
        if (f.hint) wrap.append(el('p', { class: 'nt-help', text: f.hint }));
        grid.append(wrap);
        continue;
      }
      const input = textInput(f.list ? ch.to.join(', ') : ch[f.key], f.hint, f.secret ? 'password' : 'text');
      input.addEventListener('input', () => {
        if (f.list) ch[f.key] = parseList(input.value); else ch[f.key] = input.value.trim();
        changed();
      });
      const help = f.list ? 'Several addresses: separate them with commas.' : f.secret ? 'Or the name of an environment variable of the daemon, written ${ENV:CFM_SMTP_PASS}.' : '';
      grid.append(field(f.label, input, `${base}.${f.key}`, help));
    }
    card.append(grid);
    host.append(card);
  });
}

function addChannel() {
  // Not a name the routes still use for a channel in the middle of a rename:
  // the new channel would take those routes.
  const ch = newChannel(byId('notifierNewChannelType').value || 'sendmail', [...state.draft.channels.map((c) => c.id), ...state.refs]);
  state.draft.channels.push(ch);
  state.refs.push(ch.id);
  renderChannels(); renderDetectors(); renderTestChannels(); applyErrors(); changed();
  const cards = byId('notifierChannels').querySelectorAll('.nt-channel');
  cards[cards.length - 1]?.querySelector('input')?.select();
  showStatus(`The channel ${ch.id} is added, switched off: fill it in, then switch it on.`);
}

// ── routing ────────────────────────────────────────────────────────────────
// A table cell that takes a field's error; the row sets its data-path.
function cell(...children) {
  return el('td', {}, ...children, el('p', { class: 'det-error' }));
}

function renderDetectors(focusKey = '') {
  const body = byId('notifierDetectorsBody');
  body.replaceChildren();
  const channels = state.draft.channels.map((c) => c.id).filter(Boolean);
  const known = (id) => channels.some((c) => c.toLowerCase() === id.toLowerCase());
  const keys = Object.keys(state.draft.detectors).sort();
  for (const first of keys) {
    // The row's key changes when the route is renamed: the row is relabelled
    // in place then, never rebuilt (a rebuild on blur swallowed the click
    // that caused the blur, and took the focus).
    let key = first;
    const d = state.draft.detectors[key];
    const name = textInput(key, 'waf/sqli or *');
    name.setAttribute('list', 'notifierDetectorKeys');
    const nameCell = cell(name);
    const notify = switchBox(d.notify, (on) => (on ? 'On' : 'Off'), (on) => { d.notify = on; changed(); });
    const checks = el('div', { class: 'nt-checks', role: 'group' });
    const sev = el('select', { class: 'input' });
    const cool = textInput(d.cooldown, 'default');
    const del = el('button', { type: 'button', class: 'btn-quiet btn-sm', text: 'Delete' });
    const cells = { name: nameCell, channels: cell(checks), min_severity: cell(sev), cooldown: cell(cool) };

    const relabel = () => {
      for (const [f, td] of Object.entries(cells)) td.dataset.path = `detectors['${key}'].${f}`;
      name.setAttribute('aria-label', `Detector or alert kind of the route ${key}`);
      notify.querySelector('input').setAttribute('aria-label', `Notify for ${key}`);
      checks.setAttribute('aria-label', `Channels for ${key}`);
      sev.setAttribute('aria-label', `From severity for ${key}`);
      cool.setAttribute('aria-label', `Cooldown for ${key}`);
      del.setAttribute('aria-label', `Delete the route for ${key}`);
    };
    relabel();

    const nameNote = el('p', { class: 'nt-help', role: 'status' });
    nameCell.append(nameNote);
    name.addEventListener('input', () => { nameNote.textContent = ''; });
    name.addEventListener('change', () => {
      // notify.conf keeps the kinds in lower case (they match in any case).
      const next = name.value.trim().toLowerCase();
      const refused = next ? renameRoute(state.draft, key, next) : 'A route needs a detector or a kind.';
      if (refused) {
        // The field shows the key the row has, and says why.
        name.value = key;
        nameNote.textContent = `${refused} This one is still ${key}.`;
        return;
      }
      name.value = next;
      if (next === key) return;
      key = next;
      relabel(); applyErrors(); changed();
    });

    const listed = [...channels, ...d.channels.filter((id) => !known(id))];
    for (const id of listed) {
      const box = el('input', { type: 'checkbox' });
      box.checked = d.channels.some((x) => x.toLowerCase() === id.toLowerCase());
      box.addEventListener('change', () => {
        d.channels = d.channels.filter((x) => x.toLowerCase() !== id.toLowerCase());
        if (box.checked) d.channels.push(id);
        changed();
      });
      checks.append(el('label', {}, box, known(id) ? id : `${id} (no such channel)`));
    }
    if (!listed.length) checks.append(el('span', { class: 'muted', text: 'no channel yet' }));
    else checks.title = 'None ticked: every channel that is on';

    sev.append(el('option', { value: '', text: 'any' }));
    const sevs = !d.min_severity || SEVERITIES.includes(d.min_severity) ? SEVERITIES : [...SEVERITIES, d.min_severity];
    for (const s of sevs) sev.append(el('option', { value: s, text: s }));
    sev.value = d.min_severity || '';
    sev.addEventListener('change', () => { d.min_severity = sev.value; changed(); });

    cool.addEventListener('input', () => { d.cooldown = cool.value.trim(); changed(); });

    del.addEventListener('click', () => {
      delete state.draft.detectors[key];
      renderDetectors(); applyErrors(); changed();
      byId('notifierAddDetectorBtn').focus();
    });

    body.append(el('tr', {}, nameCell, el('td', {}, notify), cells.channels, cells.min_severity, cells.cooldown, el('td', {}, del)));
    if (focusKey === key) name.select();
  }
  if (!keys.length) body.append(el('tr', {}, el('td', { colspan: '6', class: 'muted', text: 'No route: every alert goes to every channel that is on.' })));
}

function addDetector() {
  const key = hasRoute(state.draft, '*') ? uniqueName('kind/name', Object.keys(state.draft.detectors)) : '*';
  setRoute(state.draft, key, { notify: true, channels: [], min_severity: '', cooldown: '' });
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
// [input id, section, key, 'int' for a whole number (empty = 0 = not set)]
const TEMPLATE_INPUTS = [
  ['notifierSubjectTemplate', 'notifier', 'subject_template'], ['notifierBodyTemplate', 'notifier', 'body_template'],
  ['notifierDedupeKey', 'dedupe', 'key'], ['notifierDedupeCooldown', 'dedupe', 'cooldown'], ['notifierDefaultCooldown', 'notifier', 'default_cooldown'],
  ['notifierHostname', 'notifier', 'hostname_override'], ['notifierRateLimit', 'notifier', 'rate_limit_per_min', 'int'],
  ['notifierMaxEntries', 'notifier', 'max_entries', 'int'], ['notifierMaxAge', 'notifier', 'max_age'],
];

function renderTemplateFields() {
  for (const [id, root, key] of TEMPLATE_INPUTS) byId(id).value = state.draft[root][key] || '';
  renderTemplatePreview();
}

function readTemplateInput(input, kind) {
  if (kind !== 'int') return input.value;
  const text = input.value.trim();
  // Anything but a whole number goes as -1, which the server's check refuses
  // under this field (0 would read as "not set" and save without a word).
  return !text ? 0 : /^\d{1,15}$/.test(text) ? Number(text) : -1;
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
    // A test send is in the delivery log: the counters and the failures follow.
    Promise.all([loadMetrics(), loadFailures()]).catch(() => {});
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
        el('span', { class: 'det-sr', text: l.kind === '+' ? 'added: ' : l.kind === '-' ? 'removed: ' : '' }), l.text === '' ? ' ' : maskSecret(l.text)));
    }
  }
}

// While the draft is checked and previewed the page takes no input: what is
// reviewed is what is saved, and a key typed in between would be in neither.
async function openSave() {
  if (state.busy || modalOpen || !state.loaded) return;
  state.busy = true;
  const shell = document.querySelector('.shell');
  const opener = document.activeElement;
  shell.setAttribute('inert', '');
  let diff;
  let fail = '';
  try {
    if (!(await validate())) fail = 'invalid';
    else {
      state.reviewed = JSON.stringify({ config: state.draft });
      diff = (await request(`${API}/preview`, { method: 'POST', body: state.reviewed })).diff;
    }
  } catch (e) {
    fail = `The draft could not be checked or previewed: ${e.message}`;
  } finally {
    state.busy = false;
    shell.removeAttribute('inert');
  }
  if (fail) {
    // A problem with no field on this page cannot be jumped to: say it.
    if (fail !== 'invalid') showStatus(fail, true);
    else if (jumpToFirstError()) return;
    else showStatus(`Not saved: ${otherErrors().join(' · ') || 'the draft has a problem'}`, true);
    opener?.focus?.();
    return;
  }
  renderDiff(diff);
  byId('notifierSaveError').textContent = '';
  setModal('notifierSaveModal', true, 'notifierSaveConfirmBtn', opener);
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
    takeConfig(JSON.parse(state.reviewed).config);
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
  // Nothing is edited before the file was read.
  document.querySelectorAll('.nt-panel[data-edit]').forEach((p) => { p.inert = !state.loaded; });
  renderOverview(); renderChannels(); renderDetectors(); renderTemplateFields(); renderTestChannels(); applyErrors(); renderSaveBar();
}

// takeConfig: cfg is what the file holds now; the draft starts from it.
function takeConfig(cfg) {
  state.saved = normalizeConfig(cfg);
  state.draft = normalizeConfig(state.saved);
  state.refs = channelRefs(state.draft);
  state.loaded = true;
  state.validateSeq++;
  setErrors([]);
  renderAll();
}

async function loadConfig() {
  const payload = await request(`${API}/config`);
  if (!payload.config || typeof payload.config !== 'object') throw new Error('the answer holds no config');
  state.path = payload.path || '';
  takeConfig(payload.config);
}

async function loadAll() {
  await loadConfig();
  const rest = await Promise.allSettled([loadRuntime(), loadMetrics(), loadBackups(), loadFailures()]);
  const failed = rest.find((r) => r.status === 'rejected');
  if (failed) showStatus(`Part of the page could not be loaded: ${failed.reason?.message || failed.reason}`, true);
}

function discard() {
  takeConfig(state.saved);
  showStatus('The edits are dropped.');
}

function init() {
  const types = byId('notifierNewChannelType');
  for (const t of CHANNEL_TYPES) types.append(el('option', { value: t, text: t === 'slack_webhook' ? 'Slack webhook' : t }));

  byId('notifierTabs').addEventListener('click', (e) => { const t = e.target.closest('button')?.dataset.tab; if (t) setTab(t); });
  window.addEventListener('hashchange', () => setTab(tabFromHash(location.hash), false));

  byId('notifierAddChannelBtn').addEventListener('click', addChannel);
  byId('notifierAddDetectorBtn').addEventListener('click', addDetector);
  for (const [id, root, key, kind] of TEMPLATE_INPUTS) byId(id).addEventListener('input', (e) => { state.draft[root][key] = readTemplateInput(e.target, kind); changed(); });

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
    if (modalOpen || state.busy) return;
    askConfirm('Switch the notifier off?', 'No alert is sent by mail or Slack while it is off. Alerts are still recorded on the Alerts page. This is saved and applied now.', 'Switch off', () => setEnabled(false));
  });
  byId('notifierRefreshMetrics').addEventListener('click', () => Promise.all([loadMetrics(), loadRuntime(), loadFailures()]).catch((e) => showStatus(`The counters could not be read: ${e.message}`, true)));
  byId('notifierTruncateBtn').addEventListener('click', truncateLog);
  byId('notifierRunTestBtn').addEventListener('click', runTestFromTab);

  window.addEventListener('beforeunload', (e) => { if (isDirty()) { e.preventDefault(); e.returnValue = ''; } });
  setInterval(renderMetricsMeta, 15000);

  setTab(tabFromHash(location.hash), false);
  renderRecent();
  renderAll();
  loadAll().catch((e) => showStatus(`The notifier config could not be loaded: ${e.message}`, true));
  loadKindHints();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
else init();
