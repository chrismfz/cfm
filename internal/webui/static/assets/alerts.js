// Alerts page: the node's alert store (GET /api/v1/alerts, /alerts/overview,
// /alerts/summary, /alerts/stats). The filters live in the URL hash, so a
// view can be shared and Back returns to the previous one; what needs no DOM
// is in alerts-model.js.
// Every value from the store is written with textContent, never as HTML: rows
// carry attacker-controlled text (URIs, user agents, PTRs).
import { autoRefresh } from "./shared/auto-refresh.js";
import {
  HOUR_CHOICES, NOT_DELIVERED, GROUP_DIMS, FILTER_FIELDS, groupLabel, normalizeFilters,
  filtersFromHash, filtersToHash, apiQuery, filterChips, withoutFilter, withFilter, withHours,
  clearedFilters, drillInto, fmtTTL, actionText, bucketStep, timeBuckets, alertAsText,
} from './alerts-model.js';

const API = '/cfm-admin/api/v1/alerts';
const REFRESH_MS = 15000;
const ROWS_PER_PAGE = 100;
const SEG_GROUPS = ['kind', 'ip', 'country', 'asn'];

// filters: the one source of what is shown (alerts-model's shape).
// pending / pendingAppend: a refresh or a "Load more" asked for while a load
// was running, run when it finishes. openRow: the alert in the drawer.
// sparkSeq: the newest bars request, so an older answer is dropped.
// refocusCat: the category chip to focus again once the chips are redrawn.
const state = {
  filters: normalizeFilters({}), cursor: '', rows: [], live: false,
  loading: false, pending: false, pendingAppend: false, openRow: null, overview: null,
  sparkSeq: 0, refocusCat: null,
};
const byId = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function request(path) {
  return fetch(path, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
    .then(async (res) => {
      const payload = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(payload.error || `Request failed (${res.status})`);
      return payload;
    });
}

// The status line stays in the page (empty when there is nothing to say): a
// live region that is hidden when its text arrives is not announced.
function showStatus(msg, bad = false) {
  const p = byId('alertsStatus');
  p.textContent = msg || '';
  p.classList.toggle('bad', Boolean(msg) && bad);
}

// ── formatting ─────────────────────────────────────────────────────────────
function sameDay(a, b) {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

function fmtTime(unix) {
  if (!unix) return '—';
  const d = new Date(unix * 1000);
  const time = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  if (sameDay(d, new Date())) return time;
  return `${d.toLocaleDateString(undefined, { month: 'short', day: '2-digit' })} ${time}`;
}

function fmtNum(n) { return Number(n || 0).toLocaleString(); }

function fmtBytes(n) {
  const u = ['B', 'KB', 'MB', 'GB'];
  let v = Number(n || 0); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}

function deliveryPill(d) {
  const cls = d === 'notified' ? 'pill ok' : d === 'send_failed' ? 'pill danger'
    : (d === 'deduped' || d === 'muted' || d === 'below_severity') ? 'pill' : 'pill warn';
  return el('span', String(d || '—').replaceAll('_', ' '), cls);
}

function severityClass(s) {
  return s === 'critical' ? 'pill danger' : s === 'warning' ? 'pill warn' : 'pill info';
}

// The row dot's class: only a severity the stylesheet knows (the value comes
// from the store, and a class name is not a place for free text).
function dotClass(s) {
  return ['critical', 'warning', 'info'].includes(s) ? `al-dot ${s}` : 'al-dot';
}

// ── filters ────────────────────────────────────────────────────────────────
// setFilters is every user-driven change: it writes a history entry (Back
// returns to the previous view) and reloads.
function setFilters(next) {
  state.filters = normalizeFilters(next);
  const hash = filtersToHash(state.filters);
  if (hash !== location.hash.slice(1)) history.pushState(null, '', hash ? `#${hash}` : location.pathname + location.search);
  closeDetail(false);
  renderControls();
  refresh();
}

function groupDims() { return String(state.filters.group_by || '').split(',').filter(Boolean); }

function setGroup(first, second) {
  const dims = [first, second].filter(Boolean);
  setFilters({ ...state.filters, group_by: dims.join(',') });
}

function renderControls() {
  const f = state.filters;
  byId('alertsHours').querySelectorAll('button').forEach((b) => {
    b.setAttribute('aria-pressed', String(!f.from && b.dataset.hours === f.hours));
  });
  const q = byId('alertsQuery');
  if (document.activeElement !== q) q.value = f.q || '';

  const chips = byId('alertsChips');
  chips.replaceChildren();
  const list = filterChips(f, fmtTime).filter((c) => c.key !== 'q');
  for (const c of list) {
    const chip = el('span', null, 'al-chip');
    chip.appendChild(el('span', c.label));
    const x = el('button', '×');
    x.type = 'button';
    x.setAttribute('aria-label', `Remove the filter ${c.label}`);
    x.addEventListener('click', () => { setFilters(withoutFilter(state.filters, c.key)); byId('alertsAddField').focus(); });
    chip.appendChild(x);
    chips.appendChild(chip);
  }
  byId('alertsClearBtn').style.display = list.length || f.q ? '' : 'none';

  const [g1 = '', g2 = ''] = groupDims();
  byId('alertsGroupSeg').querySelectorAll('button').forEach((b) => {
    b.setAttribute('aria-pressed', String(b.dataset.group === g1));
  });
  byId('alertsGroupMore').value = SEG_GROUPS.includes(g1) ? '' : g1;
  const second = byId('alertsGroup2');
  second.replaceChildren(el('option', 'nothing'));
  second.firstChild.value = '';
  for (const d of GROUP_DIMS) {
    if (d === g1 || d === 'hour' || d === 'day') continue;
    const o = el('option', groupLabel(d));
    o.value = d;
    second.appendChild(o);
  }
  second.value = g2;
  const showSecond = g1 !== '';
  second.style.display = showSecond ? '' : 'none';
  byId('alertsGroup2Label').style.display = showSecond ? '' : 'none';
}

// "Add filter": pick a field, then its value.
function openAddForm(key) {
  const field = FILTER_FIELDS.find((x) => x.key === key);
  const form = byId('alertsAddForm');
  if (!field) { form.style.display = 'none'; return; }
  byId('alertsAddLabel').textContent = field.label;
  const host = byId('alertsAddValueHost');
  let input;
  if (field.options) {
    input = el('select', null, 'input');
    for (const o of field.options) {
      const opt = el('option', o.replaceAll('_', ' '));
      opt.value = o;
      input.appendChild(opt);
    }
    if (state.filters[key] && field.options.includes(state.filters[key])) input.value = state.filters[key];
  } else {
    input = el('input', null, 'input');
    input.type = 'text';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.placeholder = field.hint || '';
    input.value = state.filters[key] && state.filters[key] !== '-' ? state.filters[key] : '';
  }
  input.id = 'alertsAddValue';
  input.setAttribute('aria-label', `${field.label} value`);
  host.replaceChildren(input);
  form.dataset.key = key;
  form.style.display = '';
  input.focus();
}

function closeAddForm() {
  byId('alertsAddForm').style.display = 'none';
  byId('alertsAddField').value = '';
}

// ── data loads ─────────────────────────────────────────────────────────────
async function loadStats() {
  const info = byId('alertsStoreInfo');
  try {
    const st = await request(`${API}/stats`);
    const days = Math.round((st.max_age_sec || 0) / 86400);
    info.textContent = `${fmtNum(st.rows)} stored · ${fmtBytes(st.size_bytes)} · kept ${days} days`;
    info.title = `${st.path}\nwritten since start: ${fmtNum(st.written_since_start)}\ndropped since start: ${fmtNum(st.dropped_since_start)}\nmax rows: ${fmtNum(st.max_rows)}`;
    if (st.dropped_since_start > 0) info.textContent += ` · ${fmtNum(st.dropped_since_start)} dropped`;
  } catch (e) {
    info.textContent = 'alert store unavailable';
  }
}

function setStat(valueId, cardId, main, sub, enabled) {
  const v = byId(valueId);
  v.replaceChildren(document.createTextNode(main));
  v.parentElement.querySelector('.al-stat-sub')?.remove();
  if (sub) v.after(el('div', sub, 'al-stat-sub'));
  v.title = sub ? `${main} ${sub}` : main;
  if (cardId) byId(cardId).disabled = !enabled;
}

// One request for the header: tallies, top kind/country and the category
// counts (counted without the category filter, so every chip keeps its number).
async function loadOverview(f) {
  const ov = await request(`${API}/overview?${apiQuery(f)}`);
  state.overview = ov;
  const row = byId('alertsCategoryChips');
  row.replaceChildren();
  let all = 0;
  for (const g of ov.categories || []) all += g.count;
  const addChip = (text, cat) => {
    const on = (f.category || '') === cat;
    const chip = el('button', text, `chip${on ? ' on' : ''}`);
    chip.type = 'button';
    chip.setAttribute('aria-pressed', String(on));
    chip.addEventListener('click', () => {
      state.refocusCat = cat;
      setFilters(withFilter(state.filters, 'category', on ? '' : cat));
    });
    row.appendChild(chip);
    // The chips were just rebuilt: the one that was clicked keeps the focus.
    if (state.refocusCat === cat) { state.refocusCat = null; chip.focus(); }
  };
  addChip(`All · ${fmtNum(all)}`, '');
  for (const g of ov.categories || []) {
    const cat = g.key.category || 'OTHER';
    addChip(`${cat} · ${fmtNum(g.count)}`, cat);
  }
  byId('alertsTotal').textContent = fmtNum(ov.total);
  byId('alertsDistinctIPs').textContent = fmtNum(ov.distinct_ips);
  const k = ov.top_kind;
  setStat('alertsTopKind', 'alertsTopKindCard', k?.key?.kind || '—', k ? `${fmtNum(k.count)} alerts` : '', Boolean(k?.key?.kind));
  const c = ov.top_country;
  setStat('alertsTopCountry', 'alertsTopCountryCard', c ? (c.label || c.key.country || 'unknown') : '—', c ? `${fmtNum(c.count)} alerts` : '', Boolean(c?.key?.country));
  setStat('alertsNotMailed', 'alertsNotMailedCard', fmtNum(ov.not_notified), '', Number(ov.not_notified) > 0);
  state.refocusCat = null;
  return ov;
}

// A failed load leaves nothing that reads as a result: no tallies, no rows,
// no "Load more" for a list that is not there.
function showNothing() {
  state.overview = null;
  state.rows = [];
  state.cursor = '';
  state.refocusCat = null;
  state.sparkSeq++;
  byId('alertsTotal').textContent = '—';
  byId('alertsDistinctIPs').textContent = '—';
  setStat('alertsTopKind', 'alertsTopKindCard', '—', '', false);
  setStat('alertsTopCountry', 'alertsTopCountryCard', '—', '', false);
  setStat('alertsNotMailed', 'alertsNotMailedCard', '—', '', false);
  clearSpark('The chart is not loaded.');
  byId('alertsCategoryChips').replaceChildren();
  byId('alertsRowsBody').replaceChildren();
  byId('alertsGroupsBody').replaceChildren();
  byId('alertsMoreBtn').style.display = 'none';
  byId('alertsRowsInfo').textContent = '';
}

function clearSpark(label) {
  const host = byId('alertsSpark');
  host.replaceChildren();
  host.setAttribute('aria-label', label);
}

// The bars: the matching alerts per hour (per day past 7 days) over the window.
// An answer that is no longer the newest request's is dropped (a slow 30 day
// read must not draw over the 1 hour view asked for after it).
async function loadSpark(f, ov) {
  const seq = ++state.sparkSeq;
  const from = Number(ov.from || 0);
  const to = Number(ov.to || 0) || Math.floor(Date.now() / 1000);
  const host = byId('alertsSpark');
  if (!from || to <= from) { clearSpark('No alerts in this window.'); return; }
  const step = bucketStep(from, to);
  let sum;
  try {
    sum = await request(`${API}/summary?${apiQuery(f, { group_by: step, top: '500' })}`);
  } catch (e) {
    if (seq === state.sparkSeq) clearSpark('The chart could not be loaded.');
    return;
  }
  if (seq !== state.sparkSeq) return;
  const size = step === 'day' ? 86400 : 3600;
  const buckets = timeBuckets(sum.groups, from, to, step);
  const peak = buckets.reduce((m, b) => Math.max(m, b.count), 0);
  byId('alertsSparkTitle').textContent = step === 'day' ? 'Per day' : 'Per hour';
  host.replaceChildren();
  host.classList.toggle('dense', buckets.length > 100);
  let peakAt = 0;
  for (const b of buckets) {
    const bar = el('span', null, b.count ? '' : 'zero');
    if (b.count) {
      bar.style.height = `${Math.max(8, Math.round((b.count / peak) * 100))}%`;
      bar.title = `${fmtTime(b.from)}: ${fmtNum(b.count)}`;
      // The first bucket starts before the window and, with a from/to, the
      // last ends after it: the click shows what the bar counted, no more.
      const lo = Math.max(b.from, from);
      const hi = Number(ov.to || 0) ? Math.min(b.from + size, to) : b.from + size;
      bar.addEventListener('click', () => setFilters({ ...state.filters, from: String(lo), to: String(hi) }));
      if (b.count === peak) peakAt = b.from;
    }
    host.appendChild(bar);
  }
  host.setAttribute('aria-label', peak ? `Alerts ${step === 'day' ? 'per day' : 'per hour'}: the busiest had ${fmtNum(peak)}, at ${fmtTime(peakAt)}.` : 'No alerts in this window.');
}

function emptyRow(body, cols) {
  const row = el('tr');
  const hasFilters = filterChips(state.filters).length > 0;
  const td = el('td', hasFilters ? 'No alerts match these filters.' : 'No alerts in this window.', 'muted');
  td.colSpan = cols;
  row.style.cursor = 'default';
  row.appendChild(td);
  body.appendChild(row);
}

async function loadGroups(f) {
  const dims = groupDims();
  const sum = await request(`${API}/summary?${apiQuery(f, { group_by: dims.join(','), top: '200' })}`);
  const used = sum.group_by || dims;
  const tr = el('tr');
  for (const d of used) tr.appendChild(el('th', groupLabel(d)));
  for (const h of ['Alerts', 'Distinct IPs', 'First', 'Last']) tr.appendChild(el('th', h));
  byId('alertsGroupsHead').replaceChildren(tr);
  const body = byId('alertsGroupsBody');
  body.replaceChildren();
  for (const g of sum.groups || []) {
    const row = el('tr');
    const open = () => setFilters(drillInto(state.filters, used, g.key));
    used.forEach((d, i) => {
      let v = g.key[d];
      if (d === 'asn' && v === '0') v = '';
      let text = v || 'none';
      if (d === 'hour') text = fmtTime(Math.floor(Date.parse(v) / 1000));
      if ((d === 'asn' || d === 'country') && g.label && used[0] === d) text = `${v || 'none'} · ${g.label}`;
      const td = el('td');
      if (i === 0) {
        const btn = el('button', text, 'al-rowbtn');
        btn.type = 'button';
        btn.title = 'Show the alerts of this group';
        btn.addEventListener('click', (e) => { e.stopPropagation(); open(); });
        td.appendChild(btn);
      } else td.textContent = text;
      row.appendChild(td);
    });
    row.appendChild(el('td', fmtNum(g.count)));
    row.appendChild(el('td', fmtNum(g.distinct_ips)));
    row.appendChild(el('td', fmtTime(g.first_unix)));
    row.appendChild(el('td', fmtTime(g.last_unix)));
    row.addEventListener('click', open);
    body.appendChild(row);
  }
  if (!(sum.groups || []).length) emptyRow(body, used.length + 4);
  const n = (sum.groups || []).length;
  byId('alertsRowsInfo').textContent = sum.truncated ? 'The 200 largest groups' : `${fmtNum(n)} ${n === 1 ? 'group' : 'groups'}`;
}

async function loadRows(f, append) {
  const extra = { limit: String(ROWS_PER_PAGE) };
  if (append && state.cursor) extra.cursor = state.cursor;
  const page = await request(`${API}?${apiQuery(f, extra)}`);
  if (!append) state.rows = [];
  const firstNew = state.rows.length;
  state.rows.push(...(page.rows || []));
  state.cursor = page.next_cursor || '';
  renderRows();
  byId('alertsMoreBtn').style.display = page.has_more ? '' : 'none';
  const total = Number(state.overview?.total || 0);
  byId('alertsRowsInfo').textContent = total > state.rows.length
    ? `${fmtNum(state.rows.length)} of ${fmtNum(total)} shown`
    : `${fmtNum(state.rows.length)} shown`;
  // After "Load more", the keyboard continues at the first new row, unless
  // the operator has moved on to something else meanwhile.
  const at = document.activeElement;
  if (append && (!at || at === document.body || at === byId('alertsMoreBtn'))) {
    byId('alertsRowsBody').querySelectorAll('.al-rowbtn')[firstNew]?.focus();
  }
}

function rowKey(r) { return `${r.id ?? ''}|${r.ts_unix}|${r.event_id ?? ''}|${r.ip ?? ''}|${r.kind}`; }

function renderRows() {
  const body = byId('alertsRowsBody');
  body.replaceChildren();
  const openKey = state.openRow ? rowKey(state.openRow) : '';
  for (const r of state.rows) {
    const row = el('tr');
    if (openKey && rowKey(r) === openKey) row.className = 'is-open';
    const time = el('td');
    const btn = el('button', fmtTime(r.ts_unix), 'al-rowbtn');
    btn.type = 'button';
    btn.setAttribute('aria-label', `${fmtTime(r.ts_unix)}, ${r.kind}${r.ip ? `, ${r.ip}` : ''}: open the alert`);
    btn.addEventListener('click', (e) => { e.stopPropagation(); showDetail(r); });
    time.appendChild(btn);
    row.appendChild(time);

    const kind = el('td');
    const dot = el('span', null, dotClass(r.severity));
    dot.setAttribute('aria-hidden', 'true');
    kind.append(dot, el('span', r.kind, 'mono'));
    if (r.severity) kind.appendChild(el('span', r.severity, 'al-sub'));
    row.appendChild(kind);

    const client = el('td');
    client.appendChild(el('span', r.ip || '—', 'mono'));
    const where = [r.country_iso, r.asn].filter(Boolean).join(' · ');
    if (where) {
      const sub = el('span', where, 'al-sub');
      sub.title = r.country || '';
      client.appendChild(sub);
    }
    row.appendChild(client);

    row.appendChild(el('td', r.vhost || ''));
    const reason = el('td');
    const text = el('div', r.reason || '', 'al-reason');
    text.title = r.reason || '';
    reason.appendChild(text);
    if (Number(r.count) > 1) reason.appendChild(el('span', `${fmtNum(r.count)} hits`, 'al-sub'));
    row.appendChild(reason);
    row.appendChild(el('td', actionText(r)));
    const del = el('td');
    del.appendChild(deliveryPill(r.delivery));
    row.appendChild(del);
    row.addEventListener('click', () => { if (!String(window.getSelection())) showDetail(r); });
    body.appendChild(row);
  }
  if (!state.rows.length) emptyRow(body, 7);
}

// ── the alert drawer ───────────────────────────────────────────────────────
const DELIVERY_TEXT = {
  notified: 'A channel accepted it.',
  send_failed: 'Every channel refused it or failed.',
  deduped: 'Not sent: the same alert was sent within the cooldown.',
  notifier_off: 'Not sent: the notifier is off.',
  no_channels: 'Not sent: no channel is configured for it.',
  muted: 'Not sent: muted.',
  below_severity: 'Not sent: below the severity this detector notifies at.',
  queue_full: 'Not sent: the notifier queue was full.',
};

function showDetail(r) {
  state.openRow = r;
  byId('alertsDetailTitle').textContent = r.kind || 'Alert';
  const sev = byId('alertsDetailSeverity');
  sev.textContent = r.severity || '';
  sev.className = severityClass(r.severity);
  sev.style.display = r.severity ? '' : 'none';
  const act = actionText(r);
  byId('alertsDetailLead').textContent = [new Date(r.ts_unix * 1000).toLocaleString(), act, String(r.delivery || '').replaceAll('_', ' ')].filter(Boolean).join(' · ');
  const meta = byId('alertsDetailMeta');
  meta.replaceChildren();
  const fields = [
    ['Category', r.category],
    ['Client', [r.ip, [r.country, r.country_iso && r.country_iso !== r.country ? `(${r.country_iso})` : ''].filter(Boolean).join(' '), r.asn].filter(Boolean).join(' · ')],
    ['PTR', r.ptr], ['Vhost', r.vhost],
    ['Reason', r.reason], ['Hits', Number(r.count) > 1 ? fmtNum(r.count) : ''], ['Action', act],
    ['Delivery', r.delivery], ['Section', r.section], ['Event id', r.event_id], ['Time (UTC)', r.time],
  ];
  for (const [k, v] of fields) {
    if (!String(v ?? '').trim()) continue;
    meta.append(el('dt', k), el('dd', v));
  }
  byId('alertsOnlyIP').style.display = r.ip ? '' : 'none';
  byId('alertsOnlyKind').style.display = r.kind ? '' : 'none';
  byId('alertsCopyNote').textContent = '';
  byId('alertsDetailSamples').textContent = (r.samples || []).join('\n') || '(none)';
  byId('alertsDetailDelivery').textContent = DELIVERY_TEXT[r.delivery] || String(r.delivery || '—');
  byId('alertsDetailExtra').textContent = r.extra && Object.keys(r.extra).length ? JSON.stringify(r.extra, null, 2) : '(none)';
  const drawer = byId('alertsDetail');
  drawer.style.display = '';
  document.body.classList.add('al-drawer-open');
  drawer.scrollTop = 0;
  drawer.focus();
  byId('alertsRowsBody').querySelectorAll('tr').forEach((tr, i) => tr.classList.toggle('is-open', state.rows[i] === r));
}

// The focus goes back to the alert's row as it is now: a Live tick may have
// redrawn the table since the drawer opened, so the button it was opened
// from can be gone.
function closeDetail(refocus = true) {
  if (!state.openRow) return;
  byId('alertsDetail').style.display = 'none';
  document.body.classList.remove('al-drawer-open');
  const key = rowKey(state.openRow);
  state.openRow = null;
  byId('alertsRowsBody').querySelectorAll('tr.is-open').forEach((tr) => tr.classList.remove('is-open'));
  if (!refocus) return;
  const i = state.rows.findIndex((r) => rowKey(r) === key);
  const btn = i >= 0 ? byId('alertsRowsBody').querySelectorAll('.al-rowbtn')[i] : null;
  (btn || byId('alertsQuery')).focus();
}

async function copyAlert() {
  const note = byId('alertsCopyNote');
  try {
    await navigator.clipboard.writeText(alertAsText(state.openRow));
    note.textContent = 'Copied.';
  } catch (e) {
    note.textContent = 'The browser did not allow the copy.';
  }
}

// ── orchestration ──────────────────────────────────────────────────────────
// A refresh asked for while one is loading runs right after it, with the
// filters as they are then — dropping it left the table showing data for the
// previous filters under the new selection.
// stats: the store-size line reads the whole table, so live ticks skip it; it
// loads on page load and on a manual refresh.
async function refresh({ append = false, stats = true } = {}) {
  if (state.loading) {
    if (append) state.pendingAppend = true;
    else state.pending = true;
    return;
  }
  state.loading = true;
  const f = state.filters;
  try {
    if (!append) {
      const [, ov] = await Promise.all([stats ? loadStats() : null, loadOverview(f)]);
      // The bars are a second read of the same rows, not waited for: a
      // failure there must not hide the list.
      loadSpark(f, ov).catch(() => clearSpark('The chart could not be loaded.'));
    }
    const grouped = groupDims().length > 0;
    byId('alertsGroupsWrap').style.display = grouped ? '' : 'none';
    byId('alertsRowsWrap').style.display = grouped ? 'none' : '';
    if (grouped) {
      state.rows = [];
      byId('alertsMoreBtn').style.display = 'none';
      await loadGroups(f);
    } else {
      await loadRows(f, append);
    }
    showStatus('');
  } catch (e) {
    if (!append) showNothing();
    showStatus(`Could not load the alerts: ${e.message || e}`, true);
  } finally {
    state.loading = false;
    // a full refresh replaces the rows, so it supersedes a pending "Load more"
    if (state.pending) {
      state.pending = false;
      state.pendingAppend = false;
      refresh();
    } else if (state.pendingAppend) {
      state.pendingAppend = false;
      refresh({ append: true });
    }
  }
}

// A tick reloads the first page, so it waits while the operator has paged
// further with "Load more", has an alert open, or has the keyboard inside
// what it would redraw (the tables, the category chips), rather than moving
// the rows under them. It never queues behind a running load either: a
// store slower than the interval would otherwise reload without pause.
const live = autoRefresh(() => {
  if (state.loading || state.openRow || state.rows.length > ROWS_PER_PAGE) return;
  const at = document.activeElement;
  if (at && ['alertsRowsWrap', 'alertsGroupsWrap', 'alertsCategoryChips'].some((id) => byId(id).contains(at))) return;
  return refresh({ stats: false });
}, REFRESH_MS);

function setLive(on) {
  state.live = on;
  if (on) live.start(); else live.stop();
  const btn = byId('alertsLive');
  btn.setAttribute('aria-pressed', String(on));
  btn.textContent = on ? 'Live · 15 s' : 'Live';
}

function fromLocation() {
  state.filters = filtersFromHash(location.hash);
  closeDetail(false);
  // Also when the field has the focus (renderControls leaves it alone then):
  // after Back it must show the search of the view that is back.
  byId('alertsQuery').value = state.filters.q || '';
  renderControls();
  refresh();
}

function init() {
  const add = byId('alertsAddField');
  const first = el('option', '+ Add filter');
  first.value = '';
  add.appendChild(first);
  for (const fld of FILTER_FIELDS) {
    if (fld.key === 'category') continue; // the category chips below set it
    const o = el('option', fld.label);
    o.value = fld.key;
    add.appendChild(o);
  }
  const more = byId('alertsGroupMore');
  const m0 = el('option', 'More…');
  m0.value = '';
  more.appendChild(m0);
  for (const d of GROUP_DIMS) {
    if (SEG_GROUPS.includes(d)) continue;
    const o = el('option', groupLabel(d));
    o.value = d;
    more.appendChild(o);
  }

  byId('alertsHours').addEventListener('click', (e) => {
    const h = e.target.closest('button')?.dataset.hours;
    if (HOUR_CHOICES.includes(h)) setFilters(withHours(state.filters, h));
  });
  byId('alertsGroupSeg').addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const g = b.dataset.group;
    setGroup(g, g ? groupDims()[1] : '');
  });
  more.addEventListener('change', () => { if (more.value) setGroup(more.value, groupDims()[1] === more.value ? '' : groupDims()[1]); else renderControls(); });
  byId('alertsGroup2').addEventListener('change', (e) => setGroup(groupDims()[0], e.target.value));

  const q = byId('alertsQuery');
  const applySearch = () => { if ((state.filters.q || '') !== q.value.trim()) setFilters(withFilter(state.filters, 'q', q.value)); };
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') applySearch(); });
  q.addEventListener('search', applySearch); // the field's own clear button
  q.addEventListener('blur', applySearch);

  add.addEventListener('change', () => openAddForm(add.value));
  byId('alertsAddForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const key = e.currentTarget.dataset.key;
    const value = byId('alertsAddValue')?.value || '';
    closeAddForm();
    if (value.trim()) setFilters(withFilter(state.filters, key, value));
    add.focus();
  });
  byId('alertsAddCancel').addEventListener('click', () => { closeAddForm(); add.focus(); });
  byId('alertsClearBtn').addEventListener('click', () => { q.value = ''; setFilters(clearedFilters(state.filters)); });

  byId('alertsTopKindCard').addEventListener('click', () => { const k = state.overview?.top_kind?.key?.kind; if (k) setFilters(withFilter(state.filters, 'kind', k)); });
  byId('alertsTopCountryCard').addEventListener('click', () => { const c = state.overview?.top_country?.key?.country; if (c) setFilters(withFilter(state.filters, 'country', c)); });
  byId('alertsNotMailedCard').addEventListener('click', () => setFilters(withFilter(state.filters, 'delivery', NOT_DELIVERED)));

  byId('alertsRefreshBtn').addEventListener('click', () => refresh());
  byId('alertsMoreBtn').addEventListener('click', () => refresh({ append: true }));
  byId('alertsLive').addEventListener('click', () => setLive(!state.live));

  byId('alertsDetailClose').addEventListener('click', () => closeDetail());
  // The drawer closes with the filter change, so the focus needs a place.
  const only = (key, value) => { if (value) { setFilters(withFilter(state.filters, key, value)); q.focus(); } };
  byId('alertsOnlyIP').addEventListener('click', () => only('ip', state.openRow?.ip));
  byId('alertsOnlyKind').addEventListener('click', () => only('kind', state.openRow?.kind));
  byId('alertsCopy').addEventListener('click', copyAlert);
  // Escape closes the add-filter form, else the open alert. Not when
  // something else took the key: the quick-search palette, an open list, or
  // a text field (where Escape clears or leaves the field).
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    if (document.querySelector('.palette-backdrop.open')) return;
    if (byId('alertsAddForm').style.display !== 'none') { closeAddForm(); add.focus(); return; }
    if (e.target instanceof Element && e.target.closest('input, select, textarea')) return;
    closeDetail();
  });

  // Back / Forward, and a hash typed or pasted into the address bar.
  window.addEventListener('popstate', fromLocation);
  window.addEventListener('hashchange', () => { if (filtersToHash(state.filters) !== filtersToHash(filtersFromHash(location.hash))) fromLocation(); });

  state.filters = filtersFromHash(location.hash);
  renderControls();
  refresh();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
else init();
