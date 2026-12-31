import { lookupDetectorKeySchema, normalizeSchemaValue, setDetectorKeyTypes, cleanScalar, isCfgDuration, schemaValueError } from './detector-key-schema.js';
import { autoRefresh } from "./shared/auto-refresh.js";
import { runtimeBadge } from './runtime-badge.js';
import { coverageBadge, coverageSummaryItems, unitStateText } from './detector-coverage.js';
import {
  enabledOn, countChanges, sectionId, parseSectionId, sectionState, headerCounts,
  matchesQuery, matchingKeys, splitDuration, joinDuration, DURATION_UNITS, compactDiff,
} from './detectors-model.js';

// The Detectors page: a section list on the left, one section's form on the
// right, and a save bar that appears with the first change. What needs no DOM
// (what changed, a section's state, the filter) is in detectors-model.js.
//
// A value is checked as the daemon reads it (detector-key-schema.js, the type
// table from /detectors/catalog) and its error is shown under its own field.
// Editing a field never re-renders the form (the caret would jump): a row
// updates its own state, then the list and the save bar are redrawn.

const state = {
  original: null, draft: null, path: '', examples: [], exampleKind: 'core',
  runtime: { sections: [], summary: {}, inventory: {} }, coverage: null, catalog: [], configExists: true,
  view: '', filter: '', jsonMode: {}, serverErrors: [],
};
const byId = (id) => document.getElementById(id);
const RUNTIME_REFRESH_INTERVAL_MS = 30_000;
let runtimeInFlight = false;
let ctlSeq = 0;

function clone(v){ return JSON.parse(JSON.stringify(v)); }
function setStatus(msg,bad=false){ const el=byId('detectorsStatus'); el.textContent=msg; el.style.color=bad?'var(--danger)':''; }
function setLeniencyFeedback(msg,bad=false){ const el=byId('detectorsLeniencyModalFeedback'); el.textContent=msg; el.style.color=bad?'var(--danger)':''; }
function safeText(v){ return String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;'); }
function fmtDate(v){ if(!v) return 'never'; const d=new Date(v); return Number.isNaN(d.getTime())?'never':d.toLocaleString(); }
function el(tag, attrs={}, ...children){
  const n = document.createElement(tag);
  Object.entries(attrs).forEach(([k,v])=>{
    if(v === false || v === null || v === undefined) return;
    if(k === 'class') n.className = v;
    else if(k === 'text') n.textContent = v;
    else if(k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : v);
  });
  children.flat().forEach((c)=>{ if(c !== null && c !== undefined && c !== false) n.append(c); });
  return n;
}
async function api(path,opt={}){ const r=await fetch(`/cfm-admin${path}`,{credentials:'include',headers:{'Content-Type':'application/json'},...opt}); const j=await r.json().catch(()=>({})); if(!r.ok) throw new Error(j.error||`HTTP ${r.status}`); return j; }

function setRuntimeSummary(summary, inventory){
  const el = byId('detectorsRuntimeSummary');
  if(!el) return;
  const c = inventory?.counts || {};
  const fallback = summary || {};
  const loaded = Number.isFinite(c.loaded) ? c.loaded : (fallback.loaded_types||0);
  const configured = Number.isFinite(c.configured) ? c.configured : (fallback.configured_sections||0);
  const enabled = Number.isFinite(c.enabled) ? c.enabled : (fallback.enabled_sections||0);
  const active = Number.isFinite(c.active) ? c.active : (fallback.active_sections||0);
  el.textContent = `Loaded ${loaded} detector types, configured ${configured} sections, enabled ${enabled}, active ${active}`;
}

function renderInventoryLists(inventory){
  const inv = inventory || {};
  const missing = Array.isArray(inv.missing_config_for_available) ? inv.missing_config_for_available : [];
  const unknown = Array.isArray(inv.unknown_sections) ? inv.unknown_sections : [];

  const missingList = byId('detectorsMissingConfigList');
  const unknownList = byId('detectorsUnknownSectionsList');
  const missingCount = byId('detectorsMissingConfigCount');
  const unknownCount = byId('detectorsUnknownSectionsCount');
  const warning = byId('detectorsInventoryWarning');

  if(missingCount) missingCount.textContent = String(missing.length);
  if(unknownCount) unknownCount.textContent = String(unknown.length);

  if(missingList){
    missingList.innerHTML = '';
    if(missing.length===0){
      missingList.innerHTML = '<li class="muted">None</li>';
    }else{
      missing.forEach((name)=>{ const li=document.createElement('li'); li.textContent=String(name); missingList.appendChild(li); });
    }
  }
  if(unknownList){
    unknownList.innerHTML = '';
    if(unknown.length===0){
      unknownList.innerHTML = '<li class="muted">None</li>';
    }else{
      unknown.forEach((name)=>{ const li=document.createElement('li'); li.textContent=String(name); unknownList.appendChild(li); });
    }
  }

  if(warning){
    // The Daemon-coverage card below is the authoritative "does this matter
    // on this host?" view — keep this inventory line informational.
    if(missing.length && unknown.length){
      warning.textContent = `Inventory: ${missing.length} type(s) with no section, ${unknown.length} unknown section(s) — see Daemon coverage for what matters on this host.`;
      warning.style.color = 'var(--muted)';
    } else if(missing.length){
      warning.textContent = `Inventory: ${missing.length} detector type(s) have no config section — usually because the daemon is not on this host. Check Daemon coverage below.`;
      warning.style.color = 'var(--muted)';
    } else if(unknown.length){
      warning.textContent = `Config has ${unknown.length} unknown section(s) — likely a typo or an older binary.`;
      warning.style.color = 'var(--danger)';
    } else {
      warning.textContent = 'Inventory clean: every available detector type has a section.';
      warning.style.color = 'var(--muted)';
    }
  }
}

function renderCoverage(){
  const body = byId('detectorsCoverageBody');
  const summaryEl = byId('detectorsCoverageSummary');
  if(!body) return;

  if(summaryEl){
    summaryEl.innerHTML = '';
    (coverageSummaryItems(state.coverage?.summary)).forEach((item)=>{
      const pill = document.createElement('span');
      pill.className = item.cls;
      pill.title = item.title || '';
      pill.textContent = item.label;
      summaryEl.appendChild(pill);
    });
  }

  body.innerHTML = '';
  const types = Array.isArray(state.coverage?.types) ? state.coverage.types : [];
  if(types.length === 0){
    body.innerHTML = '<tr><td colspan="5" class="muted">Coverage unavailable (endpoint unreachable or older binary).</td></tr>';
    return;
  }
  types.forEach((t)=>{
    const badge = coverageBadge(t.verdict);
    const sections = Array.isArray(t.sections) ? t.sections : [];
    const enabledCount = sections.filter((s)=>s.enabled).length;
    const sectionsText = sections.length ? `${enabledCount}/${sections.length} enabled` : '—';
    const unitsText = Array.isArray(t.units)
      ? (t.units.map(unitStateText).join(', ') || '—')
      : '—';
    const noteParts = [];
    if(t.note) noteParts.push(t.note);
    const probeNotes = sections.filter((s)=>s.enabled && s.active !== false && !s.source_probe_ok);
    if(probeNotes.length) noteParts.push(`log source not found for: ${probeNotes.map((s)=>s.section).join(', ')}`);
    const tr = document.createElement('tr');
    tr.innerHTML = `<td><div class="detector-section-title">${safeText(t.type)}</div><div class="muted" style="margin-top:2px">${safeText(t.title||'')}</div></td>`+
      `<td><span class="${badge.cls}" title="${safeText(badge.title)}">${safeText(badge.label)}</span></td>`+
      `<td>${safeText(sectionsText)}</td>`+
      `<td class="muted">${safeText(unitsText)}</td>`+
      `<td class="muted">${safeText(noteParts.join(' — '))}</td>`;
    body.appendChild(tr);
  });
}


async function refreshRuntimeStatus(){
  if(runtimeInFlight) return;
  runtimeInFlight = true;
  try{
    // A coverage failure must never take the status view down (allSettled).
    const [statusRes, coverageRes] = await Promise.allSettled([
      api('/api/v1/detectors/status'),
      api('/api/v1/detectors/coverage'),
    ]);
    if(statusRes.status === 'fulfilled'){
      state.runtime = statusRes.value || { sections: [], summary: {}, inventory: {} };
    }else{
      setStatus(`Runtime status unavailable: ${statusRes.reason?.message || 'error'}`, true);
    }
    state.coverage = coverageRes.status === 'fulfilled' ? (coverageRes.value || null) : null;
    renderRuntimeOnly();
  }finally {
    runtimeInFlight = false;
  }
}

// ── the draft ────────────────────────────────────────────────────────────

function allSectionNames(){
  const names = new Set();
  [...(state.draft.core||[]), ...(state.draft.leniency||[]), ...(state.draft.advanced||[])].forEach((sec)=>{
    const name = (sec?.name||'').trim();
    if(name) names.add(name.toLowerCase());
  });
  return names;
}

function detectorMeta(sectionName){
  const key = String(sectionName||'').trim().toLowerCase();
  return (state.catalog||[]).find((m)=>String(m.type_key||'').toLowerCase()===key) || null;
}

function metaFor(sec){
  return detectorMeta(sec?.name) || detectorMeta(detectorTypeFromSectionName(sec?.name));
}

function findSection(list, name){
  return (Array.isArray(list) ? list : []).find((s)=>String(s?.name ?? '') === name) || null;
}

// viewContext: what the detail pane edits for a list id, or null when the id
// names nothing in the draft (a section that was discarded, a stale hash).
function viewContext(id){
  const { kind, name } = parseSectionId(id);
  if(kind === 'global'){
    return { id, kind, name: 'global', sec: null, keys: state.draft.global || (state.draft.global = {}), origKeys: state.original?.global || {}, isNew: false };
  }
  if(kind === 'core' || kind === 'leniency'){
    const sec = findSection(state.draft[kind], name);
    if(!sec) return null;
    sec.keys = sec.keys || {};
    const orig = findSection(state.original?.[kind], name);
    return { id, kind, name, sec, keys: sec.keys, origKeys: orig?.keys || {}, isNew: !orig };
  }
  return null;
}

function hasEnabledKey(sec){ return Object.prototype.hasOwnProperty.call(sec?.keys||{}, 'ENABLED'); }
function syncEnabled(sec){
  if(sec) sec.enabled = enabledOn(cleanScalar(sec.keys?.ENABLED));
}

function uniqueCoreSectionName(base){
  const names = allSectionNames();
  if(!names.has(String(base).toLowerCase())) return base;
  let i=2;
  while(names.has(`${base}_${i}`.toLowerCase())) i++;
  return `${base}_${i}`;
}

function addCoreFromTemplate(typeKey, template){
  const name = uniqueCoreSectionName(typeKey);
  const keys = clone(template||{});
  if(!Object.prototype.hasOwnProperty.call(keys,'ENABLED')) keys.ENABLED = '0';
  if(!Object.prototype.hasOwnProperty.call(keys,'BLOCK')) keys.BLOCK = 'dryrun';
  state.draft.core = state.draft.core || [];
  state.draft.core.push({ name, kind: 'core', enabled: enabledOn(cleanScalar(keys.ENABLED)), keys });
  selectView(sectionId('core', name));
  setStatus(`Added section ${name}. It is in the draft until you save.`);
}

function addLeniencyCompanion(baseName){
  const sectionName = `${baseName}.leniency`;
  if(allSectionNames().has(sectionName.toLowerCase())){ setStatus(`Leniency section ${sectionName} already exists`, true); return; }
  state.draft.leniency = state.draft.leniency || [];
  state.draft.leniency.push({ name: sectionName, kind: 'leniency', keys: { MATCH_COUNTRY: '', MATCH_ASN: '', BLOCK: '30m', BLOCK_COOLDOWN: '1h', SEND_TO_API: '0' } });
  selectView(sectionId('leniency', sectionName));
  setStatus(`Added ${sectionName}. It is in the draft until you save.`);
}

function removeDraftSection(ctx){
  state.draft[ctx.kind] = (state.draft[ctx.kind]||[]).filter((s)=>s !== ctx.sec);
  setStatus(`Removed ${ctx.name} from the draft.`);
  selectView(defaultView());
}

function refreshCatalogUI(){
  const typeSel = byId('detectorsCatalogType');
  const presetSel = byId('detectorsPresetSelect');
  typeSel.innerHTML = '';
  (state.catalog||[]).forEach((m)=>{ typeSel.appendChild(el('option', { value: m.type_key, text: `${m.type_key} — ${m.title||m.type_key}` })); });
  presetSel.innerHTML = '';
  presetSel.appendChild(el('option', { value: '', text: 'Select a preset…' }));
  (state.catalog||[]).forEach((m)=> (m.example_presets||[]).forEach((p)=>{ presetSel.appendChild(el('option', { value: `${m.type_key}::${p.id}`, text: `${m.type_key} / ${p.title||p.id}` })); }));
}

function openLeniencyModal(){
  const coreSections = (state.draft.core||[]).filter((sec)=>String(sec?.name||'').trim() !== '');
  if(coreSections.length===0){ setStatus('Add at least one detector section before a leniency section.', true); return; }
  const baseSel = byId('detectorsLeniencyBase'); baseSel.innerHTML='';
  coreSections.forEach((sec)=>{ baseSel.appendChild(el('option', { value: sec.name, text: sec.name })); });
  const cur = viewContext(state.view);
  if(cur?.kind === 'core') baseSel.value = cur.name;
  byId('detectorsLeniencySectionName').value='';
  byId('detectorsLeniencyMatchCountry').value='';
  byId('detectorsLeniencyMatchASN').value='';
  byId('detectorsLeniencyBlock').value='30m';
  byId('detectorsLeniencyBlockCooldown').value='1h';
  byId('detectorsLeniencySendToAPI').value='0';
  setLeniencyFeedback('Create a starter leniency block and adjust values as needed.');
  byId('detectorsLeniencyModal').style.display='flex';
}

function confirmAddLeniency(){
  const base = byId('detectorsLeniencyBase').value.trim();
  const manual = byId('detectorsLeniencySectionName').value.trim();
  const sectionName = manual || `${base}.leniency`;
  if(!sectionName){ setLeniencyFeedback('Section name is required.', true); return; }
  if(allSectionNames().has(sectionName.toLowerCase())){ setLeniencyFeedback(`Section "${sectionName}" already exists. Choose a different name.`, true); return; }
  const keys = {
    MATCH_COUNTRY: byId('detectorsLeniencyMatchCountry').value.trim(),
    MATCH_ASN: byId('detectorsLeniencyMatchASN').value.trim(),
    BLOCK: byId('detectorsLeniencyBlock').value.trim() || '30m',
    BLOCK_COOLDOWN: byId('detectorsLeniencyBlockCooldown').value.trim() || '1h',
    SEND_TO_API: byId('detectorsLeniencySendToAPI').value.trim() || '0',
  };
  state.draft.leniency = state.draft.leniency || [];
  state.draft.leniency.push({ name: sectionName, kind: 'leniency', keys });
  byId('detectorsLeniencyModal').style.display='none';
  selectView(sectionId('leniency', sectionName));
  setStatus(`Added ${sectionName}. It is in the draft until you save.`);
}

function normalizeSafeBlockValue(v){
  const raw = String(v||'').trim();
  const mode = raw.toLowerCase();
  if(!mode) return 'dryrun';
  if(['0','no','off','dryrun','alert','permanent','perm'].includes(mode)) return mode;
  if(parseDurationStrict(raw)) return raw;
  return 'dryrun';
}

function uniqueSectionName(baseName, kind){
  const clean = String(baseName||'').trim() || (kind === 'leniency' ? 'example.leniency' : 'example_detector');
  const names = allSectionNames();
  if(!names.has(clean.toLowerCase())) return clean;
  let idx = 2;
  while(names.has(`${clean}_${idx}`.toLowerCase())) idx++;
  return `${clean}_${idx}`;
}

function sanitizeExampleKeys(keys, opt={}){
  const safeInsert = opt.safeInsert === true;
  const next = clone(keys||{});
  if(safeInsert && Object.prototype.hasOwnProperty.call(next,'BLOCK')) next.BLOCK = normalizeSafeBlockValue(next.BLOCK);
  if(Object.prototype.hasOwnProperty.call(next,'SEND_TO_API') && String(next.SEND_TO_API).trim()==='') next.SEND_TO_API = '0';
  return next;
}

function insertExample(example, kind, opt={}){
  const safeInsert = opt.safeInsert !== false;
  const secName = uniqueSectionName(example.section || example.id, kind);
  const keys = sanitizeExampleKeys(example.keys || {}, { safeInsert });
  if(kind === 'core'){
    keys.ENABLED = '0';
    state.draft.core = state.draft.core || [];
    state.draft.core.push({ name: secName, kind: 'core', enabled: false, keys });
  } else {
    state.draft.leniency = state.draft.leniency || [];
    state.draft.leniency.push({ name: secName, kind: 'leniency', keys });
  }
  byId('detectorsExamplesModal').style.display='none';
  selectView(sectionId(kind === 'leniency' ? 'leniency' : 'core', secName));
  setStatus(`Inserted template "${example.title}" as ${secName}${safeInsert?' (safe insert)':''}`);
}

async function copyExampleConfig(example, kind){
  const section = uniqueSectionName(example.section || example.id, kind);
  const keys = sanitizeExampleKeys(example.keys || {}, { safeInsert: false });
  const payload = { section, kind, keys };
  const text = JSON.stringify(payload, null, 2);
  try{
    await navigator.clipboard.writeText(text);
    setStatus(`Copied ${example.title || example.id} example config`);
  } catch(_){
    setStatus('Clipboard unavailable in this browser context', true);
  }
}

function openExamplesModal(kind){
  state.exampleKind = kind;
  const items = (state.examples || []).filter((ex)=>ex.kind === kind);
  byId('detectorsExamplesTitle').textContent = kind === 'leniency' ? 'Insert leniency template/example' : 'Insert core template/example';
  const list = byId('detectorsExamplesList');
  list.innerHTML = '';
  if(items.length === 0){
    list.innerHTML = '<p class="muted">No matching examples found in detectors.conf metadata comments.</p>';
    byId('detectorsExamplesModal').style.display='flex';
    return;
  }
  items.forEach((ex)=>{
    const card = document.createElement('div');
    card.className = 'summary-card';
    card.innerHTML = `<h4 style="margin-top:0">${safeText(ex.title || ex.id)}</h4><p class="muted" style="margin:4px 0 8px 0">Source section: <code>${safeText(ex.section || '-')}</code></p><p class="muted" style="margin:0 0 10px 0">${safeText(ex.preview || 'No preview')}</p><div class="toolbar wrap"><button type="button" data-action="insert-safe">Insert safely</button><button type="button" class="btn-quiet" data-action="insert-raw">Insert as-is</button><button type="button" class="btn-quiet" data-action="copy">Copy example config</button></div>`;
    card.querySelector('[data-action="insert-safe"]').addEventListener('click', ()=>insertExample(ex, kind, { safeInsert: true }));
    card.querySelector('[data-action="insert-raw"]').addEventListener('click', ()=>insertExample(ex, kind, { safeInsert: false }));
    card.querySelector('[data-action="copy"]').addEventListener('click', ()=>copyExampleConfig(ex, kind));
    list.appendChild(card);
  });
  byId('detectorsExamplesModal').style.display='flex';
}

function parseDurationStrict(v){
  // The daemon's grammar (Go durations, a days unit, a bare 0), read as its
  // readers read it: see isCfgDuration / cleanScalar in detector-key-schema.js.
  const s = cleanScalar(v);
  return s !== '' && isCfgDuration(s);
}

function parsePositiveNumber(v){
  const n = Number.parseFloat(String(v ?? '').trim());
  return Number.isFinite(n) ? n : null;
}

function isThresholdKey(k){
  const u = String(k||'').toUpperCase();
  return u.includes('THRESHOLD') || u.endsWith('_LIMIT') || u.endsWith('_MAX') || u.includes('SCORE_MIN');
}

function isPermanentBlock(v){
  return ['permanent', 'perm'].includes(String(v||'').trim().toLowerCase());
}

function detectorTypeFromSectionName(sectionName){
  const name = String(sectionName || '').trim().toLowerCase();
  if(!name) return '';
  return name.split('.')[0].split('_')[0];
}

// ── validation ───────────────────────────────────────────────────────────

// keyError: what is wrong with one key's value as the daemon would read it,
// '' when nothing is. The server runs the same checks on save.
function keyError(k, v){
  const schema = lookupDetectorKeySchema(k);
  const typedErr = schemaValueError(schema, v);
  if(typedErr) return typedErr;
  const trimmed = String(v ?? '').trim();
  if(schema?.type === 'duration_or_enum' && trimmed !== ''){
    const low = normalizeSchemaValue(trimmed).toLowerCase();
    const allowed = (schema.allowed||[]).some((item)=>String(item).toLowerCase() === low);
    if(!allowed && !parseDurationStrict(trimmed)) return 'expected a mode (dryrun, alert, permanent, no) or a duration, e.g. 30m, 24h, 7d';
  }
  // A regex is checked by the server only: the daemon compiles it with Go,
  // whose syntax ((?i), (?P<ip>…)) a browser refuses.
  return '';
}

function boolOf(v){
  const low = cleanScalar(v).toLowerCase();
  return ['1','yes','true','on'].includes(low) ? '1' : ['0','no','false','off'].includes(low) ? '0' : '';
}

function serverErrorFor(pathPrefix, k){
  const want = `${pathPrefix}.${k}`;
  const hit = state.serverErrors.find((e)=>e.path === want || e.path.startsWith(`${want}[`));
  return hit ? hit.text : '';
}

// An edit in a section drops the server's refusals for that whole section
// (one key's refusal is often fixed in another: FAIL_REGEX's by MATCH_TARGET)
// and the ones no field shows. The server checks again on the next save.
function clearServerErrors(pathPrefix){
  const keep = new Set(placedServerErrors());
  state.serverErrors = state.serverErrors.filter((e)=>keep.has(e) && !e.path.startsWith(`${pathPrefix}.`));
}

function placedServerErrors(){
  const ctxs = allContexts();
  return state.serverErrors.filter((e)=>ctxs.some((c)=>Object.keys(c.keys||{}).some((k)=>e.path === `${c.name}.${k}` || e.path.startsWith(`${c.name}.${k}[`))));
}

function unplacedServerErrors(){
  const placed = new Set(placedServerErrors());
  return state.serverErrors.filter((e)=>!placed.has(e));
}

// What the open pane refreshes after any edit: each row's marks, the risk notes.
let paneSyncs = [];
function syncPane(){ paneSyncs.forEach((fn)=>fn()); }

function contextErrors(ctx){
  const out = [];
  Object.entries(ctx.keys||{}).forEach(([k,v])=>{
    const msg = keyError(k, v) || serverErrorFor(ctx.name, k);
    if(msg) out.push({ id: ctx.id, key: k, msg });
  });
  return out;
}

function allContexts(){
  const out = [viewContext('global')];
  ['core','leniency'].forEach((kind)=>(state.draft[kind]||[]).forEach((sec)=>{ const c = viewContext(sectionId(kind, String(sec?.name ?? ''))); if(c) out.push(c); }));
  return out;
}

function allErrors(){
  return allContexts().flatMap(contextErrors);
}

function riskNotes(sec){
  const notes = [];
  const lowest = Object.entries(sec.keys||{})
    .filter(([k])=>isThresholdKey(k))
    .map(([,v])=>parsePositiveNumber(v))
    .filter((v)=>v !== null);
  const minThreshold = lowest.length ? Math.min(...lowest) : null;
  if(isPermanentBlock(sec.keys?.BLOCK) && minThreshold !== null && minThreshold <= 2){
    notes.push('BLOCK = permanent with a threshold of 2 or less: one or two events ban an address for good. Use dryrun or a timed block first.');
  }
  return notes;
}

function highRiskHelpForKey(key){
  const upper = String(key||'').toUpperCase();
  if(upper === 'BLOCK') return 'A permanent block can lock out legitimate users. Start with dryrun, then a timed block.';
  if(upper === 'BLOCK_COOLDOWN') return 'Very short, the same address is blocked again and again; very long, a returning attacker waits it out unblocked.';
  if(isThresholdKey(upper)) return 'A lower value detects more and also raises false positives. Change it in small steps.';
  return '';
}

function typeHint(schema){
  if(!schema) return '';
  if(schema.type === 'int') return 'Whole number';
  if(schema.type === 'float') return 'Number';
  if(schema.type === 'duration') return schema.zeroOK ? 'Duration, 0 = off' : 'Duration';
  return '';
}

// ── the section list ─────────────────────────────────────────────────────

function runtimeFor(name){
  return (state.runtime.sections||[]).find((s)=>String(s.section||'') === name) || null;
}

// sectionBadge is runtimeBadge, except for a section that is on in the draft
// while the daemon reports no detector for it: that is "not running", not
// "disabled" (it was just turned on here, or its detector did not load).
function sectionBadge(sec, runtime){
  if(!runtime && sectionState(sec, cleanScalar).on){
    return { label: 'not running', reason: 'On in this file, but the daemon reports no detector for it: not saved yet, or it did not load.' };
  }
  return runtimeBadge(sec, runtime);
}

function dotClass(label){
  if(label === 'healthy') return 'ok';
  if(label === 'error') return 'bad';
  if(label === 'waiting' || label === 'warming') return 'warn';
  return '';
}

function renderList(){
  const host = byId('detectorsList');
  const focused = document.activeElement?.closest?.('#detectorsList [data-view]')?.getAttribute('data-view') || '';
  const changes = new Map(countChanges(state.original, state.draft).sections.map((s)=>[s.id, s]));
  const errorIds = new Map();
  allErrors().forEach((e)=>errorIds.set(e.id, (errorIds.get(e.id)||0) + 1));
  host.innerHTML = '';

  const item = (id, label, opts={})=>{
    const ch = changes.get(id);
    const errs = errorIds.get(id) || 0;
    let tag = null;
    if(errs) tag = el('span', { class: 'det-item-tag fix', text: errs === 1 ? '1 to fix' : `${errs} to fix` });
    else if(ch) tag = el('span', { class: 'det-item-tag edits', text: ch.added ? 'new' : (ch.count === 1 ? '1 edit' : `${ch.count} edits`) });
    else if(opts.tag) tag = el('span', { class: `det-item-tag ${opts.tagClass||''}`, text: opts.tag });
    const btn = el('button', {
      type: 'button', class: `det-item${opts.off ? ' is-off' : ''}`, 'data-view': id,
      'aria-current': state.view === id ? 'true' : null,
      onclick: ()=>{ selectView(id); focusPane(); },
    },
      opts.dot === undefined ? null : el('span', { class: `det-dot ${opts.dot}`, title: opts.title || null }),
      el('span', { class: `det-item-name${opts.plain ? ' plain' : ''}`, text: label, title: label }),
      tag);
    host.appendChild(btn);
  };
  const group = (text)=>host.appendChild(el('div', { class: 'det-group', text }));

  const core = (state.draft.core||[]).filter((s)=>matchesQuery(s, state.filter));
  const len = (state.draft.leniency||[]).filter((s)=>matchesQuery(s, state.filter));
  if(core.length){
    group('Detectors');
    core.forEach((sec)=>{
      const st = sectionState(sec, cleanScalar);
      const badge = sectionBadge(sec, runtimeFor(String(sec.name||'')));
      item(sectionId('core', String(sec.name||'')), String(sec.name||''), {
        off: !st.on, dot: st.on ? dotClass(badge.label) : '', title: st.on ? `${badge.label}: ${badge.reason||''}` : 'off',
        tag: st.dryRun ? 'dry run' : (!st.on ? 'off' : ''), tagClass: st.dryRun ? 'dry' : '',
      });
    });
  }
  if(len.length){
    group('Leniency');
    len.forEach((sec)=>item(sectionId('leniency', String(sec.name||'')), String(sec.name||'')));
  }
  if(state.filter.trim() !== '' && !core.length && !len.length){
    host.appendChild(el('div', { class: 'det-empty', text: 'No section or key matches.' }));
  }
  group('File');
  item('global', 'Global', { plain: true });
  if((state.draft.advanced||[]).length) item('advanced', 'Raw blocks', { plain: true });
  item('tools', 'Coverage and sources', { plain: true });
  item('backups', 'Backups', { plain: true });

  if(focused){
    const again = Array.from(host.querySelectorAll('[data-view]')).find((b)=>b.getAttribute('data-view') === focused);
    if(again) again.focus();
  }
}

function renderHeader(){
  const c = headerCounts(state.draft, cleanScalar);
  const parts = [state.path || 'detectors.conf', `${c.sections} sections`, `${c.on} on`];
  if(c.dryRun) parts.push(`${c.dryRun} dry run`);
  byId('detectorsHeaderCounts').textContent = parts.join(' · ');
}

// ── the save bar ─────────────────────────────────────────────────────────

function renderSaveBar(){
  const bar = byId('detectorsSaveBar');
  const changes = countChanges(state.original, state.draft);
  if(changes.total === 0 && state.serverErrors.length === 0){ bar.style.display = 'none'; return; }
  bar.style.display = '';
  byId('detectorsSaveBarCount').textContent = changes.total === 1 ? '1 change' : `${changes.total} changes`;
  const secs = byId('detectorsSaveBarSections');
  secs.innerHTML = '';
  changes.sections.slice(0, 4).forEach((s)=>{
    const target = s.kind === 'core' || s.kind === 'leniency' ? s.id : s.kind;
    secs.appendChild(el('button', { type: 'button', class: 'det-link', text: s.name, onclick: ()=>selectView(target) }));
  });
  if(changes.sections.length > 4) secs.appendChild(el('span', { class: 'muted', text: `+${changes.sections.length - 4} more` }));
  const errs = allErrors();
  const errBtn = byId('detectorsSaveBarErrors');
  if(errs.length){
    errBtn.style.display = '';
    errBtn.textContent = errs.length === 1 ? '1 field needs fixing before you can save' : `${errs.length} fields need fixing before you can save`;
    errBtn.onclick = ()=>jumpToError(errs[0]);
  } else {
    errBtn.style.display = 'none';
  }
  const other = byId('detectorsSaveBarOther');
  other.textContent = unplacedServerErrors().map((e)=>`${e.path}: ${e.text}`).join(' · ');
  other.style.display = other.textContent ? '' : 'none';
  byId('detectorsSaveBtn').disabled = errs.length > 0;
}

function jumpToError(e){
  selectView(e.id);
  const row = Array.from(document.querySelectorAll('.det-detail [data-key]')).find((r)=>r.getAttribute('data-key') === e.key);
  if(!row) return;
  row.scrollIntoView({ block: 'center' });
  row.querySelector('input, select, textarea')?.focus();
}

function afterEdit(){
  renderList();
  renderHeader();
  renderSaveBar();
}

// ── one key's row ────────────────────────────────────────────────────────

function buildControl(k, raw, schema, ctlId, describedBy, onChange){
  const common = { id: ctlId, 'aria-describedby': describedBy };
  const text = (extra={})=>el('input', { ...common, type: 'text', class: 'input grow', value: raw, spellcheck: 'false', autocomplete: 'off', ...extra, oninput: (e)=>onChange(e.target.value) });

  if(schema?.type === 'bool'){
    // An empty or unreadable value is not "off": the daemon uses its built-in
    // default for it, which may be on. Show it as what it is.
    const low = cleanScalar(raw).toLowerCase();
    const known = ['1','yes','true','on'].includes(low) ? '1' : ['0','no','false','off'].includes(low) ? '0' : '';
    if(known === ''){
      const sel = el('select', { ...common, class: 'input', onchange: (e)=>{ if(e.target.value !== '') onChange(e.target.value); } },
        el('option', { value: '', text: low === '' ? 'not set (built-in default)' : `unreadable: ${low} (built-in default)` }),
        el('option', { value: '1', text: 'on (1)' }),
        el('option', { value: '0', text: 'off (0)' }));
      return [sel];
    }
    const word = el('span', { text: known === '1' ? 'On' : 'Off' });
    const box = el('input', { ...common, type: 'checkbox', checked: known === '1', onchange: (e)=>{ word.textContent = e.target.checked ? 'On' : 'Off'; onChange(e.target.checked ? '1' : '0'); } });
    box.checked = known === '1';
    return [el('label', { class: 'det-switch' }, box, el('span', { class: 'det-switch-track' }), word)];
  }

  if(schema?.type === 'duration_or_enum'){
    const listId = `${ctlId}-modes`;
    const suggestions = Array.from(new Set([...(schema.allowed||[]), '30m', '1h', '24h', '7d']));
    return [text({ list: listId }), el('datalist', { id: listId }, suggestions.map((s)=>el('option', { value: s })))];
  }

  if(schema?.allowed?.length && schema.type !== 'bool'){
    const cur = normalizeSchemaValue(raw);
    const match = schema.allowed.find((v)=>v.toLowerCase() === cur.toLowerCase());
    const sel = el('select', { ...common, class: 'input', onchange: (e)=>onChange(e.target.value) },
      el('option', { value: '', text: 'not set (built-in default)' }),
      schema.allowed.map((o)=>el('option', { value: o, text: o })),
      // A value the list does not know stays visible and selected.
      !match && cur !== '' ? el('option', { value: raw, text: `${raw} (not a known value)` }) : null);
    sel.value = match || (cur !== '' ? raw : '');
    return [sel];
  }

  if(schema?.type === 'duration'){
    const sp = splitDuration(raw);
    if(sp){
      const num = el('input', { ...common, type: 'text', inputmode: 'numeric', autocomplete: 'off', class: 'input num', value: sp.n });
      const unit = el('select', { class: 'input', 'aria-label': `${k} unit` }, DURATION_UNITS.map((u)=>el('option', { value: u.unit, text: u.label })));
      unit.value = sp.unit;
      // A text field, not type=number: that one reports '' for "1e" or "-",
      // which would save as "not set" with no error.
      const push = ()=>onChange(joinDuration(num.value, unit.value));
      num.addEventListener('input', push);
      unit.addEventListener('change', push);
      return [num, unit];
    }
    return [text()];
  }

  if(schema?.type === 'regex_multiline' || raw.includes('\n')){
    const ta = el('textarea', { ...common, class: 'input', spellcheck: 'false', oninput: (e)=>onChange(e.target.value) });
    ta.value = raw;
    return [ta];
  }

  if(schema?.type === 'int'){
    return [el('input', { ...common, type: 'text', inputmode: 'numeric', autocomplete: 'off', class: 'input num', value: raw.trim(), oninput: (e)=>onChange(e.target.value) })];
  }
  return [text()];
}

function buildRow(ctx, k, defaults){
  const schema = lookupDetectorKeySchema(k);
  const seq = ++ctlSeq;
  const ctlId = `det-ctl-${seq}`;
  const errId = `det-err-${seq}`;
  const row = el('div', { class: 'det-row', 'data-key': k });
  const edited = el('span', { class: 'det-edited' });
  const undo = el('button', { type: 'button', class: 'det-link', text: 'undo' });
  const err = el('p', { class: 'det-error', id: errId, 'aria-live': 'polite' });
  const ctl = el('div', { class: 'det-ctl' });

  const helpParts = [];
  if(schema?.help) helpParts.push(schema.help);
  const hint = typeHint(schema);
  if(hint && !(schema?.help||'').toLowerCase().startsWith(hint.toLowerCase().slice(0, 6))) helpParts.push(hint + '.');
  if(schema?.examples?.length && !/e\.g\./.test(helpParts.join(' '))) helpParts.push(`E.g. ${schema.examples.slice(0, 3).join(', ')}.`);
  const risk = highRiskHelpForKey(k);
  if(risk) helpParts.push(risk);
  const def = defaults && Object.prototype.hasOwnProperty.call(defaults, k) ? String(defaults[k] ?? '') : '';
  if(def !== '') helpParts.push(`Default ${def}.`);
  const help = el('div', { class: 'det-help' }, helpParts.join(' '), ' ', undo);

  const sync = ()=>{
    const cur = String(ctx.keys[k] ?? '');
    const had = Object.prototype.hasOwnProperty.call(ctx.origKeys, k);
    const isEdited = !ctx.isNew && (!had || String(ctx.origKeys[k] ?? '') !== cur);
    edited.textContent = isEdited ? (had ? 'edited' : 'new key') : '';
    undo.style.display = isEdited ? '' : 'none';
    const msg = keyError(k, cur) || serverErrorFor(ctx.name, k);
    err.textContent = msg;
    ctl.querySelectorAll('input, select, textarea').forEach((c)=>{
      if(msg) c.setAttribute('aria-invalid', 'true'); else c.removeAttribute('aria-invalid');
      c.classList.toggle('is-edited', isEdited && !msg);
    });
  };
  const onChange = (next)=>{
    let v = String(next);
    // Back to what the file says, in the file's own spelling ("yes", "1 ; note").
    if(schema?.type === 'bool' && Object.prototype.hasOwnProperty.call(ctx.origKeys, k) && boolOf(ctx.origKeys[k]) === boolOf(v)) v = ctx.origKeys[k];
    ctx.keys[k] = v;
    clearServerErrors(ctx.name);
    syncPane();
    afterEdit();
  };
  undo.addEventListener('click', ()=>{
    if(Object.prototype.hasOwnProperty.call(ctx.origKeys, k)) ctx.keys[k] = ctx.origKeys[k];
    else delete ctx.keys[k];
    clearServerErrors(ctx.name);
    renderDetail();
    afterEdit();
  });

  ctl.append(...buildControl(k, String(ctx.keys[k] ?? ''), schema, ctlId, errId, onChange), err);
  row.append(el('div', {}, el('label', { class: 'det-key', for: ctlId, text: k }), edited, help), ctl);
  paneSyncs.push(sync);
  sync();
  return row;
}

function buildAddKey(ctx){
  const name = el('input', { type: 'text', class: 'input', placeholder: 'KEY_NAME', 'aria-label': 'New key name', spellcheck: 'false', autocomplete: 'off' });
  const value = el('input', { type: 'text', class: 'input', placeholder: 'value', 'aria-label': 'New key value', spellcheck: 'false', autocomplete: 'off' });
  const msg = el('p', { class: 'det-error', role: 'alert' });
  const add = ()=>{
    const k = name.value.trim().toUpperCase();
    if(!/^[A-Z0-9_]+$/.test(k)){ msg.textContent = 'A key name is letters, digits and underscores.'; return; }
    if(Object.prototype.hasOwnProperty.call(ctx.keys, k)){ msg.textContent = `${k} is already in this section.`; return; }
    ctx.keys[k] = value.value;
    if(ctx.sec) syncEnabled(ctx.sec);
    renderDetail();
    afterEdit();
    document.querySelector(`.det-detail [data-key="${k}"] input, .det-detail [data-key="${k}"] select, .det-detail [data-key="${k}"] textarea`)?.focus();
  };
  value.addEventListener('keydown', (e)=>{ if(e.key === 'Enter') add(); });
  return el('div', { class: 'det-addkey' }, name, value, el('button', { type: 'button', class: 'btn-quiet', text: 'Add key', onclick: add }), msg);
}

function appendRows(host, ctx, skip=[]){
  const meta = ctx.sec ? metaFor(ctx.sec) : null;
  const hits = new Set(ctx.sec ? matchingKeys(ctx.sec, state.filter) : []);
  const keys = Object.keys(ctx.keys).filter((k)=>!skip.includes(k));
  if(keys.length === 0) host.appendChild(el('p', { class: 'muted', text: 'This section has no keys yet.' }));
  keys.forEach((k)=>{
    const row = buildRow(ctx, k, meta?.defaults_template);
    if(hits.has(k)) row.classList.add('is-hit');
    host.appendChild(row);
  });
  host.appendChild(buildAddKey(ctx));
}

// ── the detail pane ──────────────────────────────────────────────────────

function renderSectionView(ctx){
  const host = byId('detectorsSectionView');
  host.innerHTML = '';
  const sec = ctx.sec;
  const meta = metaFor(sec);
  const isCore = ctx.kind === 'core';

  const head = el('div', { class: 'det-head' },
    el('h2', { class: 'det-title mono', text: ctx.name }),
    isCore ? el('span', { class: 'pill', 'data-runtime-badge': true }) : el('span', { class: 'pill', text: 'leniency' }),
    ctx.isNew ? el('span', { class: 'pill info', text: 'new, not saved yet' }) : null,
    el('span', { class: 'det-head-gap' }));
  if(isCore){
    const word = el('span', { text: 'Enabled' });
    const errId = `det-err-${++ctlSeq}`;
    const box = el('input', { type: 'checkbox', 'aria-label': `${ctx.name} enabled`, 'aria-describedby': errId, onchange: (e)=>{
      const next = e.target.checked ? '1' : '0';
      const had = Object.prototype.hasOwnProperty.call(ctx.origKeys, 'ENABLED');
      // Back to what the file says, in the file's own spelling.
      sec.keys.ENABLED = had && boolOf(ctx.origKeys.ENABLED) === next ? ctx.origKeys.ENABLED : next;
      sec.enabled = e.target.checked;
      clearServerErrors(ctx.name);
      renderRuntimeOnly();
      syncPane();
      afterEdit();
    } });
    // No ENABLED, or one the daemon cannot read, is ON (its default).
    box.checked = enabledOn(cleanScalar(sec.keys.ENABLED));
    head.appendChild(el('label', { class: 'det-switch', 'data-key': 'ENABLED' }, word, box, el('span', { class: 'det-switch-track' })));
    const enErr = el('p', { class: 'det-error', id: errId, 'aria-live': 'polite' });
    paneSyncs.push(()=>{
      const v = sec.keys.ENABLED;
      const msg = (hasEnabledKey(sec) ? keyError('ENABLED', v) : '') || serverErrorFor(ctx.name, 'ENABLED')
        || (!hasEnabledKey(sec) ? '' : boolOf(v) === '' && cleanScalar(v) === '' ? 'ENABLED is empty. Flip the switch to set it.' : '');
      enErr.textContent = msg;
      if(msg) box.setAttribute('aria-invalid', 'true'); else box.removeAttribute('aria-invalid');
    });
    head.appendChild(enErr);
  }
  host.appendChild(head);

  const lead = [meta?.title, meta?.description].filter((s)=>String(s||'').trim() !== '' && s !== ctx.name);
  if(lead.length) host.appendChild(el('p', { class: 'muted det-lead', text: lead.join('. ').replace(/\.\.$/, '.') }));
  if(isCore) host.appendChild(el('p', { class: 'det-runtime', 'data-runtime-detail': true }));

  const risk = el('div', {});
  paneSyncs.push(()=>risk.replaceChildren(...riskNotes(sec).map((n)=>el('div', { class: 'det-callout bad', role: 'note', text: n }))));
  host.appendChild(risk);
  if(String(meta?.type_key||'').toLowerCase() === 'custom'){
    host.appendChild(el('div', { class: 'det-callout', text: 'Test each regex against real log lines before turning a permanent block on.' }));
  }

  const jsonOn = state.jsonMode[ctx.id] === true;
  const tools = el('div', { class: 'toolbar wrap', style: 'margin-top:.9rem' });
  if(isCore && meta?.leniency_supported && !allSectionNames().has(`${ctx.name}.leniency`.toLowerCase())){
    tools.appendChild(el('button', { type: 'button', class: 'btn-quiet', text: 'Add leniency', onclick: ()=>addLeniencyCompanion(ctx.name) }));
  }
  tools.appendChild(el('button', { type: 'button', class: 'btn-quiet', text: jsonOn ? 'Back to the form' : 'Edit as JSON', onclick: ()=>{ state.jsonMode[ctx.id] = !jsonOn; renderDetail(); } }));
  if(ctx.isNew) tools.appendChild(el('button', { type: 'button', class: 'btn-quiet', text: 'Remove from the draft', onclick: ()=>removeDraftSection(ctx) }));
  host.appendChild(tools);

  if(jsonOn){
    const msg = el('p', { class: 'det-error', 'aria-live': 'polite' });
    const ta = el('textarea', { class: 'input det-json', spellcheck: 'false', 'aria-label': `${ctx.name} keys as JSON`, style: 'margin-top:.9rem' });
    ta.value = JSON.stringify(sec.keys, null, 2);
    ta.addEventListener('input', ()=>{
      let parsed;
      try{ parsed = JSON.parse(ta.value); }catch(e){ msg.textContent = `Not valid JSON yet, so nothing has changed: ${e.message}`; return; }
      if(!parsed || typeof parsed !== 'object' || Array.isArray(parsed)){ msg.textContent = 'Expected one JSON object of "KEY": "value" pairs. Nothing has changed.'; return; }
      const next = {};
      for(const [rawKey, v] of Object.entries(parsed)){
        const k = rawKey.trim().toUpperCase();
        if(!/^[A-Z0-9_]+$/.test(k)){ msg.textContent = `"${rawKey}" is not a key name (letters, digits, underscores). Nothing has changed.`; return; }
        if(Object.prototype.hasOwnProperty.call(next, k)){ msg.textContent = `${k} is there twice. Nothing has changed.`; return; }
        if(v !== null && typeof v === 'object'){ msg.textContent = `${k} must be a text or a number, not a list or an object. Nothing has changed.`; return; }
        next[k] = String(v ?? '');
      }
      Object.keys(sec.keys).forEach((k)=>delete sec.keys[k]);
      Object.assign(sec.keys, next);
      syncEnabled(sec);
      clearServerErrors(ctx.name);
      msg.textContent = contextErrors(ctx).map((e)=>`${e.key}: ${e.msg}`).join(' · ');
      afterEdit();
    });
    msg.textContent = contextErrors(ctx).map((e)=>`${e.key}: ${e.msg}`).join(' · ');
    host.append(ta, msg);
    renderRuntimeOnly();
    syncPane();
    return;
  }

  host.appendChild(el('h3', { class: 'det-sub', text: 'Settings' }));
  appendRows(host, ctx, isCore ? ['ENABLED'] : []);
  renderRuntimeOnly();
  syncPane();
}

function renderGlobalView(){
  const host = byId('detectorsGlobal');
  host.innerHTML = '';
  appendRows(host, viewContext('global'));
}

function renderAdvancedView(){
  const adv = byId('detectorsAdvanced');
  adv.innerHTML = '';
  (state.draft.advanced||[]).forEach((sec)=>{
    const ta = el('textarea', { class: 'input', readonly: true, spellcheck: 'false', 'aria-label': `${sec.name}, as in the file` });
    ta.value = (sec.raw_lines||[]).join('\n');
    adv.appendChild(el('div', { class: 'det-raw' }, el('div', { class: 'det-key', text: sec.name }), ta));
  });
}

const STATIC_VIEWS = { global: 'detectorsGlobalView', advanced: 'detectorsAdvancedView', tools: 'detectorsToolsView', add: 'detectorsAddView', backups: 'detectorsBackupsView' };

function defaultView(){
  if(!state.configExists) return 'add';
  const first = (state.draft.core||[])[0];
  return first ? sectionId('core', String(first.name||'')) : 'add';
}

function renderDetail(){
  paneSyncs = [];
  let ctx = null;
  if(!STATIC_VIEWS[state.view] || state.view === 'global'){
    ctx = viewContext(state.view);
    if(!ctx){ state.view = defaultView(); ctx = viewContext(state.view); }
  }
  const sectionPane = byId('detectorsSectionView');
  const showSection = Boolean(ctx) && ctx.kind !== 'global';
  sectionPane.style.display = showSection ? '' : 'none';
  Object.entries(STATIC_VIEWS).forEach(([view, id])=>{ byId(id).style.display = state.view === view ? '' : 'none'; });
  if(showSection) renderSectionView(ctx);
  else if(state.view === 'global') renderGlobalView();
  else if(state.view === 'advanced') renderAdvancedView();
  else if(state.view === 'backups') refreshBackups().catch((e)=>setStatus(e.message, true));
}

function selectView(id){
  state.view = id;
  const want = `#s=${encodeURIComponent(id)}`;
  if(location.hash !== want) history.replaceState(null, '', want);
  renderDetail();
  afterEdit();
}

// After a pick from the list, the keyboard continues in the pane.
function focusPane(){
  const pane = Array.from(document.querySelectorAll('.det-detail > *')).find((n)=>n.style.display !== 'none');
  const h = pane?.querySelector('h2');
  if(!h) return;
  h.setAttribute('tabindex', '-1');
  h.focus({ preventScroll: true });
}

function viewFromHash(){
  const m = /^#s=(.*)$/.exec(location.hash);
  if(!m) return '';
  try{ return decodeURIComponent(m[1]); }catch(_){ return ''; }
}

function renderRuntimeOnly(){
  setRuntimeSummary(state.runtime.summary, state.runtime.inventory);
  renderInventoryLists(state.runtime.inventory);
  renderCoverage();
  const ctx = viewContext(state.view);
  if(ctx?.kind === 'core'){
    const runtime = runtimeFor(ctx.name);
    const status = sectionBadge(ctx.sec, runtime);
    const badgeEl = document.querySelector('#detectorsSectionView [data-runtime-badge]');
    const detailEl = document.querySelector('#detectorsSectionView [data-runtime-detail]');
    if(badgeEl){
      const cls = dotClass(status.label);
      badgeEl.className = `pill${cls === 'ok' ? ' ok' : cls === 'bad' ? ' danger' : cls === 'warn' ? ' warn' : ''}`;
      badgeEl.textContent = status.label;
      badgeEl.title = status.reason || '';
    }
    if(detailEl){
      detailEl.textContent = runtime
        ? `${status.reason ? `${status.reason} ` : ''}Runs ${runtime.runs||0}, failed ${runtime.failures||0}, timed out ${runtime.timeouts||0}, last run ${fmtDate(runtime.last_run_at)}.${runtime.last_error ? ` Last error: ${runtime.last_error}` : ''}`
        : (status.reason || '');
    }
  }
  if(state.draft) renderList();
}

function renderAll(){
  renderDetail();
  afterEdit();
}

function buildCatalogDefaultsConfig(){
  const core = (state.catalog||[]).map((m)=>({ name: m.type_key, kind: 'core', enabled: false, keys: { ENABLED: '0', BLOCK: 'dryrun', ...(m.defaults_template||{}) } }));
  return { global: { DEFAULT_EVERY: '30s', DEFAULT_WINDOW: '10m', DEFAULT_COOLDOWN: '20m' }, core, leniency: [], advanced: [], examples: [] };
}

async function load(){
  const [j, c] = await Promise.all([api('/api/v1/detectors/config'), api('/api/v1/detectors/catalog')]);
  state.original=clone(j.config); state.draft=clone(j.config); state.path=j.path||''; state.examples=clone(j.config?.examples||[]); state.configExists = j.exists !== false; state.catalog = clone(c.catalog||[]); setDetectorKeyTypes(c.key_types); state.jsonMode={}; state.serverErrors=[];
  refreshCatalogUI();
  byId('detectorsInitCard').style.display = state.configExists ? 'none' : 'block';
  renderOverlayNotice(j.overlay_files||[]);
  if(!state.view) state.view = viewFromHash() || defaultView();
  renderAll();
  await refreshRuntimeStatus();
}

// Overlay notice: this editor reads/writes the BASE detectors.conf, while the
// daemon runs base + /etc/cfm/detectors.d overlays merged. When overlays
// exist, say so — otherwise an edit that an overlay overrides looks like it
// "didn't take". Built with textContent (XSS-safe).
function renderOverlayNotice(files){
  const el = byId('detectorsOverlayNotice');
  if(!el) return;
  if(!files.length){ el.style.display='none'; el.textContent=''; return; }
  el.style.display='block';
  el.textContent = `${files.length} overlay file(s) in detectors.d override values shown here: ${files.join(', ')} — this page edits the base file; the daemon runs the merged view (see Coverage and sources for the effective sources).`;
}

// Source-resolution dry run (GET /api/v1/detectors/source-resolution): which
// log source each section would tail right now, per the daemon's shared
// resolver. On-demand only — the endpoint runs journalctl/systemctl/docker
// probes, so it is fetched once at page open and via the Re-run button, never
// on the auto-refresh interval. Rows are built with textContent (XSS-safe).
async function refreshSourceResolution(){
  const body = byId('detectorsSrcResolveBody');
  const note = byId('detectorsSrcResolveNote');
  if(!body) return;
  if(note) note.textContent = 'Resolving…';
  try{
    const j = await api('/api/v1/detectors/source-resolution');
    body.innerHTML='';
    (j.rows||[]).forEach((r)=>{
      const tr=document.createElement('tr');
      const td=(t)=>{ const c=document.createElement('td'); c.textContent=t; tr.appendChild(c); return c; };
      td(r.section);
      td(r.enabled?'yes':'no');
      const srcCell=document.createElement('td');
      const pill=document.createElement('span');
      pill.className='pill';
      if(r.would_disable){ pill.classList.add('danger'); pill.textContent='self-disable'; }
      else if(r.provisional){ pill.classList.add('warn'); pill.textContent=`${r.kind} · provisional`; }
      else pill.textContent=r.kind||'';
      srcCell.appendChild(pill);
      tr.appendChild(srcCell);
      td(r.target||'');
      td([r.reason, r.note].filter(Boolean).join(' · ')).className='muted';
      body.appendChild(tr);
    });
    if(note) note.textContent = `${(j.rows||[]).length} sections · dry run, nothing changed`;
  }catch(e){
    if(note) note.textContent = `Unavailable: ${e.message}`;
  }
}


async function refreshBackups(){
  const j = await api('/api/v1/detectors/backups');
  const ul = byId('detectorsBackupsList');
  ul.innerHTML = '';
  const list = j.backups || [];
  if(list.length === 0){ ul.appendChild(el('li', { class: 'muted', text: 'No backups yet. The first save takes one.' })); return; }
  list.forEach((b)=>{
    ul.appendChild(el('li', {},
      el('code', { text: b.id }),
      el('span', { class: 'muted', text: `${b.created ? `${fmtDate(b.created)} · ` : ''}${b.size} bytes` }),
      el('button', { type: 'button', class: 'btn-quiet', text: 'Restore', onclick: ()=>restoreBackup(b.id).catch((e)=>setStatus(`Not restored: ${e.message}`, true)) })));
  });
}

async function restoreBackup(id){
  const dirty = countChanges(state.original, state.draft).total > 0;
  if(!window.confirm(`Replace detectors.conf with backup ${id} and reload the detectors?${dirty ? ' The unsaved changes on this page are lost.' : ''}`)) return;
  await api('/api/v1/detectors/backups/restore',{method:'POST',body:JSON.stringify({id,reload:true})});
  await load();
  setStatus(`Restored ${id}.`);
}

// Server errors carry a path ("section.KEY", "global.KEY", "section.KEY[2]").
function takeServerErrors(errors){
  state.serverErrors = (errors||[]).map((e)=>{
    const path = String(e.Path||e.path||'');
    const message = String(e.Message||e.message||'invalid value');
    const expected = String(e.Expected||e.expected||'');
    return { path, text: expected ? `${message}: ${expected}` : message };
  });
  const rows = allErrors();
  renderAll();
  if(rows.length) jumpToError(rows[0]);
  setStatus(rows.length ? 'Not saved: the server refused the values marked below.' : 'Not saved: the server refused the file. See the save bar.', true);
}

// The server's preview is the whole file as one hunk; show the changed lines
// with a little context, each group under its [section].
function renderDiff(diff){
  const box = byId('detectorsDiff');
  box.replaceChildren();
  const hunks = compactDiff(diff);
  if(!hunks.length){ box.append(el('p',{class:'muted',text:'No difference in the file.'})); return; }
  hunks.forEach((h)=>{
    box.append(el('div',{class:'det-diff-head',text:`${h.section ? `[${h.section}]` : 'top of the file'} · line ${h.line}`}));
    h.lines.forEach((l)=>{
      const cls = l.kind === '+' ? 'det-diff-line det-diff-add' : l.kind === '-' ? 'det-diff-line det-diff-del' : 'det-diff-line';
      box.append(el('div',{class:cls},el('span',{class:'det-diff-sign','aria-hidden':'true',text:l.kind === ' ' ? '' : l.kind}),el('span',{class:'det-sr',text:l.kind === '+' ? 'added: ' : l.kind === '-' ? 'removed: ' : ''}),l.text === '' ? '\u00a0' : l.text));
    });
  });
}

// What the operator reviewed is what is saved: the draft as it was when the
// diff was made, not as it is when Save is pressed (the page behind the
// dialog cannot be reached meanwhile, and this holds even if it could).
let reviewedBody = '';
let saving = false;

function setSaveModal(open){
  byId('detectorsSaveModal').style.display = open ? 'flex' : 'none';
  const shell = document.querySelector('.shell');
  if(shell){ if(open) shell.setAttribute('inert', ''); else shell.removeAttribute('inert'); }
  if(open) byId('detectorsConfirmSave').focus(); else byId('detectorsSaveBtn').focus();
}

async function saveFlow(){
  if(saving) return;
  const errs = allErrors();
  if(errs.length){ jumpToError(errs[0]); return; }
  const body = JSON.stringify({config:state.draft});
  const v=await api('/api/v1/detectors/validate',{method:'POST',body});
  if(!v.ok){ takeServerErrors(v.errors); return; }
  const p=await api('/api/v1/detectors/preview',{method:'POST',body});
  if(body !== JSON.stringify({config:state.draft})){ setStatus('The draft changed while it was being checked. Press "Review and save" again.', true); return; }
  reviewedBody = body;
  renderDiff(p.diff);
  const risky = (state.draft.core||[]).filter((sec)=>riskNotes(sec).length).map((sec)=>sec.name);
  const warn = byId('detectorsSaveRisk');
  warn.textContent = risky.length ? `Check before you save: ${risky.join(', ')} ${risky.length === 1 ? 'has' : 'have'} BLOCK = permanent with a threshold of 2 or less.` : '';
  warn.style.display = risky.length ? '' : 'none';
  byId('detectorsSaveError').style.display='none';
  setSaveModal(true);
}

async function confirmSave(){
  if(saving || !reviewedBody) return;
  const errBox = byId('detectorsSaveError');
  const buttons = [byId('detectorsConfirmSave'), byId('detectorsCancelSave')];
  errBox.style.display = 'none';
  saving = true;
  buttons.forEach((b)=>{ b.disabled = true; });
  try{
    const r = await fetch('/cfm-admin/api/v1/detectors/config',{method:'PUT',credentials:'include',headers:{'Content-Type':'application/json'},body:reviewedBody});
    const j = await r.json().catch(()=>({}));
    if(!r.ok){
      if(Array.isArray(j.errors) && j.errors.length){ setSaveModal(false); takeServerErrors(j.errors); return; }
      throw new Error(j.error||`HTTP ${r.status}`);
    }
  }catch(e){
    errBox.textContent = `Not saved: ${e.message}`;
    errBox.style.display = 'block';
    return;
  }finally{
    saving = false;
    buttons.forEach((b)=>{ b.disabled = false; });
  }
  reviewedBody = '';
  setSaveModal(false);
  await load();
  setStatus('Saved. A backup of the previous file was taken.');
}

function discardDraft(){
  const n = countChanges(state.original, state.draft).total;
  if(n > 0 && !window.confirm(`Discard ${n === 1 ? 'the change' : `all ${n} changes`}?`)) return;
  state.draft = clone(state.original);
  state.serverErrors = [];
  state.jsonMode = {};
  renderAll();
  setStatus('Changes discarded.');
}

function init(){
  byId('detectorsSaveBtn').onclick=()=>saveFlow().catch((e)=>setStatus(`Not saved: ${e.message}`, true));
  byId('detectorsSrcResolveBtn').onclick=refreshSourceResolution;
  byId('detectorsDiscardBtn').onclick=discardDraft;
  byId('detectorsAddBtn').onclick=()=>selectView('add');
  byId('detectorsReloadBtn').onclick=()=>api('/api/v1/detectors/reload',{method:'POST'}).then(()=>{ setStatus('Detectors reload requested.'); return refreshRuntimeStatus(); }).catch((e)=>setStatus(`Reload failed: ${e.message}`, true));
  byId('detectorsConfirmSave').onclick=confirmSave;
  byId('detectorsCancelSave').onclick=()=>setSaveModal(false);
  byId('detectorsFilter').addEventListener('input',(e)=>{ state.filter = e.target.value; renderList(); if(!STATIC_VIEWS[state.view]) renderDetail(); });
  byId('detectorsAddLeniencyBtn').onclick=openLeniencyModal;
  byId('detectorsAddCatalogBtn').onclick=()=>{ const type = byId('detectorsCatalogType').value; const meta = (state.catalog||[]).find((m)=>m.type_key===type); if(!meta){ setStatus('Select a detector type first.', true); return; } addCoreFromTemplate(type, meta.defaults_template||{}); };
  byId('detectorsCreatePresetBtn').onclick=()=>{ const v = byId('detectorsPresetSelect').value; if(!v){ setStatus('Select a preset first.', true); return; } const [type,presetID]=v.split('::'); const meta = (state.catalog||[]).find((m)=>m.type_key===type); const preset = (meta?.example_presets||[]).find((p)=>p.id===presetID); if(!meta || !preset){ setStatus('Preset not found.', true); return; } addCoreFromTemplate(type, { ...(meta.defaults_template||{}), ...(preset.template||{}) }); };
  byId('detectorsAddCoreFromExampleBtn').onclick=()=>openExamplesModal('core');
  byId('detectorsAddLeniencyFromExampleBtn').onclick=()=>openExamplesModal('leniency');
  byId('detectorsLeniencyConfirm').onclick=confirmAddLeniency;
  byId('detectorsLeniencyCancel').onclick=()=>{ byId('detectorsLeniencyModal').style.display='none'; };
  byId('detectorsExamplesClose').onclick=()=>{ byId('detectorsExamplesModal').style.display='none'; };
  byId('detectorsRefreshBackups').onclick=()=>refreshBackups().catch((e)=>setStatus(e.message, true));
  byId('detectorsInitFromCatalogBtn').onclick=()=>{ state.draft = buildCatalogDefaultsConfig(); state.configExists = true; state.view = defaultView(); renderAll(); setStatus('Draft built from the catalog defaults. Review it, then save.'); };
  document.addEventListener('keydown',(e)=>{
    if(e.key !== 'Escape') return;
    if(byId('detectorsSaveModal').style.display !== 'none' && !saving) setSaveModal(false);
    ['detectorsLeniencyModal','detectorsExamplesModal'].forEach((id)=>{ byId(id).style.display='none'; });
  });
  window.addEventListener('hashchange',()=>{ const v = viewFromHash(); if(v && v !== state.view && state.draft){ state.view = v; renderAll(); } });
  window.addEventListener('beforeunload',(e)=>{ if(!state.draft || countChanges(state.original, state.draft).total === 0) return; e.preventDefault(); e.returnValue=''; });
  autoRefresh(refreshRuntimeStatus, RUNTIME_REFRESH_INTERVAL_MS).start();
  load().catch((e)=>setStatus(e.message,true));
  refreshSourceResolution().catch(()=>{});
}

if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',init,{once:true}); else init();
