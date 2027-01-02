import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isOn, keyChanges, countChanges, sectionId, parseSectionId, sectionState,
  headerCounts, matchesQuery, matchingKeys, splitDuration, joinDuration,
  newSectionKeys, sectionTypes
} from './detectors-model.js';

const saved = () => ({
  global: { DEFAULT_EVERY: '60s', PTR: '1' },
  core: [
    { name: 'ssh', keys: { ENABLED: '1', BLOCK: '15m', THRESHOLD: '5' } },
    { name: 'mysql_governor', keys: { ENABLED: '1', KILL_WINDOW: '10m', KILL_PER_DB_PER_WINDOW: '8' } },
    { name: 'waf_security', keys: { ENABLED: '1', BLOCK: '6h', DRY_RUN: '1' } },
    { name: 'ftp', keys: { ENABLED: '0', BLOCK: 'dryrun' } },
  ],
  leniency: [{ name: 'ssh.leniency', keys: { MATCH_COUNTRY: 'GR', BLOCK: '30m' } }],
  advanced: [{ name: 'weird', raw_lines: ['[weird]', 'x'] }],
});

test('an untouched draft has no changes', () => {
  assert.deepEqual(countChanges(saved(), saved()), { total: 0, sections: [] });
});

test('changed, added and removed keys each count once, per section', () => {
  const d = saved();
  d.core[1].keys.KILL_PER_DB_PER_WINDOW = '12';
  d.core[1].keys.MODE = 'enforce';
  delete d.core[0].keys.THRESHOLD;
  d.global.PTR = '0';
  const c = countChanges(saved(), d);
  assert.equal(c.total, 4);
  assert.deepEqual(c.sections.map((s) => [s.id, s.count]), [
    ['global', 1], ['core:ssh', 1], ['core:mysql_governor', 2],
  ]);
});

test('a value typed back to the saved one is not a change', () => {
  const d = saved();
  d.core[0].keys.BLOCK = '1h';
  d.core[0].keys.BLOCK = '15m';
  assert.equal(countChanges(saved(), d).total, 0);
});

test('a new section counts its keys and is marked added; a removed one counts once', () => {
  const d = saved();
  d.core.push({ name: 'exim', keys: { ENABLED: '0', BLOCK: 'dryrun', EVERY: '2s' } });
  d.leniency = [];
  const c = countChanges(saved(), d);
  assert.deepEqual(c.sections, [
    { id: 'core:exim', name: 'exim', kind: 'core', count: 3, added: true },
    { id: 'leniency:ssh.leniency', name: 'ssh.leniency', kind: 'leniency', count: 1, added: false },
  ]);
});

test('an edited raw block is one change', () => {
  const d = saved();
  d.advanced[0].raw_lines = ['[weird]', 'y'];
  assert.deepEqual(countChanges(saved(), d).sections, [
    { id: 'advanced', name: 'Raw blocks', kind: 'advanced', count: 1, added: false },
  ]);
});

test('keyChanges names the kind of each difference', () => {
  assert.deepEqual(keyChanges({ A: '1', B: '2' }, { A: '1', B: '3', C: '4' }), [
    { key: 'B', kind: 'changed' }, { key: 'C', kind: 'added' },
  ]);
  assert.deepEqual(keyChanges({ A: '1' }, {}), [{ key: 'A', kind: 'removed' }]);
});

test('section ids round-trip, with a colon in the name', () => {
  assert.deepEqual(parseSectionId(sectionId('core', 'custom:auth')), { kind: 'core', name: 'custom:auth' });
  assert.deepEqual(parseSectionId('global'), { kind: 'global', name: '' });
});

test('a section is a dry run only while it is on', () => {
  const s = saved();
  assert.deepEqual(sectionState(s.core[0]), { on: true, dryRun: false });
  assert.deepEqual(sectionState(s.core[2]), { on: true, dryRun: true }); // DRY_RUN = 1
  assert.deepEqual(sectionState(s.core[3]), { on: false, dryRun: false }); // off, BLOCK = dryrun
  assert.deepEqual(sectionState({ keys: { ENABLED: 'yes', BLOCK: 'DryRun' } }), { on: true, dryRun: true });
});

test('the state is read through the cleaner the caller passes', () => {
  const clean = (v) => String(v ?? '').split(';')[0].trim();
  assert.deepEqual(sectionState({ keys: { ENABLED: '0 ; mail node' } }), { on: true, dryRun: false });
  assert.deepEqual(sectionState({ keys: { ENABLED: '0 ; mail node' } }, clean), { on: false, dryRun: false });
});

test('a section is on unless ENABLED says off, as the daemon reads it', async () => {
  const { enabledOn } = await import('./detectors-model.js');
  for (const v of ['1', 'yes', 'TRUE', 'on', '', undefined, 'maybe']) assert.equal(enabledOn(v), true, String(v));
  for (const v of ['0', 'no', 'False', ' off ']) assert.equal(enabledOn(v), false, String(v));
  assert.deepEqual(sectionState({ keys: { BLOCK: 'dryrun' } }), { on: true, dryRun: true });
});

test('header counts', () => {
  assert.deepEqual(headerCounts(saved()), { sections: 5, on: 3, dryRun: 1 });
  assert.deepEqual(headerCounts(null), { sections: 0, on: 0, dryRun: 0 });
});

test('the filter matches a section name or a key name, any case', () => {
  const s = saved();
  assert.equal(matchesQuery(s.core[1], ''), true);
  assert.equal(matchesQuery(s.core[1], 'GOVERN'), true);
  assert.equal(matchesQuery(s.core[1], 'kill_window'), true);
  assert.equal(matchesQuery(s.core[0], 'kill'), false);
  assert.deepEqual(matchingKeys(s.core[1], 'kill'), ['KILL_WINDOW', 'KILL_PER_DB_PER_WINDOW']);
  assert.deepEqual(matchingKeys(s.core[1], ''), []);
});

test('only a plain duration is split into number and unit', () => {
  assert.deepEqual(splitDuration('10m'), { n: '10', unit: 'm' });
  assert.deepEqual(splitDuration('7d'), { n: '7', unit: 'd' });
  for (const raw of ['1h30m', '1.5h', '"20s"', '2s ; note', '0', '', '500ms', ' 10m', '-5m']) {
    assert.equal(splitDuration(raw), null, raw);
  }
});

test('joinDuration never writes a bare unit', () => {
  assert.equal(joinDuration('12', 'm'), '12m');
  assert.equal(joinDuration('', 'm'), '');
  const sp = splitDuration('90s');
  assert.equal(joinDuration(sp.n, sp.unit), '90s');
});

test('isOn knows the daemon words', () => {
  for (const v of ['1', 'true', 'YES', ' on ']) assert.equal(isOn(v), true, v);
  for (const v of ['0', 'no', '', undefined, 'maybe']) assert.equal(isOn(v), false, String(v));
});

test('compactDiff keeps the changed lines with context, per section', async () => {
  const { compactDiff } = await import('./detectors-model.js');
  const file = ['# top', '[global]', 'A = 1', '', '[ssh]', 'ENABLED = 1', 'X = 1', 'Y = 2', 'Z = 3', 'W = 4', 'V = 5', '', '[exim]', 'ENABLED = 0'];
  const diff = ['--- detectors.conf', '+++ detectors.conf', '@@ -1,14 +1,14 @@']
    .concat(file.map((l) => {
      if (l === 'Y = 2') return '-Y = 2\n+Y = 20';
      if (l === 'ENABLED = 0') return '-ENABLED = 0\n+ENABLED = 1';
      return ` ${l}`;
    })).join('\n') + '\n';
  const hunks = compactDiff(diff, 1);
  assert.equal(hunks.length, 2);
  assert.deepEqual(hunks[0], {
    section: 'ssh', line: 7,
    lines: [{ kind: ' ', text: 'X = 1' }, { kind: '-', text: 'Y = 2' }, { kind: '+', text: 'Y = 20' }, { kind: ' ', text: 'Z = 3' }],
  });
  assert.equal(hunks[1].section, 'exim');
  assert.deepEqual(hunks[1].lines.map((l) => l.kind + l.text), [' [exim]', '-ENABLED = 0', '+ENABLED = 1']);
});

test('compactDiff: no change, an empty diff and a line that starts with a diff sign', async () => {
  const { compactDiff } = await import('./detectors-model.js');
  assert.deepEqual(compactDiff('--- f\n+++ f\n@@ -1,0 +1,0 @@\n'), []);
  assert.deepEqual(compactDiff(''), []);
  assert.deepEqual(compactDiff(undefined), []);
  // A file line that itself starts with "-" or "@@" is content after the header.
  const hunks = compactDiff('--- f\n+++ f\n@@ -1,2 +1,3 @@\n [a]\n+-- note\n @@ odd\n', 0);
  assert.deepEqual(hunks, [{ section: 'a', line: 2, lines: [{ kind: '+', text: '-- note' }] }]);
});

test('newSectionKeys: a detector that would block starts as a dry run, and [waf] has no BLOCK', () => {
  assert.deepEqual(newSectionKeys('ssh_auth', { WINDOW: '5m' }), { ENABLED: '0', BLOCK: 'dryrun', WINDOW: '5m' });
  assert.deepEqual(newSectionKeys('ssh_auth', { ENABLED: '1', BLOCK: '1h' }), { ENABLED: '1', BLOCK: '1h' });
  assert.deepEqual(newSectionKeys('waf', { ENABLED: '1' }), { ENABLED: '1' });
  assert.deepEqual(newSectionKeys('waf'), { ENABLED: '0' });
});

test('sectionTypes: the whole type comes before its first word', () => {
  assert.deepEqual(sectionTypes('waf_security.leniency'), ['waf_security.leniency', 'waf_security', 'waf']);
  assert.deepEqual(sectionTypes('custom:mine'), ['custom:mine', 'custom']);
  assert.deepEqual(sectionTypes('ssh_2'), ['ssh_2', 'ssh']);
  assert.deepEqual(sectionTypes('waf'), ['waf']);
  assert.deepEqual(sectionTypes(''), []);
});
