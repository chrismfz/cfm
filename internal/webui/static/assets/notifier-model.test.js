import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeConfig, parseList, uniqueName, renameChannel, removeChannel, changeSummary, errorTarget,
  errorsByPath, enabledMutation, testBody, applyTemplate, sparkline, relativeAge, fmtBytes, tabFromHash,
  channelFields,
} from './notifier-model.js';

const saved = () => ({
  notifier: { enabled: true, default_cooldown: '5m', subject_template: 's', body_template: 'b', max_entries: 5000, max_age: '30d' },
  dedupe: { key: 'k', cooldown: '10m' },
  channels: [
    { id: 'mail', type: 'sendmail', enabled: true, to: ['ops@example.com'], path: '/usr/sbin/sendmail' },
    { id: 'slack', type: 'slack_webhook', enabled: false, webhook_url: 'https://hooks.example/x' },
  ],
  detectors: { '*': { notify: true, channels: ['mail'] }, 'CLAM/INFECTED': { notify: true, channels: ['mail', 'slack'], min_severity: 'warning', cooldown: '1m' } },
});

test('normalizeConfig gives every channel an id and a to list, detectors as a map', () => {
  const c = normalizeConfig({ channels: [{ name: ' a ', type: 'smtp' }, null], detectors: [{ key: 'X', notify: false, channels: ['a'] }, { name: '' }] });
  assert.deepEqual(c.channels, [{ name: ' a ', id: 'a', type: 'smtp', enabled: true, to: [] }]);
  assert.deepEqual(c.detectors, { X: { notify: false, channels: ['a'], min_severity: '', cooldown: '' } });
  assert.deepEqual(normalizeConfig(null), { notifier: {}, dedupe: {}, channels: [], detectors: {} });
  // the input is not touched
  const src = saved();
  normalizeConfig(src).channels[0].to.push('x');
  assert.deepEqual(src.channels[0].to, ['ops@example.com']);
});

test('parseList splits on commas, spaces and new lines, once each', () => {
  assert.deepEqual(parseList(' a@b, c@d\n a@b ;e@f '), ['a@b', 'c@d', 'e@f']);
  assert.deepEqual(parseList(''), []);
});

test('uniqueName', () => {
  assert.equal(uniqueName('smtp', ['mail']), 'smtp');
  assert.equal(uniqueName('mail', ['Mail', 'mail-2']), 'mail-3');
});

test('renameChannel follows into the routes', () => {
  const c = normalizeConfig(saved());
  c.channels[0].id = 'email';
  assert.equal(renameChannel(c, 'mail', 'email'), true);
  assert.deepEqual(c.detectors['*'].channels, ['email']);
  assert.deepEqual(c.detectors['CLAM/INFECTED'].channels, ['email', 'slack']);
  // a half-typed (empty) name, or one two channels share, moves nothing
  assert.equal(renameChannel(c, 'email', ''), false);
  c.channels[0].id = 'slack';
  assert.equal(renameChannel(c, 'email', 'slack'), false);
  assert.deepEqual(c.detectors['*'].channels, ['email']);
});

test('removeChannel drops it from the routes', () => {
  const c = normalizeConfig(saved());
  removeChannel(c, 0);
  assert.deepEqual(c.channels.map((x) => x.id), ['slack']);
  assert.deepEqual(c.detectors['*'].channels, []);
  assert.deepEqual(c.detectors['CLAM/INFECTED'].channels, ['slack']);
});

test('changeSummary counts channels, routes, templates and settings', () => {
  assert.deepEqual(changeSummary(saved(), saved()), { count: 0, parts: [], text: '0 unsaved changes' });
  const d = normalizeConfig(saved());
  d.channels[0].to.push('noc@example.com');
  d.channels.push({ id: 'new', type: 'smtp', enabled: true, to: [] });
  delete d.detectors['*'];
  d.notifier.subject_template = 'other';
  d.dedupe.cooldown = '1h';
  d.notifier.enabled = false;
  const s = changeSummary(saved(), d);
  assert.equal(s.count, 6);
  assert.deepEqual(s.parts, ['2 channels', '1 route', 'templates & dedupe', '1 setting']);
  assert.equal(changeSummary(saved(), { ...saved(), dedupe: { key: 'k', cooldown: '11m' } }).text, '1 unsaved change');
  // white space the server trims anyway is not a change
  const w = saved();
  w.notifier.subject_template = ' s ';
  assert.equal(changeSummary(saved(), w).count, 0);
});

test('errorTarget places the server paths', () => {
  assert.deepEqual(errorTarget('channels[1].webhook_url'), { tab: 'channels', path: 'channels[1].webhook_url', index: 1, field: 'webhook_url' });
  assert.deepEqual(errorTarget("detectors['CLAM/INFECTED'].channels[1]"), { tab: 'routing', path: "detectors['CLAM/INFECTED'].channels", key: 'CLAM/INFECTED', field: 'channels' });
  assert.deepEqual(errorTarget("detectors['a]'b'].cooldown"), { tab: 'routing', path: "detectors['a]'b'].cooldown", key: "a]'b", field: 'cooldown' });
  assert.equal(errorTarget('dedupe.cooldown').tab, 'templates');
  assert.deepEqual(errorTarget('notifier.max_age'), { tab: '', path: 'notifier.max_age' });
});

test('errorsByPath groups by page field', () => {
  const m = errorsByPath([
    { path: "detectors['*'].channels[0]", message: 'channel reference does not exist' },
    { path: "detectors['*'].channels[1]", message: 'channel reference does not exist' },
    { path: 'channels[0].host', message: 'smtp host is required' },
    'loose text',
  ]);
  assert.deepEqual([...m], [["detectors['*'].channels", ['channel reference does not exist']], ['channels[0].host', ['smtp host is required']], ['', ['loose text']]]);
  assert.equal(errorsByPath(null).size, 0);
});

test('enabledMutation writes the saved section, not the draft', () => {
  assert.deepEqual(enabledMutation(saved(), false), { notifier: { ...saved().notifier, enabled: false } });
});

test('testBody carries the event under payload', () => {
  assert.deepEqual(testBody(['mail'], ' hi ', ''), { channels: ['mail'], payload: { severity: 'info', src_ip: '203.0.113.10', reason: 'Manual test from the Notifier page', subject: 'hi' } });
});

test('applyTemplate fills plain fields and leaves the rest', () => {
  assert.equal(applyTemplate('[CFM] {{.Kind}} from {{ .Host }} {{.Nope}} {{if .X}}y{{end}}'), '[CFM] NOTIFIER/TEST from edge-1 {{.Nope}} {{if .X}}y{{end}}');
});

test('formatters', () => {
  assert.equal(sparkline([0, 0]), '');
  assert.equal(sparkline([0, 4, 8]), '▁▅█');
  assert.equal(relativeAge('2026-12-04T10:00:00Z', Date.parse('2026-12-04T10:00:30Z')), '30s ago');
  assert.equal(relativeAge('2026-12-01T10:00:00Z', Date.parse('2026-12-04T10:00:30Z')), '3d ago');
  assert.equal(relativeAge(''), '');
  assert.equal(fmtBytes(0), '0 B');
  assert.equal(fmtBytes(1536), '1.5 KB');
  assert.equal(tabFromHash('#tab=routing'), 'routing');
  assert.equal(tabFromHash('#tab=history'), 'overview');
  assert.deepEqual(channelFields('slack').map((f) => f.key), ['webhook_url', 'mention', 'username', 'icon_emoji']);
  assert.deepEqual(channelFields('pager'), []);
});
