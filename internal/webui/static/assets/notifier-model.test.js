import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeConfig, parseList, uniqueName, removeChannel, changeSummary, errorTarget,
  errorsByPath, enabledBody, testBody, applyTemplate, sparkline, relativeAge, fmtBytes, tabFromHash,
  channelFields, channelRefs, followRenames, newChannel, retypeChannel, renameRoute, hasRoute, getRoute, setRoute, maskSecret,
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

test('normalizeConfig spells a route\'s channels as the channel is spelled', () => {
  const c = normalizeConfig({ channels: [{ id: 'Mail', type: 'sendmail' }], detectors: { '*': { channels: ['mail', 'MAIL', 'gone'] } } });
  assert.deepEqual(c.detectors['*'].channels, ['Mail', 'gone']);
});

// Typing a new name passes through every prefix of it.
function type(cfg, refs, index, text) {
  for (let n = 1; n <= text.length; n++) { cfg.channels[index].id = text.slice(0, n); followRenames(cfg, refs); }
}

test('followRenames: the routes follow a channel to its new name', () => {
  const c = normalizeConfig(saved());
  const refs = channelRefs(c);
  type(c, refs, 0, 'email');
  assert.deepEqual(c.detectors['*'].channels, ['email']);
  assert.deepEqual(c.detectors['CLAM/INFECTED'].channels, ['email', 'slack']);
  assert.deepEqual(refs, ['email', 'slack']);
  // an emptied name moves nothing; the routes wait for the next one
  c.channels[0].id = '';
  assert.equal(followRenames(c, refs), false);
  assert.deepEqual(c.detectors['*'].channels, ['email']);
  type(c, refs, 0, 'ops');
  assert.deepEqual(c.detectors['*'].channels, ['ops']);
});

test('followRenames: a name typed THROUGH another channel\'s name keeps the routes apart', () => {
  const c = normalizeConfig({
    channels: [{ id: 'mail', type: 'sendmail' }, { id: 'mail2', type: 'sendmail' }],
    detectors: { a: { channels: ['mail'] }, b: { channels: ['mail2'] }, both: { channels: ['mail', 'mail2'] } },
  });
  const refs = channelRefs(c);
  type(c, refs, 0, 'mail2');
  assert.deepEqual(c.detectors.a.channels, ['mail'], 'held back while the name is another channel\'s');
  type(c, refs, 0, 'mail3');
  assert.deepEqual(c.detectors.a.channels, ['mail3']);
  assert.deepEqual(c.detectors.b.channels, ['mail2']);
  assert.deepEqual(c.detectors.both.channels, ['mail3', 'mail2']);
});

test('followRenames: a rename held back is taken up when the name is freed', () => {
  const c = normalizeConfig({
    channels: [{ id: 'mail', type: 'sendmail' }, { id: 'smtp', type: 'smtp' }],
    detectors: { a: { channels: ['mail'] }, b: { channels: ['smtp'] } },
  });
  const refs = channelRefs(c);
  type(c, refs, 1, 'mail');
  // held at the last free name typed on the way
  assert.deepEqual(c.detectors.b.channels, ['mai']);
  assert.deepEqual(c.detectors.a.channels, ['mail']);
  type(c, refs, 0, 'old');
  assert.deepEqual(c.detectors.a.channels, ['old']);
  assert.deepEqual(c.detectors.b.channels, ['mail']);
  assert.deepEqual(refs, ['old', 'mail']);
});

test('removeChannel drops it from the routes, by what the routes call it', () => {
  const c = normalizeConfig(saved());
  const refs = channelRefs(c);
  c.channels[0].id = 'slack'; // half-way through a rename: the routes still say mail
  followRenames(c, refs);
  removeChannel(c, 0, refs);
  assert.deepEqual(c.channels.map((x) => x.id), ['slack']);
  assert.deepEqual(refs, ['slack']);
  assert.deepEqual(c.detectors['*'].channels, []);
  assert.deepEqual(c.detectors['CLAM/INFECTED'].channels, ['slack']);
});

test('removeChannel with an index that is not there removes nothing', () => {
  const c = normalizeConfig(saved());
  removeChannel(c, -1);
  removeChannel(c, 7);
  assert.deepEqual(c.channels.map((x) => x.id), ['mail', 'slack']);
  assert.deepEqual(c.detectors['*'].channels, ['mail']);
});

test('newChannel is off; retypeChannel keeps only the new type\'s fields', () => {
  assert.deepEqual(newChannel('sendmail', ['sendmail']), { id: 'sendmail-2', type: 'sendmail', enabled: false, to: [] });
  assert.deepEqual(newChannel('smtp', []), { id: 'smtp', type: 'smtp', enabled: false, to: [], starttls: true });
  assert.equal(newChannel('slack_webhook', []).id, 'slack');
  const ch = { id: 'x', type: 'smtp', enabled: true, to: ['a@b'], host: 'h:25', from: 'f@b', user: 'u', pass: 'p', starttls: true, insecure_skip_verify: true };
  assert.deepEqual(retypeChannel({ ...ch }, 'slack_webhook'), { id: 'x', type: 'slack_webhook', enabled: true, to: [] });
  assert.deepEqual(retypeChannel({ ...ch }, 'sendmail'), { id: 'x', type: 'sendmail', enabled: true, to: ['a@b'], from: 'f@b' });
  assert.equal(retypeChannel({ id: 'y', type: 'sendmail', enabled: true, to: [] }, 'smtp').starttls, true);
  assert.equal(retypeChannel({ id: 'y', type: 'smtp', enabled: true, to: [], starttls: false }, 'smtp').starttls, false);
});

test('route keys are own properties, whatever is typed', () => {
  const c = normalizeConfig({ detectors: JSON.parse('{"__proto__":{"notify":false},"waf":{}}') });
  assert.deepEqual(Object.keys(c.detectors).sort(), ['__proto__', 'waf']);
  assert.equal(getRoute(c, '__proto__').notify, false);
  assert.equal(hasRoute(c, 'constructor'), false);
  assert.equal(getRoute(c, 'toString'), undefined);
  setRoute(c, 'constructor', { notify: true, channels: [], min_severity: '', cooldown: '' });
  assert.equal(hasRoute(c, 'constructor'), true);
  assert.equal(JSON.parse(JSON.stringify(c)).detectors.constructor.notify, true);
  assert.equal(changeSummary({ detectors: {} }, c).parts[0], '3 routes');
  // a rename: lower-cased, refused onto a key that is taken
  assert.equal(renameRoute(c, 'waf', ' WAF/SQLi '), '');
  assert.equal(hasRoute(c, 'waf/sqli') && !hasRoute(c, 'waf'), true);
  assert.match(renameRoute(c, 'waf/sqli', 'Constructor'), /already a route for constructor/);
  assert.equal(hasRoute(c, 'waf/sqli'), true);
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

test('changeSummary: "not set" in any spelling is not a change; channels match by name', () => {
  const d = normalizeConfig(saved());
  // a field typed in and cleared again, a switch flipped and flipped back
  d.channels[0].from = '';
  d.channels[1].mention = '';
  d.channels[1].starttls = false;
  d.notifier.hostname_override = '';
  d.notifier.rate_limit_per_min = 0;
  d.detectors['*'].cooldown = '';
  assert.equal(changeSummary(saved(), d).count, 0);
  // the server returns the channels sorted: another order is not a change
  d.channels.reverse();
  assert.equal(changeSummary(saved(), d).count, 0);
  // a rename counts once, not as every channel after it
  const r = normalizeConfig(saved());
  r.channels[0].id = 'zmail';
  assert.deepEqual(changeSummary(saved(), r).parts, ['1 channel']);
  const gone = normalizeConfig(saved());
  gone.channels.shift();
  assert.deepEqual(changeSummary(saved(), gone).parts, ['1 channel']);
  // a switch that IS set differs
  const on = normalizeConfig(saved());
  on.channels[1].enabled = true;
  assert.equal(changeSummary(saved(), on).count, 1);
});

test('errorTarget places the server paths', () => {
  assert.deepEqual(errorTarget('channels[1].webhook_url'), { tab: 'channels', path: 'channels[1].webhook_url', index: 1, field: 'webhook_url' });
  assert.deepEqual(errorTarget("detectors['CLAM/INFECTED'].channels[1]"), { tab: 'routing', path: "detectors['CLAM/INFECTED'].channels", key: 'CLAM/INFECTED', field: 'channels' });
  assert.deepEqual(errorTarget("detectors['a]'b'].cooldown"), { tab: 'routing', path: "detectors['a]'b'].cooldown", key: "a]'b", field: 'cooldown' });
  assert.equal(errorTarget('dedupe.cooldown').tab, 'templates');
  for (const p of ['notifier.body_template', 'notifier.subject_template', 'dedupe.key', 'notifier.max_age', 'notifier.max_entries', 'notifier.rate_limit_per_min', 'notifier.hostname_override']) {
    assert.deepEqual(errorTarget(p), { tab: 'templates', path: p });
  }
  assert.equal(errorTarget("detectors['a]b'].name").tab, 'routing');
  // a setting the page has no field for
  assert.deepEqual(errorTarget('notifier.jsonl_path'), { tab: '', path: 'notifier.jsonl_path' });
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

test('enabledBody names the flag and nothing else', () => {
  assert.deepEqual(enabledBody(false), { enabled: false });
  assert.deepEqual(enabledBody(1), { enabled: true });
});

test('maskSecret hides a password or webhook URL in a diff line', () => {
  assert.equal(maskSecret('pass = hunter2'), 'pass = •••••• (hidden)');
  assert.equal(maskSecret('webhook_url = https://hooks.slack.com/services/T/B/x'), 'webhook_url = •••••• (hidden)');
  assert.equal(maskSecret('pass = ${ENV:CFM_SMTP_PASS}'), 'pass = ${ENV:CFM_SMTP_PASS}');
  assert.equal(maskSecret('host = smtp.example.com:587'), 'host = smtp.example.com:587');
  assert.equal(maskSecret('subject_template = pass = x'), 'subject_template = pass = x');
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
  assert.deepEqual(channelFields('smtp').map((f) => f.key), ['host', 'from', 'to', 'user', 'pass', 'starttls', 'insecure_skip_verify']);
  assert.deepEqual(channelFields('slack').map((f) => f.key), ['webhook_url', 'mention', 'username', 'icon_emoji']);
  assert.deepEqual(channelFields('pager'), []);
});
