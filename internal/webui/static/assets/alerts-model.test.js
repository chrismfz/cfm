import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeFilters, filtersFromHash, filtersToHash, apiQuery, filterChips, withoutFilter,
  withFilter, withHours, clearedFilters, drillInto, fmtTTL, actionText, bucketStep,
  timeBuckets, alertAsText, NOT_DELIVERED,
} from './alerts-model.js';

test('the default view is the plain address, and a hash round-trips', () => {
  assert.deepEqual(filtersFromHash(''), { hours: '24' });
  assert.equal(filtersToHash({}), '');
  const f = filtersFromHash('#hours=168&kind=WAF%2FSQLI&min_severity=warning&group_by=kind,ip&q=union+select');
  assert.deepEqual(f, { kind: 'WAF/SQLI', min_severity: 'warning', q: 'union select', hours: '168', group_by: 'kind,ip' });
  assert.deepEqual(filtersFromHash(`#${filtersToHash(f)}`), f);
});

test('a hash the page cannot use is repaired, not obeyed', () => {
  assert.deepEqual(filtersFromHash('#hours=999999&evil=1&group_by=Kind, kind,drop,ip,vhost'), { hours: '24', group_by: 'kind,ip' });
  assert.deepEqual(filtersFromHash('#from=200&to=100'), { hours: '24' });
  assert.deepEqual(filtersFromHash('#from=abc&to=100'), { hours: '24' });
  assert.deepEqual(filtersFromHash('#group_by=ip,hour'), { hours: '24', group_by: 'ip' });
  for (const bad of ['#from=1&to=1e21', '#from=1e3&to=2e3', '#from=0x10&to=0x1000', '#from=-5&to=10', '#from=1.5&to=9']) {
    assert.deepEqual(filtersFromHash(bad), { hours: '24' }, bad);
  }
  // a chip never states what the API ignores
  assert.deepEqual(filtersFromHash('#min_severity=junk&mode=maybe'), { hours: '24' });
  // a from/to bucket sits on top of the window, which the API is not sent
  const bucket = filtersFromHash('#hours=168&from=100&to=3700');
  assert.deepEqual(bucket, { from: '100', to: '3700', hours: '168' });
  assert.equal(apiQuery(bucket), 'from=100&to=3700');
  assert.deepEqual(withoutFilter(bucket, 'from'), { hours: '168' });
  assert.equal(apiQuery({ severity: '-', delivery: '!notified', mode: '-' }), 'severity=-&delivery=%21notified&mode=-&hours=24');
});

test('the API query carries the filters, and the grouping only when asked', () => {
  const f = { hours: '6', ip: '203.0.113.5', group_by: 'kind' };
  assert.equal(apiQuery(f), 'ip=203.0.113.5&hours=6');
  assert.equal(apiQuery(f, { limit: 100, cursor: '' }), 'ip=203.0.113.5&hours=6&limit=100');
  assert.equal(apiQuery(f, { group_by: 'kind', top: '200' }), 'ip=203.0.113.5&hours=6&group_by=kind&top=200');
});

test('chips name each active filter, and removing one keeps the rest', () => {
  const f = normalizeFilters({ category: 'WAF', min_severity: 'warning', vhost: 'shop.example.gr', asn: '-', q: 'sleep', from: '3600', to: '7200' });
  const chips = filterChips(f, (s) => `t${s}`);
  assert.deepEqual(chips.map((c) => c.label), [
    'time: t3600 – t7200', 'category: WAF', 'severity: warning and above', 'network: none', 'vhost: shop.example.gr', 'search: sleep',
  ]);
  assert.deepEqual(withoutFilter(f, 'from'), { category: 'WAF', min_severity: 'warning', asn: '-', vhost: 'shop.example.gr', q: 'sleep', hours: '24' });
  // the default time text
  assert.equal(filterChips({ from: '0', to: '10' }).length, 0);
  assert.equal(filterChips({ from: '3600', to: '7200' })[0].label, 'time: 1970-01-01T01:00:00.000Z – 1970-01-01T02:00:00.000Z');
  assert.equal(withoutFilter(f, 'vhost').vhost, undefined);
  assert.deepEqual(filterChips({ delivery: NOT_DELIVERED }).map((c) => c.label), ['delivery: not delivered']);
  assert.deepEqual(filterChips({ min_severity: 'critical' }).map((c) => c.label), ['severity: critical']);
});

test('setting a filter; exact severity and the floor replace each other', () => {
  let f = withFilter({ min_severity: 'warning' }, 'severity', 'info');
  assert.deepEqual(f, { severity: 'info', hours: '24' });
  f = withFilter(f, 'min_severity', 'critical');
  assert.deepEqual(f, { min_severity: 'critical', hours: '24' });
  assert.deepEqual(withFilter(f, 'min_severity', ''), { hours: '24' });
  // clearing one of the two leaves the other alone
  assert.deepEqual(withFilter({ severity: 'info' }, 'min_severity', ''), { severity: 'info', hours: '24' });
  assert.deepEqual(withHours({ from: '100', to: '3700', ip: '1.2.3.4' }, '6'), { ip: '1.2.3.4', hours: '6' });
  assert.deepEqual(clearedFilters({ hours: '6', ip: '1.2.3.4', q: 'x', group_by: 'kind' }), { hours: '6', group_by: 'kind' });
});

test('a click on a group narrows to exactly that group', () => {
  const base = { hours: '168', group_by: 'severity,ip', min_severity: 'warning' };
  // one severity, not "this and above"
  assert.deepEqual(drillInto(base, ['severity', 'ip'], { severity: 'warning', ip: '203.0.113.5' }),
    { severity: 'warning', ip: '203.0.113.5', hours: '168' });
  // the group with no value
  assert.deepEqual(drillInto({ group_by: 'severity' }, ['severity'], { severity: '' }), { severity: '-', hours: '24' });
  assert.deepEqual(drillInto({ group_by: 'asn' }, ['asn'], { asn: '0' }), { asn: '-', hours: '24' });
  assert.deepEqual(drillInto({ group_by: 'vhost' }, ['vhost'], { vhost: '' }), { vhost: '-', hours: '24' });
  // a time bucket replaces the window
  assert.deepEqual(drillInto({ hours: '168', group_by: 'hour' }, ['hour'], { hour: '2026-12-04T14:00:00Z' }),
    { from: String(Date.parse('2026-12-04T14:00:00Z') / 1000), to: String(Date.parse('2026-12-04T15:00:00Z') / 1000), hours: '168' });
  assert.deepEqual(drillInto({ group_by: 'day,kind' }, ['day', 'kind'], { day: '2026-12-04', kind: 'WAF/SQLI' }),
    { kind: 'WAF/SQLI', from: String(Date.parse('2026-12-04T00:00:00Z') / 1000), to: String(Date.parse('2026-12-05T00:00:00Z') / 1000), hours: '24' });
  // the alerts with no ban
  assert.deepEqual(drillInto({ group_by: 'mode' }, ['mode'], { mode: '' }), { mode: '-', hours: '24' });
  // a group the API cannot be asked for stays a group: never a list of everything
  for (const d of ['kind', 'category', 'delivery', 'reason', 'hour']) {
    assert.deepEqual(drillInto({ group_by: d, q: 'old' }, [d], { [d]: '' }), { q: 'old', hours: '24', group_by: d }, d);
  }
  assert.deepEqual(drillInto({ group_by: 'reason' }, ['reason'], { reason: 'UNION SELECT' }), { q: 'UNION SELECT', hours: '24' });
});

test('ttl and action text', () => {
  assert.equal(fmtTTL(0), '');
  assert.equal(fmtTTL(21600), '6h');
  assert.equal(fmtTTL(604800), '7d');
  assert.equal(fmtTTL(90), '90s');
  assert.equal(actionText({ mode: 'ttl', ttl_sec: 21600 }), 'ban 6h');
  assert.equal(actionText({ mode: 'permanent' }), 'ban permanent');
  assert.equal(actionText({ ttl_sec: 900 }), 'ban 15m');
  assert.equal(actionText({ mode: 'dryrun' }), 'dryrun');
  assert.equal(actionText({}), '');
});

test('the bars cover the whole window, quiet hours included', () => {
  assert.equal(bucketStep(0, 24 * 3600), 'hour');
  assert.equal(bucketStep(0, 720 * 3600), 'day');
  const from = Date.parse('2026-12-04T10:20:00Z') / 1000;
  const to = Date.parse('2026-12-04T13:20:00Z') / 1000;
  const b = timeBuckets([
    { key: { hour: '2026-12-04T11:00:00Z' }, count: 4 },
    { key: { hour: '2026-12-04T13:00:00Z' }, count: 1 },
    { key: { hour: 'junk' }, count: 9 },
  ], from, to, 'hour');
  assert.deepEqual(b.map((x) => x.count), [0, 4, 0, 1]);
  assert.equal(b[0].from, Date.parse('2026-12-04T10:00:00Z') / 1000);
  const d = timeBuckets([{ key: { day: '2026-12-03' }, count: 7 }], Date.parse('2026-12-02T00:00:00Z') / 1000, Date.parse('2026-12-04T00:00:00Z') / 1000, 'day');
  assert.deepEqual(d.map((x) => x.count), [0, 7]);
  assert.deepEqual(timeBuckets(null, 0, 0, 'hour'), []);
  // the page's clock is behind the server's: the newest hour still gets its bar
  const late = timeBuckets([{ key: { hour: '2026-12-04T14:00:00Z' }, count: 3 }], from, to, 'hour');
  assert.deepEqual(late.map((x) => x.count), [0, 0, 0, 0, 3]);
});

test('an alert as text', () => {
  const text = alertAsText({
    kind: 'WAF/SQLI', severity: 'critical', time: '2026-12-04T14:32:07Z', ip: '203.0.113.57', country: 'Vietnam', country_iso: 'VN',
    asn: 'AS45899 VNPT', vhost: 'shop.example.gr', reason: 'UNION SELECT', mode: 'ttl', ttl_sec: 21600, delivery: 'notified',
    samples: ['GET /a 403', '', 'GET /b 403'],
  });
  assert.equal(text, [
    'WAF/SQLI (critical) at 2026-12-04T14:32:07Z', 'IP: 203.0.113.57', 'Country: Vietnam · VN', 'Network: AS45899 VNPT',
    'Vhost: shop.example.gr', 'Reason: UNION SELECT', 'Action: ban 6h', 'Delivery: notified', 'Sample lines:', '  GET /a 403', '  GET /b 403',
  ].join('\n'));
  assert.equal(alertAsText({ ts_unix: 0 }), 'alert at 1970-01-01T00:00:00.000Z');
});
