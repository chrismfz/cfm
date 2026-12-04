const test = require('node:test');
const assert = require('node:assert/strict');

const api = require('./settings.js');
const { configDriftView } = api;

test('configDriftView reports clean configs', () => {
  const v = configDriftView({
    ok: true,
    detectors_conf: {
      name: 'detectors.conf',
      stock_found: true,
      live_found: true,
      report: { missing_sections: [], missing_keys: [], extra_sections: [], extra_keys: [], value_diffs: 3 },
    },
    cfm_conf: {
      name: 'cfm.conf',
      stock_found: true,
      live_found: true,
      report: { missing_keys: [], stock_keys: 40, live_keys: 40 },
    },
  });
  assert.equal(v.total, 0);
  assert.equal(v.headlineTone, 'ok');
  assert.match(v.headline, /No drift/);
});

test('configDriftView: a missing section is to review, a missing key runs its default', () => {
  const v = configDriftView({
    ok: true,
    detectors_conf: {
      name: 'detectors.conf',
      stock_found: true,
      live_found: true,
      report: {
        missing_sections: ['waf_security'],
        missing_keys: [{ section: 'challenge_cookie_discard', key: 'MIN_SOLVES' }],
        extra_sections: ['cpanel'],
        extra_keys: [],
        value_diffs: 1,
      },
    },
    cfm_conf: { name: 'cfm.conf', stock_found: true, live_found: true, report: { missing_keys: [], stock_keys: 40, live_keys: 40 } },
  });
  // The missing section is a detector that does not run; the missing key runs
  // its built-in default, so it is listed but not counted as to review.
  assert.equal(v.total, 1);
  assert.equal(v.info, 1);
  assert.equal(v.headlineTone, 'warn');
  const det = v.files.find((f) => f.name === 'detectors.conf');
  assert.equal(det.tone, 'warn');
  assert.ok(det.lines.some((l) => l.text.includes('waf_security')));
  assert.ok(det.lines.some((l) => l.text.includes('MIN_SOLVES') && l.text.includes('challenge_cookie_discard')));
  assert.ok(det.lines.some((l) => /differ in VALUE/.test(l.text)));
});

test('configDriftView handles the flat cfm.conf missing-keys shape', () => {
  const v = configDriftView({
    ok: true,
    detectors_conf: { name: 'detectors.conf', stock_found: false },
    cfm_conf: {
      name: 'cfm.conf',
      stock_found: true,
      live_found: true,
      report: { missing_keys: ['MCP'], stock_keys: 41, live_keys: 40 },
    },
  });
  assert.equal(v.total, 1);
  const cfm = v.files.find((f) => f.name === 'cfm.conf');
  assert.equal(cfm.tone, 'warn');
  assert.ok(cfm.lines.some((l) => l.text.includes('MCP')));
});

test('configDriftView degrades gracefully: no stock file, unreadable live, bad payload', () => {
  const noStock = configDriftView({ ok: true, detectors_conf: { name: 'detectors.conf', stock_found: false, note: 'stock reference not found' } });
  const detBlock = noStock.files.find((f) => f.name === 'detectors.conf');
  assert.equal(detBlock.tone, 'muted');
  assert.ok(detBlock.lines[0].text.includes('not found'));

  const errLive = configDriftView({
    ok: true,
    detectors_conf: { name: 'detectors.conf', stock_found: true, error: 'parse live: boom' },
    cfm_conf: { name: 'cfm.conf', stock_found: false },
  });
  const detErr = errLive.files.find((f) => f.name === 'detectors.conf');
  assert.equal(detErr.tone, 'warn');
  assert.ok(detErr.lines.some((l) => l.text.includes('boom')));

  const empty = configDriftView(null);
  assert.ok(empty.headline.length > 0);
  assert.deepEqual(empty.files.map((f) => f.missingTotal), [0, 0]);
});

test('configDriftView: a file that was not compared is never "no drift"', () => {
  const view = configDriftView({
    ok: true,
    detectors_conf: { name: 'detectors.conf', stock_found: true, live_found: false, error: 'open /etc/cfm/detectors.conf: permission denied' },
    cfm_conf: { name: 'cfm.conf', stock_found: true, report: { missing_keys: [], stock_keys: 3 } },
  });
  assert.equal(view.total, 0);
  assert.equal(view.headlineTone, 'warn');
  assert.match(view.headline, /Not compared: detectors\.conf/);
  assert.doesNotMatch(view.headline, /No drift/);
  assert.equal(view.files[0].compared, false);
  assert.equal(view.files[1].compared, true);
});

test('configDriftView: a section for a service this host does not run is not to review', () => {
  const v = configDriftView({
    ok: true,
    detectors_conf: {
      name: 'detectors.conf',
      stock_found: true,
      live_found: true,
      report: { missing_sections: ['postfix_queues', 'ngm_auth'], missing_keys: [], value_diffs: 0 },
      absent_service_sections: [
        { section: 'postfix_queues', why: 'no postfix service on this host' },
        { section: 'ngm_auth', why: '/var/log/ngm/auth.log does not exist on this host' },
      ],
    },
    cfm_conf: { name: 'cfm.conf', stock_found: true, live_found: true, report: { classified: true, stock_keys: 40, live_keys: 40 } },
  });
  assert.equal(v.total, 0);
  assert.equal(v.headlineTone, 'ok');
  assert.match(v.headline, /Nothing missing that changes what runs/);
  const det = v.files.find((f) => f.name === 'detectors.conf');
  assert.ok(det.lines.some((l) => l.tone === 'muted' && l.text.includes('postfix_queues (no postfix service on this host)')));
});

test('configDriftView: classified cfm.conf counts only the keys whose shipped value differs (titan 2026-12-04)', () => {
  const v = configDriftView({
    ok: true,
    detectors_conf: { name: 'detectors.conf', stock_found: false },
    cfm_conf: {
      name: 'cfm.conf',
      stock_found: true,
      live_found: true,
      report: {
        missing_keys: ['MCP', 'OUTBOUND_ALLOW_GIDS', 'OUTBOUND_ALLOW_USERS', 'WAF_LOG_FILE'],
        in_overlay: ['API_URL', 'AUTH_TOKEN'],
        default_same: ['MCP', 'WAF_LOG_FILE'],
        differs: ['OUTBOUND_ALLOW_USERS'],
        optional: ['OUTBOUND_ALLOW_GIDS'],
        classified: true,
        stock_keys: 120,
        live_keys: 80,
      },
    },
  });
  assert.equal(v.total, 1);
  assert.equal(v.info, 3);
  const cfm = v.files.find((f) => f.name === 'cfm.conf');
  assert.equal(cfm.tone, 'warn');
  assert.ok(cfm.lines.some((l) => l.tone === 'warn' && l.text.includes('OUTBOUND_ALLOW_USERS')));
  assert.ok(cfm.lines.some((l) => l.tone === 'muted' && l.text.includes('cfm.api.conf') && l.text.includes('AUTH_TOKEN')));
  assert.ok(cfm.lines.some((l) => l.tone === 'muted' && l.text.includes('MCP') && l.text.includes('built-in default')));
  assert.ok(!cfm.lines.some((l) => l.tone === 'warn' && l.text.includes('MCP')));
});

test('configDriftView: a live cfm.conf that does not parse says so instead of classifying', () => {
  const v = configDriftView({
    ok: true,
    detectors_conf: { name: 'detectors.conf', stock_found: false },
    cfm_conf: {
      name: 'cfm.conf',
      stock_found: true,
      live_found: true,
      live_parse_error: 'config: invalid line 12',
      report: { missing_keys: ['MCP', 'WAF_LOG_FILE'], stock_keys: 120, live_keys: 80 },
    },
  });
  const cfm = v.files.find((f) => f.name === 'cfm.conf');
  assert.equal(cfm.tone, 'warn');
  assert.ok(cfm.lines.some((l) => l.tone === 'warn' && l.text.includes('does not parse') && l.text.includes('invalid line 12')));
  assert.ok(!cfm.lines.some((l) => l.text.includes('shipped value differs')));
});
