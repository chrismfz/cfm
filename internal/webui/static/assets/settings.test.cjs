const test = require('node:test');
const assert = require('node:assert/strict');

const {
  normalizeCode,
  updatePassword,
  startTotpEnrollment,
  confirmTotpEnrollment,
  regenerateRecoveryCodes,
  getRecoveryCodes,
  mountSettingsPage,
  factorsView,
  passwordProblems,
  enrollmentHTML,
  recoveryFileText,
  tabFromHash,
  disableTotp,
} = require('./settings.js');

test('normalizeCode strips non-digits and truncates to 6', () => {
  assert.equal(normalizeCode('1a2b3c4d5e6f7'), '123456');
});

test('updatePassword posts the passwords to the one API route only', async () => {
  const calls = [];
  global.fetch = async (url) => {
    calls.push(url);
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };

  const out = await updatePassword({ currentPassword: 'old-password', newPassword: 'new-password-123' });
  assert.equal(out.endpoint, '/cfm-admin/api/v1/me/password');
  assert.deepEqual(calls, ['/cfm-admin/api/v1/me/password']);
});

test('start/confirm/regenerate mfa happy path', async () => {
  const calls = [];
  global.fetch = async (url) => {
    calls.push(url);
    if (url === '/cfm-admin/me/security/mfa/totp/enroll/start') {
      return { ok: true, status: 200, json: async () => ({ otpauth_uri: 'otpauth://totp/Example?secret=ABC123' }) };
    }
    if (url === '/cfm-admin/me/security/mfa/totp/enroll/confirm') {
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (url === '/cfm-admin/me/security/recovery-codes/regenerate') {
      return { ok: true, status: 200, json: async () => ({ codes: ['A1-B2-C3'] }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  const started = await startTotpEnrollment();
  assert.equal(started.otpauth_uri, 'otpauth://totp/Example?secret=ABC123');

  const confirmed = await confirmTotpEnrollment({ code: '12-34 56' });
  assert.equal(confirmed.ok, true);

  const regenerated = await regenerateRecoveryCodes({ password: 'current-password' });
  assert.deepEqual(getRecoveryCodes(regenerated), ['A1-B2-C3']);

  assert.deepEqual(calls, [
    '/cfm-admin/me/security/mfa/totp/enroll/start',
    '/cfm-admin/me/security/mfa/totp/enroll/confirm',
    '/cfm-admin/me/security/recovery-codes/regenerate',
  ]);
});

test('totp/recovery requests go to goauth\'s routes and nowhere else', async () => {
  const calls = [];
  global.fetch = async (url) => {
    calls.push(url);
    return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
  };

  // Even a 404 is the answer: the /cfm-admin/mfa/... paths this page once
  // retried on were never served by anything.
  await assert.rejects(() => startTotpEnrollment({ password: 'pw' }), /not found/);
  await assert.rejects(() => confirmTotpEnrollment({ code: '123456' }), /not found/);
  await assert.rejects(() => regenerateRecoveryCodes({ password: 'current-password' }), /not found/);

  assert.deepEqual(calls, [
    '/cfm-admin/me/security/mfa/totp/enroll/start',
    '/cfm-admin/me/security/mfa/totp/enroll/confirm',
    '/cfm-admin/me/security/recovery-codes/regenerate',
  ]);
});

test('getRecoveryCodes supports both current and legacy response fields', () => {
  assert.deepEqual(getRecoveryCodes({ codes: ['X1-Y2-Z3'] }), ['X1-Y2-Z3']);
  assert.deepEqual(getRecoveryCodes({ recovery_codes: ['A1-B2-C3'] }), ['A1-B2-C3']);
  assert.deepEqual(getRecoveryCodes({}), []);
});

test('mountSettingsPage displays returned recovery codes from current payload field', async () => {
  const elements = createSettingsDOM();
  elements.reauthPassword.value = 'current-password';

  global.document = {
    getElementById: (id) => elements[id] || null,
  };

  global.fetch = async (url) => {
    if (url.endsWith('/regenerate')) {
      return { ok: true, status: 200, json: async () => ({ codes: ['CODE-1', 'CODE-2'] }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  mountSettingsPage();
  await elements.regenRecoveryBtn.handlers.click();

  assert.equal(elements.recoveryCodes.textContent, 'CODE-1\nCODE-2');
});

test('mountSettingsPage displays returned recovery codes from legacy payload field', async () => {
  const elements = createSettingsDOM();
  elements.reauthPassword.value = 'current-password';

  global.document = {
    getElementById: (id) => elements[id] || null,
  };

  global.fetch = async (url) => {
    if (url.endsWith('/regenerate')) {
      return { ok: true, status: 200, json: async () => ({ recovery_codes: ['LEGACY-1', 'LEGACY-2'] }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  mountSettingsPage();
  await elements.regenRecoveryBtn.handlers.click();

  assert.equal(elements.recoveryCodes.textContent, 'LEGACY-1\nLEGACY-2');
});

test('mountSettingsPage shows the URI, and contacts no QR service, when only otpauth_uri is returned', async () => {
  const elements = createSettingsDOM();

  global.document = {
    getElementById: (id) => elements[id] || null,
  };

  global.fetch = async (url) => {
    if (url === '/cfm-admin/me/security/mfa/totp/enroll/start') {
      return { ok: true, status: 200, json: async () => ({ otpauth_uri: 'otpauth://totp/Test?secret=ONLY_URI' }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  mountSettingsPage();
  await elements.startTotpBtn.handlers.click();

  assert.doesNotMatch(elements.totpQRSurface.innerHTML, /https?:\/\//);
  assert.doesNotMatch(elements.totpQRSurface.innerHTML, /<img/);
  assert.match(elements.totpQRSurface.innerHTML, /otpauth:\/\/totp\/Test\?secret=ONLY_URI/);
});

test('mountSettingsPage shows the QR image the server made', async () => {
  const elements = createSettingsDOM();
  global.document = { getElementById: (id) => elements[id] || null };
  const dataURL = 'data:image/png;base64,iVBORw0KGgo=';
  global.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ otpauth_uri: 'otpauth://totp/Test?secret=SECRETVALUE', qr_data_url: dataURL }),
  });

  mountSettingsPage();
  await elements.startTotpBtn.handlers.click();

  assert.match(elements.totpQRSurface.innerHTML, /<img[^>]+src="data:image\/png;base64,iVBORw0KGgo="/);
  assert.doesNotMatch(elements.totpQRSurface.innerHTML, /https?:\/\//);
});

test('no file under the settings assets names an outside QR service', () => {
  const src = require('node:fs').readFileSync(require('node:path').join(__dirname, 'settings.js'), 'utf8');
  assert.doesNotMatch(src, /qrserver|chart\.googleapis|quickchart/i);
});

test('startTotpEnrollment still supports legacy qr_svg-only payloads', async () => {
  global.fetch = async (url) => {
    if (url.endsWith('/start')) {
      return { ok: true, status: 200, json: async () => ({ qr_svg: '<svg>legacy</svg>' }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  const started = await startTotpEnrollment();
  assert.equal(started.qr_svg, '<svg>legacy</svg>');
});

test('startTotpEnrollment supports otpauth_uri-only payloads', async () => {
  global.fetch = async (url) => {
    if (url.endsWith('/start')) {
      return { ok: true, status: 200, json: async () => ({ otpauth_uri: 'otpauth://totp/Test?secret=URI_ONLY' }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  const started = await startTotpEnrollment();
  assert.equal(started.otpauth_uri, 'otpauth://totp/Test?secret=URI_ONLY');
});

test('startTotpEnrollment supports otpauth_url alias payloads', async () => {
  global.fetch = async (url) => {
    if (url.endsWith('/start')) {
      return { ok: true, status: 200, json: async () => ({ otpauth_url: 'otpauth://totp/Test?secret=URL_ALIAS' }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  const started = await startTotpEnrollment();
  assert.equal(started.otpauth_uri, 'otpauth://totp/Test?secret=URL_ALIAS');
});

test('startTotpEnrollment supports nested data payloads', async () => {
  global.fetch = async (url) => {
    if (url.endsWith('/start')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { otpauth_url: 'otpauth://totp/Test?secret=NESTED' } }),
      };
    }
    throw new Error(`unexpected url ${url}`);
  };

  const started = await startTotpEnrollment();
  assert.equal(started.otpauth_uri, 'otpauth://totp/Test?secret=NESTED');
});

test('unauthorized API responses bubble as errors', async () => {
  global.fetch = async () => ({ ok: false, status: 401, json: async () => ({ error: 'unauthorized' }) });
  await assert.rejects(() => startTotpEnrollment(), /unauthorized/);
});

test('startTotpEnrollment logs payload keys when expected enrollment fields are missing', async () => {
  global.fetch = async (url) => {
    if (url.endsWith('/start')) {
      return { ok: true, status: 200, json: async () => ({ status: 'ok', data: { message: 'started' } }) };
    }
    throw new Error(`unexpected url ${url}`);
  };

  const originalWarn = console.warn;
  const warnCalls = [];
  console.warn = (...args) => warnCalls.push(args);

  try {
    await assert.rejects(() => startTotpEnrollment(), /Enrollment payload missing expected fields/);
  } finally {
    console.warn = originalWarn;
  }

  assert.equal(warnCalls.length, 1);
  assert.equal(warnCalls[0][0], '[TOTP enroll/start] Enrollment payload missing expected fields');
  assert.deepEqual(warnCalls[0][1], {
    endpoint: '/cfm-admin/me/security/mfa/totp/enroll/start',
    payloadKeys: ['status', 'data'],
    nestedDataKeys: ['message'],
  });
});

test('startTotpEnrollment surfaces non-JSON success responses with endpoint context', async () => {
  global.fetch = async (url) => {
    if (url === '/cfm-admin/me/security/mfa/totp/enroll/start') {
      return {
        ok: true,
        status: 200,
        json: async () => {
          throw new Error('invalid json');
        },
        text: async () => '<html>route mismatch</html>',
      };
    }
    throw new Error(`unexpected url ${url}`);
  };

  await assert.rejects(
    () => startTotpEnrollment(),
    /Security endpoint returned non-JSON payload \(HTTP 200, path=\/cfm-admin\/me\/security\/mfa\/totp\/enroll\/start, body=<html>route mismatch<\/html>\)\./
  );
});

function createSettingsDOM() {
  const createElement = () => {
    const handlers = {};
    return {
      value: '',
      textContent: '',
      innerHTML: '',
      style: {},
      handlers,
      addEventListener: (event, handler) => {
        handlers[event] = handler;
      },
    };
  };

  return {
    settingsStatus: createElement(),
    totpQRSurface: createElement(),
    recoveryCodes: createElement(),
    changePasswordBtn: createElement(),
    currentPassword: createElement(),
    newPassword: createElement(),
    startTotpBtn: createElement(),
    confirmTotpBtn: createElement(),
    totpCode: createElement(),
    regenRecoveryBtn: createElement(),
    reauthPassword: createElement(),
  };
}

test('startTotpEnrollment sends the re-authentication password as typed', async () => {
  const bodies = [];
  global.fetch = async (url, options = {}) => {
    bodies.push({ url, body: JSON.parse(options.body) });
    return { ok: true, status: 200, json: async () => ({ otpauth_uri: 'otpauth://totp/Example?secret=ABC123' }) };
  };
  await startTotpEnrollment({ password: '  spaces count  ' });
  await startTotpEnrollment();
  assert.deepEqual(bodies[0].body, { password: '  spaces count  ' });
  assert.deepEqual(bodies[1].body, {}); // a recent MFA proof needs no password
});

test('a refusal is shown as the server worded it', async () => {
  global.fetch = async () => ({
    ok: false,
    status: 401,
    json: async () => ({ error: 're-authentication required (password or recent MFA proof)' }),
  });
  await assert.rejects(() => startTotpEnrollment(), /re-authentication required/);
});

test('regenerateRecoveryCodes sends the password untrimmed', async () => {
  let sent;
  global.fetch = async (_url, options = {}) => {
    sent = JSON.parse(options.body);
    return { ok: true, status: 200, json: async () => ({ codes: ['A1-B2-C3'] }) };
  };
  await regenerateRecoveryCodes({ password: ' padded ' });
  assert.deepEqual(sent, { password: ' padded ' });
  await assert.rejects(() => regenerateRecoveryCodes({ password: '   ' }), /password is required/);
});

test('any answer from an existing route is final, not only 401/403/429', async () => {
  const urls = [];
  global.fetch = async (url) => {
    urls.push(url);
    return { ok: false, status: 400, json: async () => ({ error: 'no pending TOTP enrollment' }) };
  };
  await assert.rejects(() => confirmTotpEnrollment({ code: '123456' }), /no pending TOTP enrollment/);
  assert.deepEqual(urls, ['/cfm-admin/me/security/mfa/totp/enroll/confirm']);
});

test('factorsView: an unknown count is unknown, and codes only alarm with the app on', () => {
  const on = factorsView({ subject: 'chris', has_totp: true, recovery_codes_remaining: 0, passkey_count: 0 });
  assert.equal(on.totpText, 'On');
  assert.equal(on.recoveryText, 'None');
  assert.equal(on.recoveryTone, 'danger');
  const off = factorsView({ subject: 'chris', has_totp: false, recovery_codes_remaining: 0 });
  assert.equal(off.totpTone, 'warn');
  assert.equal(off.recoveryTone, '');
  assert.equal(factorsView({ has_totp: true, recovery_codes_remaining: 2 }).recoveryTone, 'warn');
  assert.equal(factorsView({ has_totp: true, recovery_codes_remaining: 1 }).recoveryText, '1 left');
  assert.equal(factorsView({ has_totp: true, recovery_codes_remaining: 8 }).recoveryTone, 'ok');
  assert.equal(factorsView({ has_totp: false, recovery_codes_remaining: 8 }).recoveryTone, '');
  assert.match(factorsView({ has_totp: false, recovery_codes_remaining: 8 }).recoverySub, /Not asked/);
  for (const bad of [undefined, null, {}, { recovery_codes_remaining: '5' }, { recovery_codes_remaining: -1 }]) {
    const v = factorsView(bad);
    assert.equal(v.recovery, null);
    assert.equal(v.recoveryText, 'Unknown');
    assert.equal(v.totp, false);
  }
  assert.equal(factorsView({ has_totp: 'yes' }).totp, false);
});

test('passwordProblems names the field', () => {
  assert.deepEqual(passwordProblems({ current: 'old-password-1', next: 'new-password-12', confirm: 'new-password-12' }), {});
  assert.ok(passwordProblems({ current: '', next: 'new-password-12', confirm: 'new-password-12' }).current);
  assert.ok(passwordProblems({ current: 'x', next: 'short', confirm: 'short' }).next);
  assert.ok(passwordProblems({ current: 'same-password-1', next: 'same-password-1', confirm: 'same-password-1' }).next);
  const p = passwordProblems({ current: 'x', next: 'new-password-12', confirm: 'new-password-13' });
  assert.ok(p.confirm);
  assert.equal(p.next, undefined);
  // 12 is counted in bytes, as the server counts: six 2-byte letters pass.
  assert.equal(passwordProblems({ current: 'x', next: 'κωδικό', confirm: 'κωδικό' }).next, undefined);
});

test('enrollmentHTML escapes what it shows and offers the setup key', () => {
  const html = enrollmentHTML({ otpauth_uri: 'otpauth://totp/CFM:a?secret=ABC%32DEF&issuer=<b>', qr_svg: 'data:image/png;base64,iVBORw0KGgo=' });
  assert.match(html, /<img class="st-qr-img"[^>]+src="data:image\/png;base64,iVBORw0KGgo="/);
  assert.match(html, />ABC2DEF</);
  assert.doesNotMatch(html, /<b>/);
  assert.doesNotMatch(html, /https?:\/\//);
  // A payload that is neither an svg nor a data URL is text, never markup.
  assert.doesNotMatch(enrollmentHTML({ qr_svg: '<img src=x onerror=alert(1)>' }), /<img src=x/);
  assert.equal(enrollmentHTML({}), '');
});

test('recoveryFileText and tabFromHash', () => {
  const text = recoveryFileText(['A-1', 'B-2'], { subject: 'chris', host: 'node1', when: new Date('2026-12-04T10:20:00Z') });
  assert.equal(text, 'CFM recovery codes for chris on node1\nMade 2026-12-04 10:20 UTC. Each code works once.\n\nA-1\nB-2\n');
  assert.equal(tabFromHash('#config'), 'config');
  assert.equal(tabFromHash('#x'), 'security');
  assert.equal(tabFromHash(''), 'security');
});

test('disableTotp needs the password and posts it to goauth as typed', async () => {
  await assert.rejects(() => disableTotp({ password: '  ' }), /password/i);
  const calls = [];
  global.fetch = async (url, options = {}) => {
    calls.push([url, JSON.parse(options.body)]);
    return { ok: true, status: 200, json: async () => ({ mfa_enabled: false }) };
  };
  await disableTotp({ password: ' pw ' });
  assert.deepEqual(calls, [['/cfm-admin/me/security/mfa/disable', { password: ' pw ' }]]);
});

function fullSettingsDOM() {
  const els = {};
  const make = () => {
    const handlers = {};
    return { value: '', textContent: '', innerHTML: '', className: '', hidden: false, disabled: false, style: {}, attrs: {}, handlers,
      addEventListener: (ev, h) => { handlers[ev] = h; }, setAttribute(k, v) { this.attrs[k] = v; }, focus() {} };
  };
  for (const id of ['settingsSubject', 'settingsTotpState', 'settingsTotpSub', 'settingsRecoveryState', 'settingsRecoverySub', 'settingsFactorsNote',
    'totpPill', 'recoveryPill', 'totpIntro', 'passwordForm', 'changePasswordBtn', 'passwordStatus', 'currentPassword', 'newPassword', 'confirmPassword',
    'currentPasswordError', 'newPasswordError', 'confirmPasswordError', 'totpStartForm', 'startTotpBtn', 'totpStatus', 'totpPassword', 'totpEnroll',
    'totpQRSurface', 'totpConfirmForm', 'confirmTotpBtn', 'cancelTotpBtn', 'totpConfirmStatus', 'totpCode', 'totpDisableBox', 'totpDisableForm',
    'disableTotpBtn', 'totpDisableStatus', 'totpDisablePassword', 'recoveryForm', 'regenRecoveryBtn', 'recoveryStatus', 'reauthPassword',
    'recoveryResult', 'recoveryCodes', 'copyRecoveryBtn', 'downloadRecoveryBtn', 'hideRecoveryBtn', 'recoveryCopyStatus',
    'settingsTabSecurity', 'settingsTabConfig', 'settingsPanelSecurity', 'settingsPanelConfig', 'cfgDriftRefreshBtn', 'cfgDriftStatus', 'cfgDriftBody']) {
    els[id] = make();
  }
  return els;
}
const tick = () => new Promise((r) => setTimeout(r, 0));

test('the page: a password that fails its checks is not sent, a good one clears the form', async () => {
  const els = fullSettingsDOM();
  global.document = { getElementById: (id) => els[id] || null };
  const posts = [];
  global.fetch = async (url, options = {}) => {
    if (url.endsWith('/factors')) return { ok: true, status: 200, json: async () => ({ subject: 'chris', has_totp: false, recovery_codes_remaining: 0 }) };
    posts.push([url, options.body]);
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  mountSettingsPage();
  await tick();
  assert.equal(els.settingsSubject.textContent, 'chris');
  assert.equal(els.totpDisableBox.hidden, true);
  assert.equal(els.startTotpBtn.textContent, 'Set up authenticator');

  els.currentPassword.value = 'old-password-1';
  els.newPassword.value = 'new-password-12';
  els.confirmPassword.value = 'new-password-XX';
  await els.passwordForm.handlers.submit({ preventDefault() {} });
  assert.equal(posts.length, 0);
  assert.match(els.confirmPasswordError.textContent, /not the same/);
  assert.equal(els.passwordStatus.className, 'st-status bad');

  els.confirmPassword.value = 'new-password-12';
  await els.passwordForm.handlers.submit({ preventDefault() {} });
  assert.equal(posts.length, 1);
  assert.equal(posts[0][0], '/cfm-admin/api/v1/me/password');
  assert.equal(els.currentPassword.value + els.newPassword.value + els.confirmPassword.value, '');
  assert.match(els.passwordStatus.textContent, /Password changed/);
  assert.equal(els.changePasswordBtn.disabled, false);
});

test('the page: enrollment shows the QR until confirmed, then asks for recovery codes', async () => {
  const els = fullSettingsDOM();
  global.document = { getElementById: (id) => els[id] || null };
  let totp = false;
  global.fetch = async (url) => {
    if (url.endsWith('/factors')) return { ok: true, status: 200, json: async () => ({ subject: 'chris', has_totp: totp, recovery_codes_remaining: 0 }) };
    if (url.endsWith('/enroll/start')) return { ok: true, status: 200, json: async () => ({ otpauth_uri: 'otpauth://totp/T?secret=S3', qr_data_url: 'data:image/png;base64,AAAA' }) };
    if (url.endsWith('/enroll/confirm')) { totp = true; return { ok: true, status: 200, json: async () => ({ mfa_enabled: true }) }; }
    throw new Error(`unexpected ${url}`);
  };
  mountSettingsPage();
  await tick();
  els.totpPassword.value = 'pw';
  await els.totpStartForm.handlers.submit({ preventDefault() {} });
  assert.equal(els.totpEnroll.hidden, false);
  assert.equal(els.totpStartForm.hidden, true);
  assert.equal(els.totpPassword.value, '');
  assert.match(els.totpQRSurface.innerHTML, /<img/);

  els.totpCode.value = '123456';
  await els.totpConfirmForm.handlers.submit({ preventDefault() {} });
  assert.equal(els.totpEnroll.hidden, true);
  assert.equal(els.totpQRSurface.innerHTML, '');
  assert.equal(els.totpCode.value, '');
  assert.equal(els.totpPill.textContent, 'On');
  assert.equal(els.totpDisableBox.hidden, false);
  assert.equal(els.startTotpBtn.textContent, 'Replace authenticator');
  assert.match(els.totpStatus.textContent, /Make recovery codes now/);
});

test('the page: new recovery codes are shown, and hidden again on request', async () => {
  const els = fullSettingsDOM();
  global.document = { getElementById: (id) => els[id] || null };
  global.fetch = async (url) => {
    if (url.endsWith('/factors')) return { ok: true, status: 200, json: async () => ({ subject: 'chris', has_totp: true, recovery_codes_remaining: 10 }) };
    if (url.endsWith('/regenerate')) return { ok: true, status: 200, json: async () => ({ codes: ['A-1', 'B-2'] }) };
    throw new Error(`unexpected ${url}`);
  };
  mountSettingsPage();
  await tick();
  els.reauthPassword.value = 'pw';
  await els.recoveryForm.handlers.submit({ preventDefault() {} });
  assert.equal(els.recoveryCodes.textContent, 'A-1\nB-2');
  assert.equal(els.recoveryResult.hidden, false);
  assert.equal(els.reauthPassword.value, '');
  els.hideRecoveryBtn.handlers.click();
  assert.equal(els.recoveryCodes.textContent, '');
  assert.equal(els.recoveryResult.hidden, true);
});

test('the page: a refused factors read says so and shows no state', async () => {
  const els = fullSettingsDOM();
  global.document = { getElementById: (id) => els[id] || null };
  global.fetch = async () => ({ ok: false, status: 500, json: async () => ({ error: 'could not load factors' }) });
  mountSettingsPage();
  await tick();
  assert.match(els.settingsFactorsNote.textContent, /could not load factors/);
  assert.equal(els.totpPill.textContent, '—');
  // Unread is not "off": the turn-off stays reachable.
  assert.equal(els.totpDisableBox.hidden, false);
});

test('the page: Cancel does nothing while the confirmation is out', async () => {
  const els = fullSettingsDOM();
  global.document = { getElementById: (id) => els[id] || null };
  let release;
  global.fetch = async (url) => {
    if (url.endsWith('/factors')) return { ok: true, status: 200, json: async () => ({ subject: 'c', has_totp: false, recovery_codes_remaining: 0 }) };
    if (url.endsWith('/enroll/start')) return { ok: true, status: 200, json: async () => ({ otpauth_uri: 'otpauth://totp/T?secret=S3' }) };
    if (url.endsWith('/enroll/confirm')) { await new Promise((r) => { release = r; }); return { ok: true, status: 200, json: async () => ({}) }; }
    throw new Error(`unexpected ${url}`);
  };
  mountSettingsPage();
  await tick();
  await els.totpStartForm.handlers.submit({ preventDefault() {} });
  els.totpCode.value = '123456';
  const confirming = els.totpConfirmForm.handlers.submit({ preventDefault() {} });
  await tick();
  els.cancelTotpBtn.handlers.click();
  assert.equal(els.totpEnroll.hidden, false);
  assert.doesNotMatch(els.totpStatus.textContent, /Cancelled/);
  // And no second request starts while one is out.
  els.totpDisablePassword.value = 'pw';
  await els.totpDisableForm.handlers.submit({ preventDefault() {} });
  assert.equal(els.totpDisablePassword.value, 'pw');
  release();
  await confirming;
  assert.equal(els.totpEnroll.hidden, true);
});

test('enrollmentHTML without an image opens the setup key and never emits markup from the answer', () => {
  const html = enrollmentHTML({ otpauth_uri: 'otpauth://totp/T?secret=S3' });
  assert.match(html, /No QR image is available/);
  assert.match(html, /<details class="st-manual" open>/);
  const svg = enrollmentHTML({ qr_svg: '<svg></svg><img src=x onerror=alert(1)>', otpauth_uri: 'otpauth://totp/T?secret=S3' });
  assert.doesNotMatch(svg, /<svg|<img/);
});
