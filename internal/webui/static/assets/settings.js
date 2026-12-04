(() => {
  // goauth's account-security routes. Each list once had a second, "legacy"
  // /cfm-admin/mfa/... path; nothing ever served those.
  const ROUTES = {
    totpEnrollStart: ['/cfm-admin/me/security/mfa/totp/enroll/start'],
    totpEnrollConfirm: ['/cfm-admin/me/security/mfa/totp/enroll/confirm'],
    recoveryRegenerate: ['/cfm-admin/me/security/recovery-codes/regenerate'],
    mfaDisable: ['/cfm-admin/me/security/mfa/disable'],
    factors: '/cfm-admin/me/security/factors',
  };

  function normalizeCode(raw) {
    return String(raw || '').replace(/\D+/g, '').slice(0, 6);
  }

  async function parseAPIError(res, fallback = 'Request failed') {
    if (!res) return fallback;
    try {
      const payload = await res.json();
      if (payload && typeof payload.error === 'string' && payload.error.trim()) return payload.error;
    } catch (_) {}
    return `${fallback} (HTTP ${res.status})`;
  }

  async function requestJSON(path, { method = 'POST', body } = {}) {
    const res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: body == null ? undefined : JSON.stringify(body),
    });
    if (!res.ok) {
      const error = new Error(await parseAPIError(res, 'Security request failed'));
      error.status = res.status;
      throw error;
    }
    try {
      return await res.json();
    } catch (_) {
      const rawText = typeof res.text === 'function' ? await res.text().catch(() => '') : '';
      const snippet = String(rawText || '').trim().slice(0, 200);
      throw new Error(
        `Security endpoint returned non-JSON payload (HTTP ${res.status}, path=${path}${snippet ? `, body=${snippet}` : ''}).`
      );
    }
  }

  async function requestJSONWithFallback(paths, options = {}) {
    let lastErr;
    for (const path of paths) {
      try {
        const payload = await requestJSON(path, options);
        return { payload, endpoint: path };
      } catch (err) {
        // Only a route that is not there (404/405, or a non-JSON page served
        // in its place, which carries no status) is a reason to try the next
        // path. Any other answer is this route's answer and is the one to
        // show: a wrong or missing password, a rate limit, "no pending
        // enrollment". Falling through would replace it with the legacy
        // path's "not found" and send the request body there as well.
        if (err && err.status && err.status !== 404 && err.status !== 405) throw err;
        lastErr = err;
      }
    }
    throw lastErr || new Error('Security request failed');
  }

  async function updatePassword({ currentPassword, newPassword }) {
    if (!String(currentPassword || '').trim() || !String(newPassword || '').trim()) {
      throw new Error('Current and new password are required.');
    }
    // Counted as the server counts it: bytes of UTF-8.
    if (byteLength(String(newPassword)) < 12) {
      throw new Error('New password must be at least 12 characters.');
    }
    // One route. This used to try /cfm-admin/me/password first, which is not
    // an API endpoint (the page shell answers it), so both passwords were
    // posted there on every change before the real request.
    await requestJSON('/cfm-admin/api/v1/me/password', {
      body: { current_password: currentPassword, new_password: newPassword },
    });
    return { endpoint: '/cfm-admin/api/v1/me/password' };
  }

  // Starting an enrollment changes a sign-in factor, so the server asks for the
  // account password with it (goauth: "re-authentication required"), unless
  // this session passed an MFA check in the last 10 minutes. The password is
  // sent as typed: it is not trimmed anywhere on the server either.
  async function startTotpEnrollment({ password } = {}) {
    const body = password ? { password: String(password) } : {};
    const { payload, endpoint } = await requestJSONWithFallback(ROUTES.totpEnrollStart, { body });
    const nested = payload && typeof payload.data === 'object' ? payload.data : {};

    const readFirstNonEmpty = (...values) => {
      for (const value of values) {
        if (typeof value === 'string' && value.trim()) return value.trim();
      }
      return '';
    };

    const otpauthURI = readFirstNonEmpty(payload?.otpauth_uri, payload?.otpauth_url, nested?.otpauth_uri, nested?.otpauth_url);
    const qrPayload = readFirstNonEmpty(payload?.qr_svg, payload?.qr, payload?.qr_data_url, nested?.qr_svg, nested?.qr, nested?.qr_data_url);

    if (!otpauthURI && !qrPayload) {
      const payloadKeys = Object.keys(payload || {});
      const nestedDataKeys = Object.keys(nested || {});
      console.warn('[TOTP enroll/start] Enrollment payload missing expected fields', { endpoint, payloadKeys, nestedDataKeys });
      throw new Error(
        `Enrollment start succeeded, but enrollment payload missing expected fields (Enrollment payload missing expected fields; endpoint=${endpoint}; keys=${payloadKeys.join(',') || 'none'}; nested=${nestedDataKeys.join(',') || 'none'}).`
      );
    }

    return {
      ...(payload || {}),
      otpauth_uri: otpauthURI || payload?.otpauth_uri || '',
      qr_svg: qrPayload || payload?.qr_svg || '',
      qr: qrPayload || payload?.qr || '',
    };
  }

  async function confirmTotpEnrollment({ code }) {
    const normalized = normalizeCode(code);
    if (normalized.length !== 6) throw new Error('Enter a valid 6-digit authenticator code.');
    const { payload } = await requestJSONWithFallback(ROUTES.totpEnrollConfirm, { body: { code: normalized } });
    return payload;
  }

  async function regenerateRecoveryCodes({ password }) {
    // Sent as typed: a password is not trimmed at login or when it is set, so
    // trimming it here made one with a leading or trailing space fail.
    const typed = String(password || '');
    if (!typed.trim()) throw new Error('Re-authentication password is required to regenerate recovery codes.');
    const { payload } = await requestJSONWithFallback(ROUTES.recoveryRegenerate, { body: { password: typed } });
    return payload;
  }

  function getRecoveryCodes(payload) {
    if (Array.isArray(payload?.codes)) return payload.codes;
    if (Array.isArray(payload?.recovery_codes)) return payload.recovery_codes;
    return [];
  }

  // ── Stock vs live config drift (GET /api/v1/system/config-drift) ──────────

  function escapeHTML(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // configDriftView shapes the endpoint payload into renderable blocks. Pure —
  // exported for tests. tone: 'ok' | 'warn' | 'muted'
  function configDriftView(payload) {
    const p = payload || {};
    const fileBlock = (f) => {
      // compared is false when the file could not be checked at all (no stock
      // reference, live file unreadable): that is not "nothing missing".
      const out = { name: f?.name || 'file', stockFound: !!f?.stock_found, liveFound: f?.live_found !== false, lines: [], missingTotal: 0, infoTotal: 0, tone: 'ok', compared: false };
      if (!out.stockFound) {
        out.tone = 'muted';
        out.lines.push({ text: f?.note || 'Stock reference not found on this host.', tone: 'muted' });
        return out;
      }
      const rep = f?.report;
      if (!rep) {
        out.tone = 'warn';
        out.lines.push({ text: f?.error || 'Live config not readable.', tone: 'warn' });
        return out;
      }
      out.compared = true;
      const missingSections = Array.isArray(rep.missing_sections) ? rep.missing_sections : [];
      const missingKeys = Array.isArray(rep.missing_keys) ? rep.missing_keys : [];
      const extraSections = Array.isArray(rep.extra_sections) ? rep.extra_sections : [];
      const extraKeys = Array.isArray(rep.extra_keys) ? rep.extra_keys : [];
      const valueDiffs = Number(rep.value_diffs || 0);
      const flatMissing = Array.isArray(rep.missing_keys) && typeof rep.missing_keys[0] === 'string' ? rep.missing_keys : null;
      const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

      if (flatMissing || (rep.classified && !Array.isArray(rep.missing_sections))) {
        // cfm.conf shape: plain string list. An absent key runs the built-in
        // default; the daemon splits the list by what adding it would do.
        const inOverlay = list(rep.in_overlay);
        if (inOverlay.length) out.lines.push({ text: `Set in cfm.api.conf, where the daemon reads them (fine): ${inOverlay.join(', ')}`, tone: 'muted' });
        const missing = flatMissing || [];
        if (rep.classified) {
          const differs = list(rep.differs);
          const same = list(rep.default_same);
          const optional = list(rep.optional);
          out.missingTotal = differs.length;
          out.infoTotal = same.length + optional.length;
          if (differs.length) {
            out.tone = 'warn';
            out.lines.push({ text: `Not in your file, and the shipped value differs from what runs (${differs.length}): ${differs.join(', ')}`, tone: 'warn' });
            out.lines.push({ text: 'Adding one of these as shipped changes behaviour. Compare with the stock cfm.conf and decide per key.', tone: 'muted', indent: true });
          }
          if (same.length) out.lines.push({ text: `Not in your file, but the built-in default IS the shipped value, so nothing to do (${same.length}): ${same.join(', ')}`, tone: 'muted' });
          if (optional.length) out.lines.push({ text: `Shipped commented out, an opt-in (${optional.length}): ${optional.join(', ')}`, tone: 'muted' });
          if (!missing.length) out.lines.push({ text: `No missing keys (${Number(rep.stock_keys || 0)} stock keys all present).`, tone: 'ok' });
          return out;
        }
        // Not classified: an older daemon, or a live file that does not
        // parse (then nothing can say what runs). Every absent key counts.
        if (typeof f?.live_parse_error === 'string' && f.live_parse_error) {
          out.tone = 'warn';
          out.lines.push({ text: `Your cfm.conf does not parse (${f.live_parse_error}), so what each missing key runs cannot be checked. Fix the file first.`, tone: 'warn' });
        }
        out.missingTotal = missing.length;
        if (missing.length) {
          out.tone = 'warn';
          out.lines.push({ text: `Missing keys (documented in stock, absent from live): ${missing.join(', ')}`, tone: 'warn' });
        } else {
          out.lines.push({ text: `No missing keys (${Number(rep.stock_keys || 0)} stock keys all present in live).`, tone: 'ok' });
        }
        return out;
      }

      // detectors.conf. A missing SECTION is a detector that does not run on
      // this node, unless its service is not here at all. A missing KEY in a
      // section that exists runs that detector's built-in default.
      const absent = new Map((Array.isArray(f?.absent_service_sections) ? f.absent_service_sections : [])
        .filter((a) => a && typeof a.section === 'string')
        .map((a) => [a.section, String(a.why || '')]));
      const toAdd = missingSections.filter((sec) => !absent.has(sec));
      const notHere = missingSections.filter((sec) => absent.has(sec));
      out.missingTotal = toAdd.length;
      out.infoTotal = notHere.length + missingKeys.length;
      if (toAdd.length) {
        out.tone = 'warn';
        out.lines.push({ text: `Sections not in your file, so these detectors do not run here (${toAdd.length}): ${toAdd.join(', ')}`, tone: 'warn' });
        out.lines.push({ text: 'Copy a block from the stock file into /etc/cfm/ (or a detectors.d overlay) to turn it on. detectors.conf is read again on its own, no restart needed.', tone: 'muted', indent: true });
      }
      if (notHere.length) {
        out.lines.push({ text: `Not on this host, nothing to add: ${notHere.map((sec) => `${sec} (${absent.get(sec)})`).join(', ')}`, tone: 'muted' });
      }
      if (missingKeys.length) {
        out.lines.push({ text: `Keys your sections do not set (${missingKeys.length}). Each runs the detector's built-in default; add one only to choose another value:`, tone: 'muted' });
        missingKeys.forEach((k) => out.lines.push({ text: `[${k.section}] ${k.key}`, tone: 'muted', indent: true }));
      }
      if (!missingSections.length && !missingKeys.length) {
        out.lines.push({ text: 'Live config covers every stock section and key.', tone: 'ok' });
      }
      if (extraSections.length) out.lines.push({ text: `Extra live-only sections (fine): ${extraSections.join(', ')}`, tone: 'muted' });
      if (extraKeys.length) out.lines.push({ text: `Extra live-only keys (fine): ${extraKeys.map((k) => `[${k.section}] ${k.key}`).join(', ')}`, tone: 'muted' });
      if (valueDiffs) out.lines.push({ text: `${valueDiffs} key(s) differ in VALUE from stock — expected; per-host values are normal.`, tone: 'muted' });
      return out;
    };

    const detectors = fileBlock(p.detectors_conf);
    const cfm = fileBlock(p.cfm_conf);
    const total = detectors.missingTotal + cfm.missingTotal;
    const unread = [detectors, cfm].filter((f) => !f.compared).map((f) => f.name);
    const info = detectors.infoTotal + cfm.infoTotal;
    let headline = 'No drift: live configs cover every required stock section/key.';
    if (!p.ok) headline = 'Drift check failed.';
    else if (total > 0) headline = `${total} shipped setting(s) to review in ${[detectors, cfm].filter((f) => f.missingTotal > 0).map((f) => f.name).join(' + ')}.`;
    else if (unread.length) headline = 'Nothing is known to be missing.';
    else if (info > 0) headline = 'Nothing missing that changes what runs.';
    if (p.ok && info > 0) headline += ` ${info} absent item(s) run their built-in default or do not apply to this host (listed below, nothing to do).`;
    if (p.ok && unread.length) headline += ` Not compared: ${unread.join(' + ')}.`;
    return {
      total,
      info,
      unread,
      headline,
      headlineTone: !p.ok || total > 0 || unread.length ? 'warn' : 'ok',
      files: [detectors, cfm],
    };
  }

  // ── What the page shows (pure, exported for tests) ───────────────────────

  // factorsView shapes GET /me/security/factors. A count that is not a number
  // is unknown (null), never 0: "0 left" would be a false alarm.
  function factorsView(payload) {
    const p = payload && typeof payload === 'object' ? payload : {};
    const totp = p.has_totp === true;
    const n = Number.isInteger(p.recovery_codes_remaining) && p.recovery_codes_remaining >= 0 ? p.recovery_codes_remaining : null;
    const passkeys = Number.isInteger(p.passkey_count) && p.passkey_count > 0 ? p.passkey_count : 0;
    let recoveryTone = '';
    let recoveryText = 'Unknown';
    let recoverySub = '';
    if (n !== null) {
      recoveryText = n === 0 ? 'None' : n === 1 ? '1 left' : `${n} left`;
      if (!totp) {
        // Turning the authenticator off keeps the codes; sign-in does not ask
        // for them.
        recoverySub = n ? 'Not asked while the authenticator is off.' : 'Used with the authenticator app.';
      } else if (n === 0) {
        recoveryTone = 'danger';
        recoverySub = 'Without the app you cannot sign in. Make codes below.';
      } else if (n <= 3) {
        recoveryTone = 'warn';
        recoverySub = 'Running low: make new codes below.';
      } else {
        recoveryTone = 'ok';
      }
    }
    return {
      subject: typeof p.subject === 'string' ? p.subject : '',
      totp,
      totpText: totp ? 'On' : 'Off',
      totpTone: totp ? 'ok' : 'warn',
      totpSub: totp ? (passkeys ? `Plus ${passkeys} passkey${passkeys === 1 ? '' : 's'}.` : 'Asked at every sign-in.') : 'Sign-in asks for the password only.',
      recovery: n,
      recoveryText,
      recoveryTone,
      recoverySub,
      passkeys,
    };
  }

  // passwordProblems is the reason each field of the password form cannot be
  // sent, keyed by field. The length rule is the server's (12, counted as it
  // counts: bytes of UTF-8); the two others are the page's own.
  function passwordProblems({ current, next, confirm } = {}) {
    const out = {};
    const cur = String(current || '');
    const nw = String(next || '');
    if (!cur.trim()) out.current = 'Type your current password.';
    if (!nw.trim()) out.next = 'Type a new password.';
    else if (byteLength(nw) < 12) out.next = 'At least 12 characters.';
    else if (nw === cur) out.next = 'The new password is the same as the current one.';
    if (!out.next && String(confirm || '') !== nw) out.confirm = 'The two new passwords are not the same.';
    return out;
  }

  function byteLength(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s).length;
    return unescape(encodeURIComponent(s)).length;
  }

  // enrollmentHTML is what the enrollment panel shows for an enroll/start
  // answer: the server's QR image when it sent one, and always the setup key
  // for typing it in by hand. The otpauth URI holds the TOTP secret, so
  // nothing here may leave the page (an outside QR service once got it).
  function enrollmentHTML(result) {
    const esc = (v) => escapeHTML(v).replace(/'/g, '&#39;');
    const qr = typeof result?.qr_svg === 'string' ? result.qr_svg.trim() : '';
    const uri = typeof result?.otpauth_uri === 'string' ? result.otpauth_uri.trim() : '';
    let html = '';
    // Only a data URL is shown as an image. Markup from the answer (an
    // `<svg…>` string was once put into the page as it came) is text.
    const image = /^data:image\/(png|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(qr);
    if (image) {
      html += `<img class="st-qr-img" alt="QR code for the authenticator app" src="${qr}" />`;
    } else if (uri || qr) {
      html += '<p class="muted">No QR image is available. Type the setup key into your authenticator app instead.</p>';
      if (qr && !uri) html += `<pre class="st-codes mono">${esc(qr)}</pre>`;
    }
    if (uri) {
      const secret = secretFromURI(uri);
      html += `<details class="st-manual"${image ? '' : ' open'}><summary>${image ? 'Cannot scan? Type it in' : 'Setup key'}</summary>`;
      if (secret) html += `<p class="muted">Setup key (time-based, 6 digits):</p><pre class="st-codes mono">${esc(secret)}</pre>`;
      html += `<p class="muted">Full enrollment URI:</p><pre class="st-codes mono">${esc(uri)}</pre></details>`;
    }
    return html;
  }

  function secretFromURI(uri) {
    const m = /[?&]secret=([^&#]+)/i.exec(String(uri || ''));
    if (!m) return '';
    try { return decodeURIComponent(m[1]); } catch (_) { return m[1]; }
  }

  // recoveryFileText is the downloaded file: the codes, whose they are and
  // when they were made.
  function recoveryFileText(codes, { subject = '', host = '', when = new Date() } = {}) {
    const head = [`CFM recovery codes${subject ? ` for ${subject}` : ''}${host ? ` on ${host}` : ''}`,
      `Made ${when.toISOString().slice(0, 16).replace('T', ' ')} UTC. Each code works once.`, ''];
    return head.concat(codes.map(String)).join('\n') + '\n';
  }

  function tabFromHash(hash) {
    return String(hash || '').replace(/^#/, '') === 'config' ? 'config' : 'security';
  }

  async function loadFactors() {
    return requestJSON(ROUTES.factors, { method: 'GET' });
  }

  // Turning the factor off asks for the password like any change to one.
  async function disableTotp({ password } = {}) {
    const typed = String(password || '');
    if (!typed.trim()) throw new Error('Type your password to turn the authenticator off.');
    const { payload } = await requestJSONWithFallback(ROUTES.mfaDisable, { body: { password: typed } });
    return payload;
  }

  function driftHTML(view) {
    const esc = escapeHTML;
    let html = `<p class="det-callout${view.headlineTone === 'ok' ? '' : ' bad'}">${esc(view.headline)}</p>`;
    view.files.forEach((f) => {
      const pill = f.missingTotal || (!f.compared && f.tone === 'warn') ? 'pill warn' : f.compared && !f.infoTotal ? 'pill ok' : 'pill';
      const label = f.missingTotal ? `${f.missingTotal} to review` : !f.compared ? 'not compared' : f.infoTotal ? `${f.infoTotal} at default` : 'complete';
      html += `<details class="st-drift"${f.missingTotal || !f.compared ? ' open' : ''}><summary><strong>${esc(f.name)}</strong> <span class="${pill}">${esc(label)}</span></summary><ul class="list-compact">`;
      if (f.lines.length === 0) html += '<li class="muted">Nothing to report.</li>';
      f.lines.forEach((l) => {
        html += `<li class="${l.indent ? 'st-indent ' : ''}${l.tone === 'warn' ? '' : 'muted'}">${esc(l.text)}</li>`;
      });
      html += '</ul></details>';
    });
    return html;
  }

  async function loadConfigDrift() {
    const statusEl = document.getElementById('cfgDriftStatus');
    const bodyEl = document.getElementById('cfgDriftBody');
    const say = (msg, bad = false) => {
      if (!statusEl) return;
      statusEl.textContent = msg;
      statusEl.className = bad ? 'st-status bad' : 'st-status';
    };
    try {
      say('Checking…');
      const payload = await requestJSON('/cfm-admin/api/v1/system/config-drift', { method: 'GET' });
      const view = configDriftView(payload);
      if (bodyEl) bodyEl.innerHTML = driftHTML(view);
      say(`Checked at ${new Date().toLocaleTimeString()}.`);
      return view;
    } catch (err) {
      const denied = err && err.status === 403;
      const ended = err && err.status === 401;
      const why = denied ? 'Only an administrator can compare the config files.' : ended ? 'Your session has ended: sign in again.' : 'The comparison could not be made.';
      if (bodyEl) bodyEl.innerHTML = `<p class="muted">${why}</p>`;
      say(denied || ended ? '' : err.message || 'The comparison failed.', !denied && !ended);
      return null;
    }
  }

  function mountSettingsPage() {
    const byId = (id) => document.getElementById(id);
    const state = { factors: null, codes: [], driftLoaded: false, enrolling: false, busy: false };

    const say = (id, msg, bad = false) => {
      const el = byId(id);
      if (!el) return;
      el.textContent = msg || '';
      el.className = bad ? 'st-status bad' : 'st-status';
    };
    const show = (id, on) => { const el = byId(id); if (el) el.hidden = !on; };
    const clear = (...ids) => ids.forEach((id) => { const el = byId(id); if (el) el.value = ''; });
    const setText = (id, text) => { const el = byId(id); if (el) el.textContent = text; };
    const setPill = (id, text, tone) => { const el = byId(id); if (el) { el.textContent = text; el.className = tone ? `pill ${tone}` : 'pill'; } };

    // run does one action behind its button: the button is off while the
    // request is out (a second click sent a second password guess), and the
    // outcome is said next to it.
    const run = (btnId, statusId, fn) => async (ev) => {
      if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
      const btn = byId(btnId);
      // One request at a time on the page: a turn-off sent while a setup was
      // starting left a QR code no confirmation could use.
      if (state.busy || (btn && btn.disabled)) return;
      state.busy = true;
      if (btn) btn.disabled = true;
      say(statusId, 'Working…');
      try {
        say(statusId, (await fn()) || '');
      } catch (err) {
        say(statusId, (err && err.message) || 'The request failed.', true);
      } finally {
        state.busy = false;
        if (btn) btn.disabled = false;
      }
    };
    // A form submits on Enter as well as on its button.
    const onSubmit = (formId, btnId, handler) => {
      const form = byId(formId);
      if (form) form.addEventListener('submit', handler);
      else byId(btnId)?.addEventListener('click', handler);
    };

    function renderFactors() {
      const v = state.factors ? factorsView(state.factors) : null;
      setText('settingsSubject', v && v.subject ? v.subject : '—');
      setText('settingsTotpState', v ? v.totpText : '—');
      setText('settingsTotpSub', v ? v.totpSub : '');
      setText('settingsRecoveryState', v ? v.recoveryText : '—');
      setText('settingsRecoverySub', v ? v.recoverySub : '');
      setPill('totpPill', v ? v.totpText : '—', v ? v.totpTone : '');
      setPill('recoveryPill', v ? v.recoveryText : '—', v ? v.recoveryTone : '');
      setText('startTotpBtn', v && v.totp ? 'Replace authenticator' : 'Set up authenticator');
      setText('totpIntro', v && v.totp
        ? 'Sign-in asks for a 6-digit code from your authenticator app after the password. Replacing it keeps the current app working until the new one is confirmed.'
        : 'A 6-digit code from an authenticator app (TOTP), asked after your password at sign-in.');
      // With the state unread, the turn-off stays reachable: the server decides.
      show('totpDisableBox', (!v || v.totp) && !state.enrolling);
    }

    async function refreshFactors() {
      try {
        state.factors = await loadFactors();
        setText('settingsFactorsNote', '');
      } catch (err) {
        state.factors = null;
        setText('settingsFactorsNote', `The state of this account's sign-in factors could not be read: ${(err && err.message) || 'request failed'}`);
      }
      renderFactors();
    }

    function setEnrolling(on) {
      state.enrolling = on;
      show('totpEnroll', on);
      show('totpStartForm', !on);
      if (!on) {
        const qr = byId('totpQRSurface');
        if (qr) qr.innerHTML = '';
        clear('totpCode');
        say('totpConfirmStatus', '');
      }
      renderFactors();
    }

    function setTab(tab, write) {
      const config = tab === 'config';
      show('settingsPanelSecurity', !config);
      show('settingsPanelConfig', config);
      byId('settingsTabSecurity')?.setAttribute?.('aria-pressed', String(!config));
      byId('settingsTabConfig')?.setAttribute?.('aria-pressed', String(config));
      if (write && typeof history !== 'undefined' && history.replaceState) history.replaceState(null, '', config ? '#config' : '#security');
      if (config && !state.driftLoaded) {
        state.driftLoaded = true;
        loadConfigDrift().catch(() => {});
      }
    }

    // ── Password ──
    const passwordFields = { current: 'currentPassword', next: 'newPassword', confirm: 'confirmPassword' };
    const showPasswordProblems = (problems) => {
      Object.entries(passwordFields).forEach(([key, id]) => {
        setText(`${id}Error`, problems[key] || '');
        byId(id)?.setAttribute?.('aria-invalid', problems[key] ? 'true' : 'false');
      });
    };
    onSubmit('passwordForm', 'changePasswordBtn', run('changePasswordBtn', 'passwordStatus', async () => {
      const values = {
        current: byId('currentPassword')?.value || '',
        next: byId('newPassword')?.value || '',
        // The page without the confirm field (an older shell) sends as before.
        confirm: byId('confirmPassword') ? byId('confirmPassword').value || '' : byId('newPassword')?.value || '',
      };
      const problems = passwordProblems(values);
      showPasswordProblems(problems);
      if (Object.keys(problems).length) throw new Error('Not sent: see the fields above.');
      try {
        await updatePassword({ currentPassword: values.current, newPassword: values.next });
      } catch (err) {
        if (err && err.status === 401 && /current password/i.test(err.message || '')) showPasswordProblems({ current: 'This is not your current password.' });
        throw err;
      }
      clear('currentPassword', 'newPassword', 'confirmPassword');
      return 'Password changed. Other sessions of this account were signed out.';
    }));

    // ── Authenticator ──
    onSubmit('totpStartForm', 'startTotpBtn', run('startTotpBtn', 'totpStatus', async () => {
      const result = await startTotpEnrollment({ password: byId('totpPassword')?.value || '' });
      clear('totpPassword');
      const qr = byId('totpQRSurface');
      if (qr) qr.innerHTML = enrollmentHTML(result);
      setEnrolling(true);
      byId('totpCode')?.focus?.();
      return '';
    }));
    onSubmit('totpConfirmForm', 'confirmTotpBtn', run('confirmTotpBtn', 'totpConfirmStatus', async () => {
      await confirmTotpEnrollment({ code: byId('totpCode')?.value || '' });
      setEnrolling(false);
      await refreshFactors();
      const v = state.factors ? factorsView(state.factors) : null;
      say('totpStatus', v && v.recovery === 0
        ? 'Authenticator confirmed. Make recovery codes now, below: without them a lost phone locks you out.'
        : 'Authenticator confirmed. Sign-in now asks for its code.');
      return '';
    }));
    byId('cancelTotpBtn')?.addEventListener('click', () => {
      // Not while the confirmation is out: it said "nothing was changed" and
      // the answer then turned the authenticator on.
      if (state.busy) return;
      setEnrolling(false);
      say('totpStatus', 'Cancelled. Nothing was changed.');
    });
    onSubmit('totpDisableForm', 'disableTotpBtn', run('disableTotpBtn', 'totpDisableStatus', async () => {
      await disableTotp({ password: byId('totpDisablePassword')?.value || '' });
      clear('totpDisablePassword');
      const box = byId('totpDisableBox');
      if (box) box.open = false;
      setEnrolling(false);
      await refreshFactors();
      say('totpStatus', 'The authenticator is off. Sign-in asks for the password only.');
      return '';
    }));

    // ── Recovery codes ──
    const recoveryCodesEl = byId('recoveryCodes');
    const hideCodes = () => {
      state.codes = [];
      if (recoveryCodesEl) recoveryCodesEl.textContent = '';
      show('recoveryResult', false);
      say('recoveryCopyStatus', '');
    };
    onSubmit('recoveryForm', 'regenRecoveryBtn', run('regenRecoveryBtn', 'recoveryStatus', async () => {
      const result = await regenerateRecoveryCodes({ password: byId('reauthPassword')?.value || '' });
      clear('reauthPassword');
      state.codes = getRecoveryCodes(result).map(String);
      if (recoveryCodesEl) recoveryCodesEl.textContent = state.codes.length ? state.codes.join('\n') : 'No recovery codes returned.';
      show('recoveryResult', true);
      say('totpStatus', '');
      refreshFactors();
      return state.codes.length ? 'New codes made. The old ones no longer work.' : '';
    }));
    byId('copyRecoveryBtn')?.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(state.codes.join('\n'));
        say('recoveryCopyStatus', 'Copied.');
      } catch (_) {
        say('recoveryCopyStatus', 'Copying is not allowed here: select the codes and copy them.', true);
      }
    });
    byId('downloadRecoveryBtn')?.addEventListener('click', () => {
      const v = state.factors ? factorsView(state.factors) : { subject: '' };
      const text = recoveryFileText(state.codes, { subject: v.subject, host: location.hostname });
      const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = 'cfm-recovery-codes.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      say('recoveryCopyStatus', 'Downloaded.');
    });
    byId('hideRecoveryBtn')?.addEventListener('click', hideCodes);

    // ── Tabs, config files ──
    byId('settingsTabSecurity')?.addEventListener('click', () => setTab('security', true));
    byId('settingsTabConfig')?.addEventListener('click', () => setTab('config', true));
    byId('cfgDriftRefreshBtn')?.addEventListener('click', () => { loadConfigDrift().catch(() => {}); });
    if (typeof window !== 'undefined' && window.addEventListener) {
      window.addEventListener('hashchange', () => setTab(tabFromHash(location.hash), false));
    }
    setTab(tabFromHash(typeof location !== 'undefined' ? location.hash : ''), false);
    if (byId('settingsSubject')) refreshFactors();
  }

  const api = {
    normalizeCode,
    updatePassword,
    startTotpEnrollment,
    confirmTotpEnrollment,
    regenerateRecoveryCodes,
    getRecoveryCodes,
    configDriftView,
    factorsView,
    passwordProblems,
    enrollmentHTML,
    recoveryFileText,
    tabFromHash,
    loadFactors,
    disableTotp,
    mountSettingsPage,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }

  if (typeof window !== 'undefined') {
    window.CFMSettings = api;
    if (typeof document !== 'undefined') {
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mountSettingsPage);
      } else {
        mountSettingsPage();
      }
    }
  }
})();
