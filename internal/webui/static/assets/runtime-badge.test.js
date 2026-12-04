import test from 'node:test';
import assert from 'node:assert/strict';
import { runtimeBadge } from './runtime-badge.js';

const NOW = Date.parse('2026-04-22T12:00:00Z');

test('old failures with recent success is not error', () => {
  const sec = { enabled: true };
  const runtime = {
    runs: 25,
    failures: 8,
    timeouts: 0,
    init_ok: true,
    active: true,
    source_probe_ok: true,
    last_success_at: new Date(NOW - (5 * 60 * 1000)).toISOString(),
    last_run_at: new Date(NOW - (2 * 60 * 1000)).toISOString(),
    last_error: '',
  };
  const badge = runtimeBadge(sec, runtime, { nowMs: NOW });
  assert.notEqual(badge.label, 'error');
  assert.equal(badge.label, 'healthy');
});

test('init failure is error', () => {
  const sec = { enabled: true };
  const runtime = {
    runs: 1,
    failures: 1,
    timeouts: 0,
    init_ok: false,
    active: false,
    source_probe_ok: true,
    last_run_at: new Date(NOW - (1 * 60 * 1000)).toISOString(),
    last_error: 'bad regex',
  };
  const badge = runtimeBadge(sec, runtime, { nowMs: NOW });
  assert.equal(badge.label, 'error');
});

test('repeated recent timeouts is error', () => {
  const sec = { enabled: true };
  const runtime = {
    runs: 7,
    failures: 2,
    timeouts: 2,
    init_ok: true,
    active: true,
    source_probe_ok: true,
    last_run_at: new Date(NOW - (3 * 60 * 1000)).toISOString(),
    last_error: 'run timeout',
  };
  const badge = runtimeBadge(sec, runtime, { nowMs: NOW });
  assert.equal(badge.label, 'error');
});

test('a section that reads no log and runs is healthy (titan 2026-12-04)', () => {
  // The daemon now answers source_probe_ok for in-process / command sections;
  // before, they read "log path not configured" and showed amber.
  const badge = runtimeBadge({ enabled: true }, {
    runs: 31, failures: 0, timeouts: 0, init_ok: true, active: true,
    source_probe_ok: true, source_probe_message: 'no log source: in-process challenge events (web detector)',
    last_success_at: new Date(NOW - 10 * 1000).toISOString(),
    last_run_at: new Date(NOW - 10 * 1000).toISOString(),
  }, { nowMs: NOW });
  assert.equal(badge.label, 'healthy');
});

test('a config-only section with no loop is idle, not waiting', () => {
  const badge = runtimeBadge({ enabled: true }, {
    runs: 0, failures: 0, timeouts: 0, init_ok: true, active: false,
    source_probe_ok: true, source_probe_message: 'no log source: config-only section (the governor runs on its own)',
  }, { nowMs: NOW });
  assert.equal(badge.label, 'idle');
});

test('a self-disabled section is idle and says why', () => {
  const badge = runtimeBadge({ enabled: true }, {
    runs: 0, init_ok: true, active: false,
    source_probe_ok: false, source_probe_message: 'self-disabled on this host: postfix not present',
  }, { nowMs: NOW });
  assert.equal(badge.label, 'idle');
  assert.match(badge.reason, /postfix not present/);
});

test('a loop that exited with an error is error even with no run time', () => {
  const badge = runtimeBadge({ enabled: true }, {
    runs: 0, init_ok: true, active: false, last_error: 'tailer: open failed',
    source_probe_ok: true,
  }, { nowMs: NOW });
  assert.equal(badge.label, 'error');
});

test('a provisional or missing source still waits', () => {
  const badge = runtimeBadge({ enabled: true }, {
    runs: 40, init_ok: true, active: true,
    source_probe_ok: false, source_probe_message: 'no log source found: no FTP daemon journal unit or log file found',
    last_success_at: new Date(NOW - 10 * 1000).toISOString(),
    last_run_at: new Date(NOW - 10 * 1000).toISOString(),
  }, { nowMs: NOW });
  assert.equal(badge.label, 'waiting');
});
