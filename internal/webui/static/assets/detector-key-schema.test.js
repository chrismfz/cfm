import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { detectorKeySchema, lookupDetectorKeySchema, schemaValueError, setDetectorKeyTypes, typedValueError, cleanScalar } from './detector-key-schema.js';

test('typedValueError agrees with the daemon readers (shared fixture with Go detconf.CheckValue)', () => {
  const path = fileURLToPath(new URL('../../../../scripts/tests/fixtures/detector_typed_values.txt', import.meta.url));
  let rows = 0;
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    if (line === '' || line.startsWith('#')) continue;
    const m = /^(\S+) (ok|bad) (.*)$/.exec(line);
    assert.ok(m, `bad fixture line: ${line}`);
    const err = typedValueError(m[1], m[3]);
    assert.equal(err === '', m[2] === 'ok', `${m[1]} "${m[3]}" -> "${err}"`);
    rows += 1;
  }
  assert.ok(rows >= 40, `only ${rows} fixture rows read`);
});

test('a key type comes from the server table, never from the key name', () => {
  setDetectorKeyTypes({});
  // Refused as "invalid duration format" before 2026-12-04: WINDOW / TTL in the name.
  assert.equal(lookupDetectorKeySchema('KILL_PER_DB_PER_WINDOW'), null);
  assert.equal(lookupDetectorKeySchema('SOME_FUTURE_TTL'), null);

  setDetectorKeyTypes({ KILL_PER_DB_PER_WINDOW: 'int', KILL_WINDOW: 'duration', SLEEP_REAPER: 'bool', SCORE_MIN: 'float' });
  assert.equal(lookupDetectorKeySchema('kill_per_db_per_window').type, 'int');
  assert.equal(lookupDetectorKeySchema('KILL_WINDOW').type, 'duration');
  assert.equal(lookupDetectorKeySchema('SLEEP_REAPER').type, 'bool');
  assert.ok(lookupDetectorKeySchema('SLEEP_REAPER').allowed.includes('yes'));
  assert.equal(lookupDetectorKeySchema('SCORE_MIN').type, 'float');
  assert.equal(typedValueError(lookupDetectorKeySchema('KILL_PER_DB_PER_WINDOW').type, '8'), '');
  setDetectorKeyTypes({});
});

test('a hand-written entry gives the words, the server gives the type', () => {
  assert.equal(lookupDetectorKeySchema('SAMPLE_LIMIT').type, undefined);
  setDetectorKeyTypes({ SAMPLE_LIMIT: 'int', ENABLED: 'bool' });
  const s = lookupDetectorKeySchema('SAMPLE_LIMIT');
  assert.equal(s.type, 'int');
  assert.match(s.help, /sample lines/);
  const en = lookupDetectorKeySchema('ENABLED');
  assert.equal(en.type, 'bool');
  assert.equal(en.required, true);
  setDetectorKeyTypes({});
});

// A second copy of a key's type on the page is how the page and the API came
// to disagree. SLOW_FAIL_BLOCK is the one key with a page-only type (exim
// reads it with its own Atoi loop, so it is not in the server table).
test('no hand-written entry carries an int / duration / bool / float type', () => {
  for (const [key, entry] of Object.entries(detectorKeySchema)) {
    if (key === 'SLOW_FAIL_BLOCK') continue;
    assert.ok(!['int', 'duration', 'bool', 'float'].includes(entry.type), `${key} has type ${entry.type}: take it from the server table`);
  }
});

test('0 passes only for a duration whose reader defaults to 0', () => {
  setDetectorKeyTypes({ KILL_WINDOW: 'duration', EDGE_OK_IP_TTL: 'duration0', OPENRESTY_OK_IP_TTL: 'duration0' });
  assert.notEqual(schemaValueError(lookupDetectorKeySchema('KILL_WINDOW'), '0'), '');
  assert.equal(schemaValueError(lookupDetectorKeySchema('KILL_WINDOW'), '10m'), '');
  assert.equal(schemaValueError(lookupDetectorKeySchema('OPENRESTY_OK_IP_TTL'), '0'), '');
  assert.equal(schemaValueError(lookupDetectorKeySchema('OPENRESTY_OK_IP_TTL'), '45m'), '');
  assert.equal(schemaValueError(lookupDetectorKeySchema('EDGE_OK_IP_TTL'), '0'), '');
  assert.equal(schemaValueError(null, 'anything'), '');
  setDetectorKeyTypes({});
});

test('MODE has no fixed list of values (they differ per detector)', () => {
  const s = lookupDetectorKeySchema('MODE');
  assert.equal(s.type, 'string');
  assert.equal(s.allowed, undefined);
});

test('cleanScalar drops an inline comment and quotes, as the Go readers do', () => {
  assert.equal(cleanScalar('"20s" ; note'), '20s');
  assert.equal(cleanScalar(' 8 # kills'), '8');
  assert.equal(cleanScalar("'on'"), 'on');
});
