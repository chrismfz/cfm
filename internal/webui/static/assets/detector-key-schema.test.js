import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { lookupDetectorKeySchema, setDetectorKeyTypes, typedValueError, cleanScalar } from './detector-key-schema.js';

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

test('the server type wins over a hand-written entry, which keeps its help', () => {
  setDetectorKeyTypes({ SAMPLE_LIMIT: 'duration' });
  const s = lookupDetectorKeySchema('SAMPLE_LIMIT');
  assert.equal(s.type, 'duration');
  assert.match(s.help, /sample lines/);
  setDetectorKeyTypes({});
  assert.equal(lookupDetectorKeySchema('SAMPLE_LIMIT').type, 'int');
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
