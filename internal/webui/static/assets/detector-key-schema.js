const BOOL_VALUES = ['0', '1', 'no', 'yes', 'false', 'true', 'off', 'on'];

export const detectorKeySchema = {
  ENABLED: {
    examples: ['1', '0', 'yes'],
    help: 'Enable or disable this detector section.',
    required: true,
  },
  EVERY: {
    examples: ['20s', '1m'],
    help: 'Polling interval between detector runs.',
  },
  TIMEOUT: {
    examples: ['8s', '30s'],
    help: 'Timeout for detector command/log reads.',
  },
  COOLDOWN: {
    examples: ['10m', '1h'],
    help: 'Minimum delay before a duplicate alert can fire again.',
  },
  WINDOW: {
    examples: ['15m', '30m'],
    help: 'Sliding time window for counting events.',
  },
  TTL: {
    examples: ['10m', '24h'],
    help: 'Time-to-live for temporary mitigation items.',
  },
  BLOCK: {
    type: 'duration_or_enum',
    allowed: ['no', 'off', '0', 'dryrun', 'alert', 'permanent', 'perm'],
    examples: ['30m', 'dryrun', 'permanent'],
    help: 'Blocking mode: disable, dry-run, permanent, or timed duration.',
  },
  BLOCK_COOLDOWN: {
    examples: ['10m', '1h'],
    help: 'Do not block the same source again before this delay.',
  },
  SLOW_FAIL_BLOCK: {
    // Read by exim's own per-rule loop (Atoi), not by kvInt: not in the server table.
    type: 'int',
    examples: ['6', '10'],
    help: 'Threshold count before triggering slow-fail block handling.',
  },
  SEND_TO_API: {
    examples: ['0', '1', 'no'],
    help: 'Whether this detector should send events to the API.',
  },
  SEND_TO_BLOCKLIST: {
    type: 'enum',
    allowed: ['lenient', 'blacklist'],
    examples: ['lenient'],
    help: 'Leniency only: destination list when SEND_TO_API=yes. "lenient" records matched blocks centrally for visibility (never propagated to the farm); "blacklist" (the default when unset) uses the global blocklist. Use SEND_TO_API=no to not report at all.',
  },
  MODE: {
    // No list of values here: they differ per detector, and one
    // journal/file/docker list showed mysql_governor's "monitor" as unset.
    type: 'string',
    examples: ['auto', 'journal', 'file', 'docker'],
    help: 'How this detector works; the values depend on the detector. Log detectors: auto, journal, file or docker. mysql_governor: monitor or enforce.',
  },
  LOG_PATH: {
    type: 'string',
    examples: ['/var/log/mail.log'],
    help: 'Path of the log file used by the detector.',
  },
  JOURNAL_UNIT: {
    type: 'string',
    examples: ['postfix@-.service'],
    help: 'Systemd journal unit name.',
  },
  JOURNAL_MATCHES: {
    type: 'list',
    examples: ['_SYSTEMD_UNIT=postfix@-.service'],
    help: 'Comma-separated or newline-separated journal match filters.',
  },
  MATCH_TARGET: {
    type: 'enum',
    allowed: ['auto', 'ip', 'user', 'both'],
    examples: ['both', 'ip'],
    help: 'How FAIL_REGEX named captures are interpreted for counters and blocking targets.',
  },
  FAIL_REGEX: {
    type: 'regex_multiline',
    examples: ['Failed password for .* from (?P<ip>\\S+)', 'authentication failure.*rhost=(?P<ip>\\S+)'],
    help: 'One regex per line. Use named captures (?P<ip>...) and optionally (?P<user>...).',
  },
  IGNORE_REGEX: {
    type: 'regex_multiline',
    examples: ['^Accepted password', '^session opened for user'],
    help: 'Optional ignore filters, one regex per line.',
  },
  AUTHFAIL_IP: {
    examples: ['20', '10'],
    help: 'Threshold of matched failures per source IP within WINDOW.',
  },
  AUTHFAIL_USER: {
    examples: ['10', '5'],
    help: 'Threshold of matched failures per user within WINDOW.',
  },
  ENRICH: {
    examples: ['1', '0'],
    help: 'Enable GeoIP/PTR enrichment.',
  },
  PTR: {
    examples: ['1', '0'],
    help: 'Enable PTR lookups for source IPs.',
  },
  ENRICH_DIRS: {
    type: 'list',
    examples: ['/var/lib/cfm/maxmind'],
    help: 'Directories searched for enrichment databases.',
  },
  IGNORE_IPS: {
    type: 'list',
    examples: ['127.0.0.1,10.0.0.1'],
    help: 'IP allowlist ignored by detectors.',
  },
  IGNORE_NETS: {
    type: 'list',
    examples: ['10.0.0.0/8,192.168.0.0/16'],
    help: 'CIDR networks ignored by detectors.',
  },
  SAMPLE_LIMIT: {
    examples: ['10', '25'],
    help: 'Maximum sample lines included in alert payloads.',
  },
};

// How the daemon reads each typed key (int / duration / bool / float), from
// the server: GET /api/v1/detectors/catalog "key_types", which is Go's
// detconf.KeyTypes, generated from the daemon's own readers. It wins over a
// hand-written `type` above, and a key in neither has no type and is never
// refused on format.
//
// A key's type is never guessed from its NAME. "Contains WINDOW or TTL means
// duration" refused KILL_PER_DB_PER_WINDOW = 8, a count (2026-12-04).
let serverKeyTypes = {};

export function setDetectorKeyTypes(map) {
  serverKeyTypes = {};
  for (const [k, t] of Object.entries(map || {})) {
    serverKeyTypes[String(k).toUpperCase()] = String(t);
  }
}

// duration0: a duration whose reader defaults to 0, so 0 means "off"; the
// page shows it as a duration with zeroOK.
const TYPED_DEFAULTS = {
  int: { type: 'int', examples: ['8'], help: 'Whole number, 0 or more.' },
  float: { type: 'float', examples: ['2.5'], help: 'Number.' },
  bool: { type: 'bool', allowed: BOOL_VALUES, examples: ['1', '0'], help: 'On or off.' },
  duration: { type: 'duration', examples: ['30s', '10m', '7d'], help: 'Duration, e.g. 30s, 10m, 1h30m, 7d.' },
  duration0: { type: 'duration', zeroOK: true, examples: ['0', '10m', '7d'], help: 'Duration, e.g. 10m, 1h30m, 7d. 0 turns it off.' },
};

// A hand-written entry above gives a key its words (help, examples) and, for
// the kinds the server table does not know (duration_or_enum, enum, list,
// regex_multiline), its type. It carries no int / duration / bool type of its
// own: that is the server's, so the two cannot disagree.
export function lookupDetectorKeySchema(key) {
  if (!key) return null;
  const upper = String(key).toUpperCase();
  const own = detectorKeySchema[upper] || null;
  const typed = TYPED_DEFAULTS[serverKeyTypes[upper]];
  if (!typed) return own;
  if (!own) return typed;
  return { ...typed, ...own, type: typed.type, allowed: typed.allowed, zeroOK: typed.zeroOK };
}

// schemaValueError: what is wrong with this key's value, '' when nothing is.
export function schemaValueError(schema, raw) {
  if (!schema) return '';
  return typedValueError(schema.type === 'duration' && schema.zeroOK ? 'duration0' : schema.type, raw);
}

// cleanScalar mirrors Go's detconf.CleanScalar: the daemon's typed readers cut
// a value at the first ';' or '#' (an inline comment) and drop the quotes.
export function cleanScalar(v = '') {
  let s = String(v);
  const i = s.search(/[;#]/);
  if (i >= 0) s = s.slice(0, i);
  return s.trim().replace(/^["']+|["']+$/g, '');
}

// isCfgDuration mirrors Go's detconf.ParseCfgDuration on a cleaned value:
// Go durations ("90s", "1h30m", a bare "0") plus a days unit ("7d", "1d12h").
export function isCfgDuration(s) {
  if (s.startsWith('-')) return false; // refused by the server too
  if (/^\+?0$/.test(s)) return true;
  const expanded = s.replace(/(\d+(?:\.\d+)?)d/g, (_, n) => `${Number(n) * 24}h`);
  return /^\+?((\d+\.?\d*|\.\d+)(ns|us|µs|μs|ms|s|m|h))+$/.test(expanded);
}

// A duration that is 0 in any spelling ("0", "0s", "0h0m").
function isZeroDuration(s) {
  return !/[1-9]/.test(s);
}

// typedValueError mirrors Go's detconf.CheckTyped: '' when the daemon's reader
// of this type takes the value, else what it expects. Both run
// scripts/tests/fixtures/detector_typed_values.txt.
export function typedValueError(type, raw) {
  const v = cleanScalar(raw);
  if (v === '') return '';
  switch (type) {
    case 'int':
      return /^\+?\d+$/.test(v) ? '' : 'expected a whole number, 0 or more, e.g. 8';
    case 'float':
      return /^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$/.test(v) ? '' : 'expected a number, e.g. 2.5';
    case 'bool':
      return ['1', 'true', 'yes', 'on', '0', 'false', 'no', 'off'].includes(v.toLowerCase())
        ? '' : 'expected one of 1, 0, yes, no, true, false, on, off';
    case 'duration':
      return isCfgDuration(v) && !isZeroDuration(v) ? '' : 'expected a duration above 0, e.g. 30s, 10m, 1h30m, 7d';
    case 'duration0':
      return isCfgDuration(v) ? '' : 'expected a duration, e.g. 30s, 10m, 1h30m, 7d, or 0 for off';
    default:
      return '';
  }
}

export function normalizeSchemaValue(v = '') {
  const s = String(v).trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return s.slice(1, -1);
  }
  return s;
}
