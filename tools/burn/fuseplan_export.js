#!/usr/bin/env node
/* The planner page's own logic, run on a snapshot: prints its plan export (ffcalc plan format) or exits 1.
   Usage: node fuseplan_export.js <fuseplan.html> <snapshot.json | -> '<groups JSON>'
          [--media-keep-off-nvdec <0..31|0x..>] [--media-keep-off-nvjpg-ofa <0|1>]
          [--media-sweep <sweep.json>] [--allow-postburn-snap-sha] */
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const SNAP_TS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;
const SWEEP_UTC_FUTURE_SKEW_MS = 300 * 1000;
const ATTEST_JOURNAL_NAME = 'media-sweep-attestations.jsonl';
const SWEEP_COMMON_KEYS = new Set([
  'schema', 'tool', 'utc', 'die_id', 'snapshot_sha256', 'mode',
  'nvdec_mask', 'nvjpg_ofa', 'note', 'journal_path'
]);
const SWEEP_LOG_KEYS = new Set([...SWEEP_COMMON_KEYS, 'log_sha256', 'log_bytes', 'log_path']);
const SWEEP_ATTEST_KEYS = new Set([...SWEEP_COMMON_KEYS, 'attested_card', 'attestation_phrase']);

function parseUtcIsoMs(s) {
  if (typeof s !== 'string' || !UTC_ISO_RE.test(s)) { return null; }
  const ms = Date.parse(s);
  if (Number.isNaN(ms)) { return null; }
  if (new Date(ms).toISOString().slice(0, 19) + 'Z' !== s) { return null; }
  return ms;
}

function parseSnapUtcMs(s) {
  if (typeof s !== 'string') { return null; }
  const m = SNAP_TS_RE.exec(s.trim());
  if (!m) { return null; }
  const y = parseInt(m[1], 10), mo = parseInt(m[2], 10), d = parseInt(m[3], 10);
  const hh = parseInt(m[4], 10), mm = parseInt(m[5], 10), ss = parseInt(m[6], 10);
  const tz = m[8];
  let offsetMs = 0;
  if (tz !== 'Z') {
    const sign = tz.charAt(0) === '+' ? 1 : -1;
    const tzh = parseInt(tz.slice(1, 3), 10), tzm = parseInt(tz.slice(4, 6), 10);
    if (tzh > 23 || tzm > 59) { return null; }
    offsetMs = sign * (tzh * 3600 + tzm * 60) * 1000;
  }
  const utcMs = Date.UTC(y, mo - 1, d, hh, mm, ss);
  const chk = new Date(utcMs);
  if (chk.getUTCFullYear() !== y || chk.getUTCMonth() !== mo - 1 || chk.getUTCDate() !== d ||
      chk.getUTCHours() !== hh || chk.getUTCMinutes() !== mm || chk.getUTCSeconds() !== ss) {
    return null;
  }
  return utcMs - offsetMs;
}

function isCleanSingleLine(s) {
  return typeof s === 'string' && s.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(s);
}

function isValidDieId(s) {
  if (typeof s !== 'string' || !HEX64_LOWER_RE.test(s)) { return false; }
  if (s === '0000000000000000000000000000000000000000000000000000000000000000') { return false; }
  for (let i = 0; i < 64; i += 8) {
    if (s.slice(i, i + 8) === 'ffffffff') { return false; }
  }
  return true;
}

function parseKeepOffInt(raw, min, max, flag) {
  if (typeof raw !== 'string') {
    console.log('missing value for ' + flag);
    process.exit(1);
  }
  const s = raw.trim();
  let val;
  if (/^0[xX][0-9a-fA-F]{1,8}$/.test(s)) {
    val = Number.parseInt(s.slice(2), 16);
  } else if (/^[0-9]{1,10}$/.test(s)) {
    val = Number.parseInt(s, 10);
  } else {
    console.log('invalid integer for ' + flag + ': ' + raw);
    process.exit(1);
  }
  if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < min || val > max) {
    console.log(flag + ' out of range (' + min + '..' + max + '): ' + raw);
    process.exit(1);
  }
  return val;
}

function pathLexists(p) {
  try {
    fs.lstatSync(p);
    return true;
  } catch (e) {
    return false;
  }
}

function verifySweepLogOnDisk(obj, sweepFilePath) {
  if (obj.mode !== 'log' || typeof obj.log_path !== 'string') { return; }
  const sweepDir = path.dirname(path.resolve(sweepFilePath));
  const cands = [];
  if (path.isAbsolute(obj.log_path)) {
    cands.push(obj.log_path);
  } else {
    cands.push(path.join(sweepDir, obj.log_path));
  }
  const sib = path.join(sweepDir, path.basename(obj.log_path));
  if (!cands.includes(sib)) { cands.push(sib); }
  let target = null;
  for (const c of cands) {
    if (pathLexists(c)) {
      target = c;
      break;
    }
  }
  if (target === null) { return; }
  let st;
  try {
    st = fs.statSync(target);
  } catch (e) {
    console.log('--media-sweep log file cannot be accessed (' + path.basename(target) + '): ' + e.message);
    process.exit(1);
  }
  if (!st.isFile()) {
    console.log('--media-sweep log file is not a regular file: ' + target);
    process.exit(1);
  }
  let raw;
  try {
    raw = fs.readFileSync(target);
  } catch (e) {
    console.log('--media-sweep log file cannot be read (' + path.basename(target) + '): ' + e.message);
    process.exit(1);
  }
  const actualSha = crypto.createHash('sha256').update(raw).digest('hex');
  if (actualSha !== obj.log_sha256) {
    console.log('--media-sweep log_sha256 mismatch for ' + path.basename(target) +
      ' (expected ' + obj.log_sha256.slice(0, 12) + ', got ' + actualSha.slice(0, 12) + ')');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'log_bytes') && raw.length !== obj.log_bytes) {
    console.log('--media-sweep log_bytes mismatch for ' + path.basename(target) +
      ' (expected ' + obj.log_bytes + ', got ' + raw.length + ')');
    process.exit(1);
  }
}

function verifySweepJournalOnDisk(obj, sweepSha256, sweepFilePath) {
  const sweepDir = path.dirname(path.resolve(sweepFilePath));
  const cands = [];
  if (typeof obj.journal_path === 'string') {
    cands.push(path.isAbsolute(obj.journal_path) ? obj.journal_path : path.join(sweepDir, obj.journal_path));
  }
  const sib = path.join(sweepDir, ATTEST_JOURNAL_NAME);
  if (!cands.includes(sib)) { cands.push(sib); }
  let target = null;
  for (const c of cands) {
    if (pathLexists(c)) {
      target = c;
      break;
    }
  }
  if (target === null) { return; }
  let st;
  try {
    st = fs.statSync(target);
  } catch (e) {
    console.log('--media-sweep audit journal cannot be accessed: ' + e.message);
    process.exit(1);
  }
  if (!st.isFile()) {
    console.log('--media-sweep audit journal is not a regular file: ' + target);
    process.exit(1);
  }
  let lines;
  try {
    lines = fs.readFileSync(target, 'utf8').split(/\r?\n/);
  } catch (e) {
    console.log('--media-sweep audit journal cannot be read: ' + e.message);
    process.exit(1);
  }
  const events = [];
  for (let i = 0; i < lines.length; i += 1) {
    const ln = lines[i].trim();
    if (!ln) { continue; }
    let ev;
    try {
      ev = JSON.parse(ln);
    } catch (e) {
      console.log('--media-sweep audit journal line ' + (i + 1) + ' is not valid JSON: ' + e.message);
      process.exit(1);
    }
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
      console.log('--media-sweep audit journal line ' + (i + 1) + ' is not a JSON object');
      process.exit(1);
    }
    events.push(ev);
  }
  const matches = events.filter((ev) =>
    (ev.event === 'log_sweep' || ev.event === 'attestation') &&
    (ev.sweep_sha256 === sweepSha256 || ev.sha256 === sweepSha256)
  );
  if (!matches.length) {
    console.log('--media-sweep audit journal ' + path.basename(target) +
      ' has no matching record for sweep sha256 ' + sweepSha256.slice(0, 12));
    process.exit(1);
  }
  const ev = matches[matches.length - 1];
  const wantEvent = obj.mode === 'log' ? 'log_sweep' : 'attestation';
  if (ev.event !== wantEvent) {
    console.log('--media-sweep audit journal event does not match sweep mode');
    process.exit(1);
  }
  if (ev.sha256 !== sweepSha256 || (Object.prototype.hasOwnProperty.call(ev, 'sweep_sha256') && ev.sweep_sha256 !== sweepSha256)) {
    console.log('--media-sweep audit journal sha256 disagrees with sweep sha256');
    process.exit(1);
  }
  const evMode = Object.prototype.hasOwnProperty.call(ev, 'mode')
    ? ev.mode
    : (ev.event === 'attestation' ? 'owner_attestation' : null);
  if (evMode !== obj.mode) {
    console.log('--media-sweep audit journal mode disagrees with sweep mode');
    process.exit(1);
  }
  const expDidSha = crypto.createHash('sha256').update(obj.die_id, 'ascii').digest('hex');
  if (ev.die_id_sha256 !== expDidSha) {
    console.log('--media-sweep audit journal die_id_sha256 does not match sweep die ID');
    process.exit(1);
  }
  if (ev.utc !== obj.utc) {
    console.log('--media-sweep audit journal utc does not match sweep utc');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(ev, 'snapshot_sha256') && ev.snapshot_sha256 !== obj.snapshot_sha256) {
    console.log('--media-sweep audit journal snapshot_sha256 does not match sweep snapshot_sha256');
    process.exit(1);
  }
  if (!isCleanSingleLine(ev.tty)) {
    console.log('--media-sweep audit journal record is missing interactive TTY path');
    process.exit(1);
  }
  if (!isCleanSingleLine(ev.card) || ev.card !== ev.card.trim()) {
    console.log('--media-sweep audit journal record is missing valid card label');
    process.exit(1);
  }
  if (obj.mode === 'owner_attestation' && ev.card !== obj.attested_card) {
    console.log('--media-sweep audit journal card does not match attested_card');
    process.exit(1);
  }
  if (obj.mode === 'log') {
    if (ev.log_sha256 !== obj.log_sha256) {
      console.log('--media-sweep audit journal log_sha256 does not match sweep log_sha256');
      process.exit(1);
    }
    if (Object.prototype.hasOwnProperty.call(obj, 'log_path') &&
        Object.prototype.hasOwnProperty.call(ev, 'log_path') &&
        ev.log_path !== obj.log_path) {
      console.log('--media-sweep audit journal log_path does not match sweep log_path');
      process.exit(1);
    }
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'nvdec_mask') &&
      Object.prototype.hasOwnProperty.call(ev, 'nvdec_mask') &&
      ev.nvdec_mask !== obj.nvdec_mask) {
    console.log('--media-sweep audit journal nvdec_mask disagrees with sweep nvdec_mask');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'nvjpg_ofa') &&
      Object.prototype.hasOwnProperty.call(ev, 'nvjpg_ofa') &&
      ev.nvjpg_ofa !== obj.nvjpg_ofa) {
    console.log('--media-sweep audit journal nvjpg_ofa disagrees with sweep nvjpg_ofa');
    process.exit(1);
  }
}

/* Raw-text strictness shared by every sweep loader so JS agrees with the Python json loader (parse_json):
   no UTF-8 BOM, no duplicate keys at any depth, and no non-integer number tokens (2.0, 1e0). */
function strictSweepJsonProblem(text) {
  if (typeof text !== 'string') { return 'is not text'; }
  if (text.charCodeAt(0) === 0xFEFF) { return 'starts with a UTF-8 BOM'; }
  var re = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\]:,]|true|false|null|\s+/g;
  var stack = [];
  var m;
  while ((m = re.exec(text)) !== null) {
    var t = m[0];
    var top = stack.length ? stack[stack.length - 1] : null;
    if (t === '{') { stack.push({ keys: Object.create(null), expectKey: true }); }
    else if (t === '[') { stack.push({ keys: null, expectKey: false }); }
    else if (t === '}' || t === ']') { stack.pop(); }
    else if (t === ',') { if (top && top.keys) { top.expectKey = true; } }
    else if (t === ':') { if (top) { top.expectKey = false; } }
    else if (t.charAt(0) === '"') {
      if (top && top.keys && top.expectKey) {
        var k = JSON.parse(t);
        if (Object.prototype.hasOwnProperty.call(top.keys, k)) { return 'has duplicate JSON key ' + JSON.stringify(k); }
        top.keys[k] = true;
      }
    } else if (/^-?\d/.test(t) && /[.eE]/.test(t)) {
      return 'has non-integer JSON number ' + t;
    }
  }
  return null;
}

function loadMediaSweep(filePath, selNvdec, selNvjpgOfa, mediaKeepOff, snapSha256, allowPostburnSnapSha, snapUtcMs) {
  let rawBuf;
  try {
    rawBuf = fs.readFileSync(filePath);
  } catch (e) {
    console.log('cannot read --media-sweep ' + filePath + ': ' + e.message);
    process.exit(1);
  }
  const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
  let obj;
  try {
    obj = JSON.parse(rawBuf.toString('utf8'));
  } catch (e) {
    console.log('invalid JSON in --media-sweep ' + filePath + ': ' + e.message);
    process.exit(1);
  }
  const strictProblem = strictSweepJsonProblem(rawBuf.toString('utf8'));
  if (strictProblem) {
    console.log('invalid JSON in --media-sweep ' + filePath + ': ' + strictProblem + ' (the Python gates refuse it)');
    process.exit(1);
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    console.log('--media-sweep must be a JSON object (generate one with tools/burn/media_sweep.py)');
    process.exit(1);
  }
  if (obj.schema !== 'ga100-media-sweep-v1') {
    console.log('--media-sweep schema must be ga100-media-sweep-v1 (generate one with tools/burn/media_sweep.py)');
    process.exit(1);
  }
  const sweepUtcMs = parseUtcIsoMs(obj.utc);
  if (sweepUtcMs === null) {
    console.log('--media-sweep utc must be a valid ISO-8601 UTC timestamp YYYY-MM-DDTHH:MM:SSZ (from tools/burn/media_sweep.py)');
    process.exit(1);
  }
  if (sweepUtcMs > Date.now() + SWEEP_UTC_FUTURE_SKEW_MS) {
    console.log('--media-sweep utc is in the future (more than 300s ahead of current UTC time)');
    process.exit(1);
  }
  if (!allowPostburnSnapSha && snapUtcMs !== null && sweepUtcMs < snapUtcMs) {
    console.log('--media-sweep utc is earlier than snapshot UTC timestamp; re-run tools/burn/media_sweep.py after taking the snapshot');
    process.exit(1);
  }
  if (!isCleanSingleLine(obj.tool)) {
    console.log('--media-sweep tool must be a non-empty single-line string (from tools/burn/media_sweep.py)');
    process.exit(1);
  }
  if (!isValidDieId(obj.die_id)) {
    console.log('--media-sweep die_id must be a 64-character lowercase hex die ID (non-zero, no 0xffffffff word) from tools/burn/media_sweep.py');
    process.exit(1);
  }
  if (typeof obj.snapshot_sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.snapshot_sha256)) {
    console.log('--media-sweep snapshot_sha256 must be a 64-character lowercase hex SHA-256 digest (from tools/burn/media_sweep.py)');
    process.exit(1);
  }
  if (!allowPostburnSnapSha && obj.snapshot_sha256 !== snapSha256) {
    console.log('--media-sweep snapshot_sha256 does not match the snapshot bytes; re-run tools/burn/media_sweep.py against this snapshot');
    process.exit(1);
  }
  const out = {
    die_id: obj.die_id,
    mode: obj.mode,
    sha256,
    snapshot_sha256: obj.snapshot_sha256,
    tool: obj.tool.trim(),
    utc: obj.utc
  };
  if (obj.mode === 'log') {
    if (typeof obj.log_sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.log_sha256)) {
      console.log('--media-sweep log_sha256 must be a 64-character lowercase hex SHA-256 digest when mode is "log" (from tools/burn/media_sweep.py)');
      process.exit(1);
    }
    if ((Object.prototype.hasOwnProperty.call(obj, 'attested_card') && obj.attested_card !== undefined) ||
        (Object.prototype.hasOwnProperty.call(obj, 'attestation_phrase') && obj.attestation_phrase !== undefined)) {
      console.log('--media-sweep attested_card/attestation_phrase is forbidden when mode is "log"');
      process.exit(1);
    }
    const extraLog = Object.keys(obj).filter((k) => !SWEEP_LOG_KEYS.has(k)).sort();
    if (extraLog.length) {
      console.log('--media-sweep has unknown key(s): ' + extraLog.join(', '));
      process.exit(1);
    }
    if (Object.prototype.hasOwnProperty.call(obj, 'log_bytes') &&
        (typeof obj.log_bytes !== 'number' || !Number.isInteger(obj.log_bytes) || obj.log_bytes < 0)) {
      console.log('--media-sweep log_bytes must be a non-negative integer');
      process.exit(1);
    }
    if (Object.prototype.hasOwnProperty.call(obj, 'log_path') &&
        (!isCleanSingleLine(obj.log_path) || obj.log_path !== obj.log_path.trim())) {
      console.log('--media-sweep log_path must be a non-empty single-line path without surrounding whitespace');
      process.exit(1);
    }
    out.log_sha256 = obj.log_sha256;
  } else if (obj.mode === 'owner_attestation') {
    if (!isCleanSingleLine(obj.attested_card) || obj.attested_card !== obj.attested_card.trim()) {
      console.log('--media-sweep attested_card must be a non-empty single-line string without surrounding whitespace when mode is "owner_attestation" (from tools/burn/media_sweep.py)');
      process.exit(1);
    }
    if ((Object.prototype.hasOwnProperty.call(obj, 'log_sha256') && obj.log_sha256 !== undefined) ||
        (Object.prototype.hasOwnProperty.call(obj, 'log_bytes') && obj.log_bytes !== undefined) ||
        (Object.prototype.hasOwnProperty.call(obj, 'log_path') && obj.log_path !== undefined)) {
      console.log('--media-sweep log_sha256/log_bytes/log_path is forbidden when mode is "owner_attestation"');
      process.exit(1);
    }
    const extraAtt = Object.keys(obj).filter((k) => !SWEEP_ATTEST_KEYS.has(k)).sort();
    if (extraAtt.length) {
      console.log('--media-sweep has unknown key(s): ' + extraAtt.join(', '));
      process.exit(1);
    }
    if (obj.attestation_phrase !== 'ACCEPT UNTESTED ' + obj.attested_card && obj.attestation_phrase !== 'I RAN THE SWEEP ' + obj.attested_card) {
      console.log('--media-sweep attestation_phrase is required and must equal "ACCEPT UNTESTED " + attested_card (or the older "I RAN THE SWEEP " + attested_card) when mode is "owner_attestation"');
      process.exit(1);
    }
    out.attested_card = obj.attested_card;
  } else {
    console.log('--media-sweep mode must be "log" or "owner_attestation" (from tools/burn/media_sweep.py)');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'note') && !isCleanSingleLine(obj.note)) {
    console.log('--media-sweep note must be a non-empty single-line string');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'journal_path') &&
      (!isCleanSingleLine(obj.journal_path) || obj.journal_path !== obj.journal_path.trim())) {
    console.log('--media-sweep journal_path must be a non-empty single-line path without surrounding whitespace');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'nvdec_mask')) {
    if (typeof obj.nvdec_mask !== 'number' || !Number.isInteger(obj.nvdec_mask) || obj.nvdec_mask < 0 || obj.nvdec_mask > 31) {
      console.log('--media-sweep nvdec_mask must be an integer in 0..31');
      process.exit(1);
    }
    if (selNvdec) {
      if (Object.prototype.hasOwnProperty.call(mediaKeepOff, 'nvdec') && obj.nvdec_mask !== mediaKeepOff.nvdec) {
        console.log('--media-sweep nvdec_mask does not match --media-keep-off-nvdec');
        process.exit(1);
      }
      out.nvdec_mask = obj.nvdec_mask;
    }
  } else if (selNvdec) {
    console.log('--media-sweep is missing required integer nvdec_mask (0..31) for nvdec');
    process.exit(1);
  }
  if (Object.prototype.hasOwnProperty.call(obj, 'nvjpg_ofa')) {
    if (typeof obj.nvjpg_ofa !== 'number' || !Number.isInteger(obj.nvjpg_ofa) || (obj.nvjpg_ofa !== 0 && obj.nvjpg_ofa !== 1)) {
      console.log('--media-sweep nvjpg_ofa must be 0 or 1');
      process.exit(1);
    }
    if (selNvjpgOfa) {
      if (Object.prototype.hasOwnProperty.call(mediaKeepOff, 'nvjpg_ofa') && obj.nvjpg_ofa !== mediaKeepOff.nvjpg_ofa) {
        console.log('--media-sweep nvjpg_ofa does not match --media-keep-off-nvjpg-ofa');
        process.exit(1);
      }
      out.nvjpg_ofa = obj.nvjpg_ofa;
    }
  } else if (selNvjpgOfa) {
    console.log('--media-sweep is missing required integer nvjpg_ofa (0 or 1) for nvjpg_ofa');
    process.exit(1);
  }
  if (!Object.prototype.hasOwnProperty.call(obj, 'nvdec_mask') &&
      !Object.prototype.hasOwnProperty.call(obj, 'nvjpg_ofa')) {
    console.log('--media-sweep must provide at least one of nvdec_mask or nvjpg_ofa');
    process.exit(1);
  }
  verifySweepLogOnDisk(obj, filePath);
  verifySweepJournalOnDisk(obj, sha256, filePath);
  return out;
}

const args = process.argv.slice(2);
const pos = [];
const mediaKeepOff = {};
let hasMediaKeepOff = false;
let mediaSweepPath = null;
let allowPostburnSnapSha = false;
const allowRedGroups = [];
let devidTarget = null;
let includeDevidb = true;

for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--media-keep-off-nvdec' || arg.startsWith('--media-keep-off-nvdec=')) {
    if (Object.prototype.hasOwnProperty.call(mediaKeepOff, 'nvdec')) {
      console.log('duplicate flag --media-keep-off-nvdec');
      process.exit(1);
    }
    const valStr = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : args[++i];
    mediaKeepOff.nvdec = parseKeepOffInt(valStr, 0, 31, '--media-keep-off-nvdec');
    hasMediaKeepOff = true;
  } else if (arg === '--media-keep-off-nvjpg-ofa' || arg.startsWith('--media-keep-off-nvjpg-ofa=')) {
    if (Object.prototype.hasOwnProperty.call(mediaKeepOff, 'nvjpg_ofa')) {
      console.log('duplicate flag --media-keep-off-nvjpg-ofa');
      process.exit(1);
    }
    const valStr = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : args[++i];
    mediaKeepOff.nvjpg_ofa = parseKeepOffInt(valStr, 0, 1, '--media-keep-off-nvjpg-ofa');
    hasMediaKeepOff = true;
  } else if (arg === '--media-sweep' || arg.startsWith('--media-sweep=')) {
    if (mediaSweepPath !== null) {
      console.log('duplicate flag --media-sweep');
      process.exit(1);
    }
    const valStr = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : args[++i];
    if (typeof valStr !== 'string' || !valStr.length) {
      console.log('missing value for --media-sweep');
      process.exit(1);
    }
    mediaSweepPath = valStr;
  } else if (arg === '--allow-postburn-snap-sha') {
    allowPostburnSnapSha = true;
  } else if (arg === '--allow-red-group' || arg.startsWith('--allow-red-group=')) {
    const valStr = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : args[++i];
    if (typeof valStr !== 'string' || !valStr.length) {
      console.log('missing value for --allow-red-group');
      process.exit(1);
    }
    if (!allowRedGroups.includes(valStr)) { allowRedGroups.push(valStr); }
  } else if (arg === '--devid-target' || arg.startsWith('--devid-target=')) {
    const valStr = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : args[++i];
    if (typeof valStr !== 'string' || !valStr.length) {
      console.log('missing value for --devid-target');
      process.exit(1);
    }
    devidTarget = valStr;
  } else if (arg === '--no-devidb') {
    includeDevidb = false;
  } else if (arg.startsWith('--') || (arg.startsWith('-') && arg.length > 1)) {
    console.log('unknown flag: ' + arg);
    process.exit(1);
  } else {
    pos.push(arg);
  }
}

if (pos.length !== 3) {
  console.log('usage: node fuseplan_export.js <fuseplan.html> <snapshot.json | -> <groups JSON> [--media-keep-off-nvdec <val>] [--media-keep-off-nvjpg-ofa <0|1>] [--media-sweep <file>] [--allow-postburn-snap-sha]');
  process.exit(1);
}

const [html, snap, groups] = pos;
let parsedGroups;
try {
  parsedGroups = JSON.parse(groups);
} catch (e) {
  console.log('invalid groups JSON: ' + e.message);
  process.exit(1);
}
if (!parsedGroups || typeof parsedGroups !== 'object' || Array.isArray(parsedGroups)) {
  console.log('groups JSON must be an object');
  process.exit(1);
}

const selNvdec = Boolean(parsedGroups.nvdec);
const selNvjpgOfa = Boolean(parsedGroups.nvjpg_ofa);
if (Object.prototype.hasOwnProperty.call(mediaKeepOff, 'nvdec') && !selNvdec) {
  console.log('--media-keep-off-nvdec was passed, but nvdec is not selected in groups');
  process.exit(1);
}
if (Object.prototype.hasOwnProperty.call(mediaKeepOff, 'nvjpg_ofa') && !selNvjpgOfa) {
  console.log('--media-keep-off-nvjpg-ofa was passed, but nvjpg_ofa is not selected in groups');
  process.exit(1);
}
if (mediaSweepPath !== null && !selNvdec && !selNvjpgOfa) {
  console.log('--media-sweep was passed, but neither nvdec nor nvjpg_ofa is selected in groups');
  process.exit(1);
}
if ((selNvdec || selNvjpgOfa) && mediaSweepPath === null) {
  console.log('media group selected without --media-sweep <file> (generate one with tools/burn/media_sweep.py)');
  process.exit(1);
}

const snapBuf = fs.readFileSync(snap === '-' ? 0 : snap);   /* '-': the exact bytes on stdin */
const snapSha256 = crypto.createHash('sha256').update(snapBuf).digest('hex');
const text = snapBuf.toString('utf8');
let snapUtcMs = null;
try {
  const snapParsed = JSON.parse(text.replace(/^\uFEFF/, ''));
  if (snapParsed && typeof snapParsed === 'object' && !Array.isArray(snapParsed)) {
    const rawTs = typeof snapParsed.utc === 'string'
      ? snapParsed.utc
      : (typeof snapParsed.timestamp === 'string' ? snapParsed.timestamp : null);
    if (rawTs) { snapUtcMs = parseSnapUtcMs(rawTs); }
  }
} catch (_e) {
  snapUtcMs = null;
}

let mediaSweep = null;
if (mediaSweepPath !== null) {
  mediaSweep = loadMediaSweep(mediaSweepPath, selNvdec, selNvjpgOfa, mediaKeepOff, snapSha256, allowPostburnSnapSha, snapUtcMs);
}

const m = fs.readFileSync(html, 'utf8').match(/<script id="fuseplan-core">([\s\S]*?)<\/script>/);
if (!m) { console.log('no fuseplan-core script block in ' + html); process.exit(1); }
const ctx = {};
vm.createContext(ctx);
vm.runInContext(m[1], ctx, { filename: 'fuseplan-core' });
const runOpts = { groups: parsedGroups };
if (hasMediaKeepOff) {
  runOpts.media_keep_off = mediaKeepOff;
}
if (mediaSweep !== null) {
  runOpts.media_sweep = mediaSweep;
}
if (allowPostburnSnapSha) {
  runOpts.allow_postburn_snap_sha = true;
}
if (allowRedGroups.length) {
  runOpts.allow_red_groups = allowRedGroups.slice();
}
if (devidTarget !== null) {
  runOpts.devid_target = devidTarget;
}
if (!includeDevidb) {
  runOpts.include_devidb = false;
}
const report = ctx.FusePlan.run(text, runOpts);
if (report.planState !== 'ok') {
  console.log('planState ' + report.planState + ': ' + report.errors.concat(report.refusals).join(' | '));
  process.exit(1);
}
const exportOpts = {};
if (hasMediaKeepOff) {
  exportOpts.media_keep_off = mediaKeepOff;
}
if (mediaSweep !== null) {
  exportOpts.media_sweep = mediaSweep;
}
const exported = (hasMediaKeepOff || mediaSweep !== null)
  ? ctx.FusePlan.exportPlan(report, exportOpts)
  : ctx.FusePlan.exportPlan(report);
process.stdout.write(exported + '\n');
