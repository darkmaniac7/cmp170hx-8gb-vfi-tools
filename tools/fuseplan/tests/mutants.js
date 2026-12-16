#!/usr/bin/env node
/* Mutation check: introduce one deliberate bug into fuseplan.html at a time and confirm run_tests.js catches it. */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');
const ROOT = path.resolve(__dirname, '..');
const argv = process.argv.slice(2);
const ffcalc = argv.indexOf('--ffcalc') >= 0 ? argv[argv.indexOf('--ffcalc') + 1] : (process.env.FFCALC || '');
const html = fs.readFileSync(path.join(ROOT, 'fuseplan.html'), 'utf8');
const MUTANTS = [
  ['Gen3 speed field on bit 1 instead of bit 9', "2, 39 * 16 + 9, 1, 'pcie'", "2, 39 * 16 + 1, 1, 'pcie'"],
  ['old block values assumed 0 (no replay)', 'var pending = cloneBlocks(base);', 'var pending = new Map();'],
  ['ffcalc block order instead of the lab order', 'if (idx >= 0) { inG.push(inG.splice(idx, 1)[0]); }', ''],
  ['no live-mask check', 'checkLive(card, groups, report.current, rep.blocks, report.refusals, report.warnings, info);', ''],
  ['no bit-5 check in the simulation', "if (hasBit5(w)) { fail(tag + 'word '", "if (false) { fail(tag + 'word '"],
  ['no defective cross-check for memory', 'if (groups.memory && targets.fbp_disable !== undefined) {', 'if (false) {'],
  ['partial reads accepted', "return { state: missing.length ? 'partial' : 'complete'", "return { state: 'complete'"],
  ['rows start at max(used) instead of max(used) + 1', 'report.lastUsed + 1;', 'report.lastUsed;'],
  ['vfi_snap rows_match ignored', 'if (obj.rows_match !== true) {', 'if (false) {'],
  ['record word encodes block << 5', 'return data * 65536 + block * 64 + chain;', 'return data * 65536 + block * 32 + chain;'],
  ['allow_extended_groups omitted on export', 'if (extGroups.length) { obj.allow_extended_groups = extGroups; }', ''],
  ['nvdec status!=fused check skipped', 'else if (nv.fused <= 0x1f && nv.status !== nv.fused) {', 'else if (false) {'],
  ['nvjpg_ofa pair live==replay check skipped', 'if (repPair !== livePair) {', 'if (false) {'],
  ['nvdec status weakened to ignore bits beyond disable', 'else if (nv.fused <= 0x1f && nv.status !== nv.fused) {', 'else if (nv.fused <= 0x1f && andNot(nv.fused, nv.status) !== 0) {'],
  ['media_keep_off.nvdec defaulted to 0', 'if (!isInt(nv) || nv < 0 || nv > 0x1f) {', 'if (false) {'],
  ['media_keep_off.nvjpg_ofa defaulted to 0', 'if (!isInt(jo) || (jo !== 0 && jo !== 1)) {', 'if (false) {'],
  ['media_keep_off omitted on export', 'obj.media_keep_off = mko;', ''],
  ['Red line 7 Green-complete gate skipped', 'checkGreenComplete(card, groups, report.current, report.refusals);', ''],
  ['Red line 7 partial-core escape (any core skips unselected pending core)', 'if (current[f.key] !== greenTarget && !groups[f.group]) {', 'if (current[f.key] !== greenTarget && !groups.compute && !groups.memory && !groups.pcie) {'],
  ['Red line 7 gate skipped when core group selected (green-complete-01)', 'if (!anyExt) { return; }', 'if (!anyExt || CORE_GROUPS.some(function (g) { return groups[g]; })) { return; }'],
  ['Red line 7 skips pcie fields (green-complete-02)', 'if (CORE_GROUPS.indexOf(f.group) < 0) { return; }', "if (CORE_GROUPS.indexOf(f.group) < 0 || f.group === 'pcie') { return; }"],
  ['Red single-pass Green-complete gate skipped', "refusals.push('Red groups require ' + f.key", "/* skipped */ void('Red groups require ' + f.key"],
  ['Red line 7 skips memory fields (green-complete-02)', 'if (CORE_GROUPS.indexOf(f.group) < 0) { return; }', "if (CORE_GROUPS.indexOf(f.group) < 0 || f.group === 'memory') { return; }"],
  ['Red line 7 skips compute fields (green-complete-02)', 'if (CORE_GROUPS.indexOf(f.group) < 0) { return; }', "if (CORE_GROUPS.indexOf(f.group) < 0 || f.group === 'compute') { return; }"],
  ['Green-only early return parity dropped', '(!anyExt && report.refusals.length)', 'false'],
  ['media_sweep parser skipped', 'var mediaSweep = parseMediaSweep(opts, groups, mediaKeepOff, card.rows, report.refusals, card.snapUtcMs);', 'var mediaSweep = null;'],
  ['media_sweep.die_id format check skipped', 'if (!isValidDieId(obj.die_id)) {', 'if (false) {'],
  ['media_sweep.die_id all-zero allowed', "if (s === '0000000000000000000000000000000000000000000000000000000000000000') { return false; }", ''],
  ['media_sweep.die_id poisoned 0xffffffff word allowed', "if (s.slice(i, i + 8) === 'ffffffff') { return false; }", ''],
  ['media_sweep 64-hex uppercase allowed', 'var HEX64_LOWER_RE = /^[0-9a-f]{64}$/;', 'var HEX64_LOWER_RE = /^[0-9a-fA-F]{64}$/;'],
  ['media_sweep.die_id card mismatch check skipped', 'if (expectedDieId && obj.die_id !== expectedDieId) {', 'if (false) {'],
  ['dieIdFromRows stops before row 15', 'for (var r = 8; r <= 15; r++) {', 'for (var r = 8; r < 15; r++) {'],
  ['dieIdFromRows skips row 8', 'for (var r = 8; r <= 15; r++) {', 'for (var r = 9; r <= 15; r++) {'],
  ['media_sweep.die_id omitted on export', "if (typeof msSrc.die_id === 'string') { ms.die_id = msSrc.die_id; }", ''],
  ['media_sweep.snapshot_sha256 check skipped', "if (typeof obj.snapshot_sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.snapshot_sha256)) {", 'if (false) {'],
  ['media_sweep.snapshot_sha256 omitted on export', "if (typeof msSrc.snapshot_sha256 === 'string') { ms.snapshot_sha256 = msSrc.snapshot_sha256; }", ''],
  ['media_sweep.sha256 check skipped', "if (typeof obj.sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.sha256)) {", 'if (false) {'],
  ['media_sweep.utc check skipped', 'if (sweepUtcMs === null) {', 'if (false) {'],
  ['media_sweep.utc calendar round-trip check skipped', "if (new Date(ms).toISOString().slice(0, 19) + 'Z' !== s) { return null; }", ''],
  ['media_sweep.utc future skew check skipped', 'if (sweepUtcMs > nowMs + SWEEP_UTC_FUTURE_SKEW_MS) {', 'if (false) {'],
  ['media_sweep.utc pre-snapshot check skipped', "if (!skipSnapUtc && typeof snapUtcMs === 'number' && !isNaN(snapUtcMs) && sweepUtcMs < snapUtcMs) {", 'if (false) {'],
  ['fromVfiSnap snapUtcMs extraction skipped', 'card.snapUtcMs = vsTs ? parseSnapUtcMs(vsTs) : null;', 'card.snapUtcMs = null;'],
  ['parseSnapUtcMs timezone offset ignored', 'return utcMs - offsetMs;', 'return utcMs;'],
  ['media_sweep.tool check skipped', 'if (!isCleanSingleLine(obj.tool)) {', 'if (false) {'],
  ['media_sweep.mode log log_sha256 check skipped', "if (typeof obj.log_sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.log_sha256)) {", 'if (false) {'],
  ['media_sweep.mode log allows attested_card', "if (obj.mode === 'log') { allowed.push('log_sha256'); }", "if (obj.mode === 'log') { allowed.push('log_sha256', 'attested_card'); }"],
  ['media_sweep.mode owner_attestation attested_card check skipped', 'if (!isCleanSingleLine(obj.attested_card) || obj.attested_card !== obj.attested_card.trim()) {', 'if (false) {'],
  ['media_sweep.mode owner_attestation attested_card surrounding whitespace allowed', 'if (!isCleanSingleLine(obj.attested_card) || obj.attested_card !== obj.attested_card.trim()) {', 'if (!isCleanSingleLine(obj.attested_card)) {'],
  ['media_sweep.mode owner_attestation allows log_sha256', "else if (obj.mode === 'owner_attestation') { allowed.push('attested_card'); }", "else if (obj.mode === 'owner_attestation') { allowed.push('attested_card', 'log_sha256'); }"],
  ['media_sweep.log_sha256 omitted on export', "if (msSrc.mode === 'log' && typeof msSrc.log_sha256 === 'string') { ms.log_sha256 = msSrc.log_sha256; }", ''],
  ['media_sweep.attested_card omitted on export', "if (msSrc.mode === 'owner_attestation' && typeof msSrc.attested_card === 'string') { ms.attested_card = msSrc.attested_card; }", ''],
  ['media_sweep.nvdec_mask mismatch check skipped', 'if (mediaKeepOff && mediaKeepOff.nvdec !== undefined && nm !== mediaKeepOff.nvdec) {', 'if (false) {'],
  ['media_sweep.nvjpg_ofa mismatch check skipped', 'if (mediaKeepOff && mediaKeepOff.nvjpg_ofa !== undefined && jo !== mediaKeepOff.nvjpg_ofa) {', 'if (false) {'],
  ['media_sweep stray non-media check skipped', "refusals.push('media_sweep is set without nvdec or nvjpg_ofa selected.');", ''],
  ['media_sweep stray key check skipped', "refusals.push('media_sweep has unknown or unselected key(s): ' + extra.join(', ') + '.');", ''],
  ['media_sweep omitted on export', 'obj.media_sweep = ms;', ''],
  ['SYS_PIPE target wrongly ORs dead GPCs', 'targets[f.key] = sp.defective & 0xff;', 'targets[f.key] = (sp.defective | (wordOr(w, "gpc_defective") || current.gpc_disable || 0)) & 0xff;'],
  ['block fields list includes unchanged overlapping field (e.g. pcie_devidb on block 39)', 'return (blkDiff & bmask) !== 0;', 'return true;'],
  ['simulatePlan SYS_PIPE primary pipe 0 check skipped (green-complete-05)', 'if ((now.sys_pipe_disable & 1) && !(spDefVal & 1)) {', 'if (false) {'],
  ['parity-02 SYS_PIPE_DEFECTIVE outside DISABLE check skipped', 'if (sp.defective <= 0xff && sp.fused <= 0xff && andNot(sp.defective, sp.fused) !== 0) {', 'if (false) {'],
  ['parity-01 core-only checkLive checks unselected extended regs', "if (card.format === 'vfi_snap' && EXTENDED_GROUPS.indexOf(f.group) >= 0 && !groups[f.group]) { return; }", ''],
  ['hw-risk-4 NVLink live==replay check skipped', 'if (nl.fused !== current.nvlink_disable) {', 'if (false) {'],
  ['snap-ext-nvlink-01 NVLink live==replay masks off bit 370', 'if (nl.fused !== current.nvlink_disable) {', 'if ((nl.fused & 3) !== (current.nvlink_disable & 3)) {'],
  ['snap-ext-nvlink-01 NVLink live==replay masks off bit 369', 'if (nl.fused !== current.nvlink_disable) {', 'if ((nl.fused & 5) !== (current.nvlink_disable & 5)) {'],
  ['green-complete-syspipe-03 NVLink check wrongly applied to nvdec-only', 'if (groups.sys_pipe || groups.nvjpg_ofa) {', 'if (groups.sys_pipe || groups.nvjpg_ofa || groups.nvdec) {'],
  ['hw-risk-4 NVLink disable width > 0x7 check skipped', "if (nl.fused > 0x7) { refusals.push('OPT_NVLINK_DISABLE reads ' + pyHex(nl.fused) + ', outside the 3-bit NVLink field.'); badNl = true; }", ''],
  ['hw-risk-4 NVLink defective width > 0x7 check skipped', "if (nl.defective > 0x7) { refusals.push('OPT_NVLINK_DEFECTIVE reads ' + pyHex(nl.defective) + ', outside the 3-bit NVLink field.'); badNl = true; }", ''],
  ['OPT_SYS_PIPE_STATUS width > 0xff check skipped', 'if (sp.status > 0xff) {', 'if (false) {'],
  ['NVDEC all-disabled warning omitted', 'if (nv.fused === 0x1f) {', 'if (false) {'],
  ['col_row_remap b29 ECC kill guard skipped', 'if ((((r6 | r7) >>> 29) & 1) !== 0) {\n            refusals.push(\'col_row_remap refused:', 'if (false) {\n            refusals.push(\'col_row_remap refused:'],
  ['col_row_remap requires OPT_ECC_EN ordering guard skipped', 'else if ((((r6 & r7) >>> 28) & 1) === 0 && !groups.col_ecc) {', 'else if (false) {'],
];
let killed = 0;
MUTANTS.forEach(([name, from, to]) => {
  if (html.indexOf(from) < 0) { console.log('  MUTANT NOT APPLIED (pattern missing): ' + name); return; }
  const p = path.join(os.tmpdir(), 'fuseplan-mutant-' + process.pid + '.html');
  fs.writeFileSync(p, html.replace(from, to));
  const r = cp.spawnSync('node', [path.join(__dirname, 'run_tests.js'), '--ffcalc', ffcalc, '--html', p], { encoding: 'utf8' });
  fs.unlinkSync(p);
  const m = /TOTAL:\s+(\d+) passed, (\d+) failed/.exec(r.stdout || '');
  const dead = r.status !== 0;
  if (dead) { killed++; }
  console.log('  ' + (dead ? 'caught ' : 'MISSED ') + name + (m ? ' (' + m[2] + ' checks failed)' : ' (suite crashed: ' + String(r.stderr).split('\n')[0] + ')'));
});
console.log('mutants caught: ' + killed + ' of ' + MUTANTS.length);
process.exit(killed === MUTANTS.length ? 0 : 1);
