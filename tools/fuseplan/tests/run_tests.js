#!/usr/bin/env node
/* Test harness: loads the planner logic out of fuseplan.html and checks it against upstream ffcalc.
   Usage: node tests/run_tests.js [--ffcalc PATH_TO_FFCALC_SRC] */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const cp = require('child_process');

const HERE = __dirname;
const ROOT = path.resolve(HERE, '..');
const argv = process.argv.slice(2);
const FFCALC = path.resolve(argv[argv.indexOf('--ffcalc') + 1] && argv.indexOf('--ffcalc') >= 0
  ? argv[argv.indexOf('--ffcalc') + 1] : (process.env.FFCALC || ''));
const HTML_PATH = argv.indexOf('--html') >= 0 ? path.resolve(argv[argv.indexOf('--html') + 1]) : path.join(ROOT, 'fuseplan.html');
const HTML = fs.readFileSync(HTML_PATH, 'utf8');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'fuseplan-test-'));

function loadCore() {
  const m = HTML.match(/<script id="fuseplan-core">([\s\S]*?)<\/script>/);
  if (!m) { throw new Error('no fuseplan-core script block in fuseplan.html'); }
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(m[1], ctx, { filename: 'fuseplan-core' });
  return ctx.FusePlan;
}
const FP = loadCore();

/* ---------- tiny test framework ---------- */
const results = { pass: 0, fail: 0, bySection: {}, failures: [] };
let section = 'misc';
function sec(name) { section = name; results.bySection[name] = results.bySection[name] || { pass: 0, fail: 0 }; }
function check(name, cond, detail) {
  const s = results.bySection[section];
  if (cond) { results.pass++; s.pass++; } else {
    results.fail++; s.fail++;
    results.failures.push(section + ' :: ' + name + (detail !== undefined ? ' :: ' + (typeof detail === 'string' ? detail : JSON.stringify(detail)) : ''));
  }
  return !!cond;
}
function canon(v) {
  if (Array.isArray(v)) { return v.map(canon); }
  if (v && typeof v === 'object') { const o = {}; Object.keys(v).sort().forEach((k) => { o[k] = canon(v[k]); }); return o; }
  return v;
}
function eq(a, b) { return JSON.stringify(canon(a)) === JSON.stringify(canon(b)); }
function setEq(a, b) { return eq([...a].sort(), [...b].sort()); }

/* ---------- reference runner ---------- */
function ref(cmd, files) {
  const out = cp.execFileSync('python3', ['-I', path.join(HERE, 'ref_runner.py'), '--ffcalc', FFCALC, cmd].concat(files),
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(out);
}
function tmpFile(name, content) {
  const p = path.join(TMP, name);
  fs.writeFileSync(p, typeof content === 'string' ? content : JSON.stringify(content));
  return p;
}
function refPlanFor(dump, groups) { return ref('plan', [tmpFile('case-' + Math.random().toString(36).slice(2) + '.json', { dump, groups: groups || {} })]); }
function refSim(dump, planJson) {
  return ref('simulate', [tmpFile('d-' + Math.random().toString(36).slice(2) + '.json', dump), tmpFile('p-' + Math.random().toString(36).slice(2) + '.json', planJson)]);
}
function refRows(text) { return ref('rows', [tmpFile('rows-' + Math.random().toString(36).slice(2) + '.txt', text)]); }

/* ---------- helpers ---------- */
function rowsOfDump(dump) {
  const m = new Map();
  Object.keys(dump.ff_rows || {}).forEach((k) => m.set(parseInt(k, 10), parseInt(dump.ff_rows[k], 16)));
  return m;
}
function finalBlocksOf(rows, records) {
  const r = new Map();
  rows.forEach((v, k) => { if (k >= FP.FF_ROW_MIN && k <= FP.FF_ROW_MAX) { r.set(k, v); } });
  records.forEach((rec) => r.set(rec.row, rec.word));
  const rep = FP.replayRows(r);
  const out = {};
  rep.blocks.forEach((cb, c) => cb.forEach((v, b) => { out[c + ':' + b] = v; }));
  return out;
}
function recKey(chain, block, oldV, newV, word) { return [chain, block, oldV, newV, word >>> 0].join(':'); }
function plannerRecs(rep) { return rep.plan ? rep.plan.records : []; }
function rowsText(dump) {
  return Object.keys(dump.ff_rows).map((k) => parseInt(k, 10)).sort((a, b) => a - b)
    .map((r) => r + ' ' + dump.ff_rows[String(r)]).join('\n') + '\n';
}
function clone(o) { return JSON.parse(JSON.stringify(o)); }
function loadCase(name) { return JSON.parse(fs.readFileSync(path.join(HERE, 'cases', name + '.json'), 'utf8')); }
function hasMsg(list, sub) { return (list || []).some((m) => m.indexOf(sub) >= 0); }

/* ======================================================================= */
sec('codec');
{
  const d = FP.decode(0x0fe805c1);
  check('decode 0x0fe805c1 = chain 1 block 23 data 0x0fe8 (ffcalc test vector)', d.chain === 1 && d.block === 23 && d.data === 0x0fe8);
  check('encode(1, 23, 0x0fe8) = 0x0fe805c1', FP.encode(1, 23, 0x0fe8) === 0x0fe805c1);
  let threw = false;
  try { FP.decode(0x12340021); } catch (e) { threw = e.code === 'bit5'; }
  check('decode refuses a word with bit 5 set (ffcalc test vector 0x12340021)', threw);
  const rows = new Map([[222, FP.encode(1, 5, 0xffff)], [223, FP.encode(1, 5, 0x0f0f)]]);
  const rb = FP.replayRows(rows).blocks;
  check('replay: the later record for a block wins', rb.has(1) && rb.get(1).get(5) === 0x0f0f);
  let all = true;
  for (let i = 0; i < 2000; i++) {
    const c = (i * 7) % 32; const b = (i * 131) % 1024; const v = (i * 40503) & 0xffff;
    const w = FP.encode(c, b, v);
    const dd = FP.decode(w);
    if (FP.hasBit5(w) || dd.chain !== c || dd.block !== b || dd.data !== v || w > 0xffffffff) { all = false; break; }
  }
  check('encode/decode round trip on 2000 words, bit 5 always clear', all);
  ['chain', 'block', 'data'].forEach((what, i) => {
    let t = false;
    try { FP.encode(i === 0 ? 32 : 1, i === 1 ? 1024 : 1, i === 2 ? 0x10000 : 1); } catch (e) { t = true; }
    check('encode refuses an out-of-range ' + what, t);
  });
}

/* ======================================================================= */
sec('parity');
const PARITY = fs.readdirSync(path.join(HERE, 'cases')).filter((f) => /^C\d+/.test(f)).map((f) => f.replace(/\.json$/, '')).sort();
const parityRuns = {};
PARITY.forEach((name) => {
  const c = loadCase(name);
  let dumpForParity = c.dump;
  let groupsForParity = c.groups;
  let r;
  if (name === 'C02-sample-all-groups') {
    const combinedRep = FP.run(JSON.stringify(c.dump), { groups: c.groups });
    check('C02-sample-all-groups: combined all-core+sys_pipe on pre-Green sample succeeds in single pass',
      combinedRep.planState === 'ok' && combinedRep.plan && combinedRep.plan.records.length > 0,
      combinedRep.refusals);
    const extOnlyPre = FP.run(JSON.stringify(c.dump), { groups: { compute: false, memory: false, pcie: false, nvlink: true, sys_pipe: true } });
    check('C02-sample-all-groups: ext-only without Green on pre-Green sample is refused',
      extOnlyPre.planState === 'refused' &&
      hasMsg(extOnlyPre.refusals, 'already at Green target') &&
      hasMsg(extOnlyPre.refusals, 'selected in the same plan'),
      extOnlyPre.refusals);
    const coreRep = FP.run(JSON.stringify(c.dump), { groups: { compute: true, memory: true, pcie: true } });
    dumpForParity = clone(c.dump);
    if (coreRep.plan) {
      coreRep.plan.records.forEach((rec) => { dumpForParity.ff_rows[String(rec.row)] = FP.hex(rec.word, 8); });
      Object.keys(coreRep.targets).forEach((k) => {
        if (FP.BY_KEY[k].group !== 'pcie') { dumpForParity.option_words[k] = FP.pyHex(coreRep.targets[k]); }
      });
    }
    groupsForParity = { compute: false, memory: false, pcie: false, nvlink: true, sys_pipe: true };
    r = refPlanFor(dumpForParity, groupsForParity);
  } else {
    r = ref('plan', [path.join(HERE, 'cases', name + '.json')]);
  }
  const rep = FP.run(JSON.stringify(dumpForParity), { groups: groupsForParity });
  parityRuns[name] = { c: Object.assign({}, c, { dump: dumpForParity, groups: groupsForParity }), rep, r };
  const tag = name + ': ';
  if (!check(tag + 'planner accepts and plans', rep.ok && (rep.planState === 'ok' || rep.planState === 'noop'), { state: rep.planState, refusals: rep.refusals, errors: rep.errors })) { return; }
  if (!check(tag + 'ffcalc loads, analyzes and plans', !r.load_error && !r.analysis_error && !r.plan_error, r)) { return; }
  /* targets */
  const refKeys = Object.keys(r.analysis.targets).filter((k) => r.skip.indexOf(k) < 0);
  check(tag + 'same target keys', setEq(refKeys, rep.selectedKeys), { ffcalc: refKeys, page: rep.selectedKeys });
  const tDiff = rep.selectedKeys.filter((k) => rep.targets[k] !== r.analysis.targets[k]);
  check(tag + 'identical targets', tDiff.length === 0, tDiff.map((k) => [k, rep.targets[k], r.analysis.targets[k]]));
  /* analysis */
  const a = rep.analysis;
  check(tag + 'SM ceiling = ffcalc sm_count', a.sm.ceiling && a.sm.ceiling.total === r.analysis.sm_count, [a.sm.ceiling && a.sm.ceiling.total, r.analysis.sm_count]);
  check(tag + 'SM per GPC = ffcalc sm_per_gpc', a.sm.ceiling && eq(a.sm.ceiling.perGpc, r.analysis.sm_per_gpc), [a.sm.ceiling && a.sm.ceiling.perGpc, r.analysis.sm_per_gpc]);
  check(tag + 'FBPs after = ffcalc usable_fbp', a.fbp.ceilActive === r.analysis.usable_fbp, [a.fbp.ceilActive, r.analysis.usable_fbp]);
  check(tag + 'GiB after = ffcalc fb_gib', a.fbp.ceilGib === r.analysis.fb_gib, [a.fbp.ceilGib, r.analysis.fb_gib]);
  check(tag + 'GiB now = ffcalc fb_now_gib', a.fbp.nowGib === r.analysis.fb_now_gib, [a.fbp.nowGib, r.analysis.fb_now_gib]);
  check(tag + 'used and blank FF rows = ffcalc', rep.used === r.analysis.ff_rows_used && rep.blank === r.analysis.ff_rows_free,
    [rep.used, rep.blank, r.analysis.ff_rows_used, r.analysis.ff_rows_free]);
  const curDiff = FP.FIELDS.filter((f) => Object.prototype.hasOwnProperty.call(r.analysis.current, f.key) && rep.current[f.key] !== r.analysis.current[f.key]).map((f) => f.key);
  check(tag + 'current field values decoded from the FF rows = ffcalc decode_current', curDiff.length === 0, curDiff);
  /* records */
  const mine = plannerRecs(rep);
  const theirs = r.plan.burn;
  const mk = mine.map((x) => recKey(x.chain, x.block, x.oldValue, x.newValue, x.word));
  const tk = theirs.map((x) => recKey(x.chain, x.block, parseInt(x.old, 16), parseInt(x.new, 16), parseInt(x.record, 16)));
  check(tag + 'same set of (chain, block, old, new, word): ' + mk.length + ' records', setEq(mk, tk) && mk.length === tk.length, { page: mk, ffcalc: tk });
  const fDiff = mine.filter((x) => {
    const t = theirs.filter((y) => y.chain === x.chain && y.block === x.block)[0];
    return !t || !eq(t.fields, x.fields);
  }).map((x) => x.chain + ':' + x.block);
  check(tag + 'same fields per record', fDiff.length === 0, fDiff);
  check(tag + 'same row numbers used (order may differ)', setEq(mine.map((x) => x.row), theirs.map((x) => x.row)));
  const rows = rowsOfDump(dumpForParity);
  check(tag + 'identical final replayed state', eq(finalBlocksOf(rows, mine), r.final_blocks));
  check(tag + "planner's own simulation passed", !rep.plan || (rep.simulation && rep.simulation.ok), rep.simulation && rep.simulation.errors);
  if (rep.plan) {
    const exported = JSON.parse(FP.exportPlan(rep));
    const s = refSim(dumpForParity, exported);
    check(tag + 'ffcalc simulate on the exported plan: 0 errors', s.errors.length === 0, s.errors);
    check(tag + 'ffcalc simulate: nothing pending among the planned fields', s.pending.filter((k) => rep.selectedKeys.indexOf(k) >= 0).length === 0, s.pending);
    /* rows consecutive from last used + 1 */
    const start = rep.lastUsed + 1;
    check(tag + 'rows run consecutively from max(used row) + 1', mine.every((x, i) => x.row === start + i));
    /* lab order */
    const groupsSeq = mine.map((x) => x.placedIn);
    const order = FP.GROUP_ORDER;
    check(tag + 'group order compute, memory, PCIe, NVDEC, NVJPG/OFA, SYS_PIPE, NVLink', groupsSeq.every((g, i) => i === 0 || order.indexOf(groupsSeq[i - 1]) <= order.indexOf(g)), groupsSeq);
    const comp = mine.filter((x) => x.placedIn === 'compute');
    const memr = mine.filter((x) => x.placedIn === 'memory');
    if (comp.some((x) => x.chain === 1 && x.block === 8)) { check(tag + 'compute ends with chain 1 block 8', comp[comp.length - 1].block === 8); }
    if (memr.some((x) => x.chain === 1 && x.block === 19)) { check(tag + 'memory ends with chain 1 block 19', memr[memr.length - 1].block === 19); }
  }
});

/* case-specific expectations */
{
  const p = parityRuns['C03-published-full'];
  if (p && p.rep.plan) {
    const ex = p.c.expect;
    const memr = p.rep.plan.records.filter((x) => x.placedIn === 'memory');
    check('C03: memory set is exactly the published words in the published order', eq(memr.map((x) => x.word), ex.memory_words), memr.map((x) => FP.hex(x.word, 8)));
    check('C03: memory old block values are the published ones', eq(memr.map((x) => x.oldValue), ex.memory_old));
    const pc = p.rep.plan.records.filter((x) => x.placedIn === 'pcie');
    check('C03: PCIe set is exactly 0x00510BC2, 0x058209C2, 0x00240C42', setEq(pc.map((x) => x.word), ex.pcie_words) && pc.length === 3, pc.map((x) => FP.hex(x.word, 8)));
    check('C03: PCIe old blocks are stock 0x0059 (47), 0x0782 (39), 0x00E4 (49)',
      eq(pc.map((x) => [x.block, x.oldValue]).sort((a, b) => a[0] - b[0]), [[39, 0x0782], [47, 0x0059], [49, 0x00E4]]));
    check('C03: compute set comes first and ends with chain 1 block 8', p.rep.plan.records[0].placedIn === 'compute' &&
      p.rep.plan.records.filter((x) => x.placedIn === 'compute').slice(-1)[0].block === 8);
    check('C03: 80 GB layout verdict', p.rep.analysis.layout.verdict === '80gb');
    check('C03: SM now 70, ceiling 126', p.rep.analysis.sm.now.total === 70 && p.rep.analysis.sm.ceiling.total === 126);
  }
  const q = parityRuns['C04-published-mem-pcie'];
  if (q && q.rep.plan) {
    const ch1 = q.rep.plan.records.filter((x) => x.chain === 1).map((x) => x.word);
    const ch2 = q.rep.plan.records.filter((x) => x.chain === 2).map((x) => x.word);
    check('C04: exactly these chain-1 words in this order: 0x80070141 0x06010181 0x018001C1 0x18000501 0x420004C1',
      eq(ch1, q.c.expect.memory_words), ch1.map((w) => FP.hex(w, 8)));
    check('C04: exactly these chain-2 words: 0x00510BC2 0x058209C2 0x00240C42', setEq(ch2, q.c.expect.pcie_words) && ch2.length === 3, ch2.map((w) => FP.hex(w, 8)));
    check('C04: nothing else', q.rep.plan.records.length === 8);
  }
  const s16 = parityRuns['C16-shared-block-8'];
  if (s16 && s16.rep.plan) {
    const b8 = s16.rep.plan.records.filter((x) => x.chain === 1 && x.block === 8);
    check('C16: block 8 written once, in the compute set', b8.length === 1 && b8[0].placedIn === 'compute' && eq(b8[0].groups, ['compute', 'memory']));
    check('C16: warning names the shared block', hasMsg(s16.rep.warnings, 'Chain 1 block 8 carries changes for compute and memory'));
  }
  const s02 = parityRuns['C02-sample-all-groups'];
  if (s02 && s02.rep.plan) {
    const b23 = s02.rep.plan.records.filter((x) => x.chain === 1 && x.block === 23);
    check('C02: block 23 (SYS_PIPE and NVLink) written once with a warning', b23.length === 1 && hasMsg(s02.rep.warnings, 'block 23 carries changes for sys_pipe and nvlink'));
  }
  const s12 = parityRuns['C12-few-free-rows'];
  if (s12) { check('C12: warns that fewer than 16 blank rows remain', hasMsg(s12.rep.warnings, 'blank FF rows would remain')); }
  const s09 = parityRuns['C09-four-fbp-defective'];
  if (s09) {
    check('C09: 64 GB card verdict', s09.rep.analysis.layout.verdict === 'dud64');
    check('C09: no memory records', plannerRecs(s09.rep).every((x) => x.placedIn !== 'memory'));
  }
  const s10 = parityRuns['C10-pcie-already-cleared'];
  if (s10) { check('C10: no PCIe records', plannerRecs(s10.rep).every((x) => x.placedIn !== 'pcie')); }
  const s11 = parityRuns['C11-nvlink-defective'];
  if (s11) { check('C11: NVLink target is its defective mask 0x2', s11.rep.targets.nvlink_disable === 2 && plannerRecs(s11.rep).some((x) => x.placedIn === 'nvlink')); }
  const s05 = parityRuns['C05-defective-gpc'];
  if (s05) {
    check('C05: GPC 7 stays off (GPC target 0x80), SM ceiling 98', s05.rep.targets.gpc_disable === 0x80 && s05.rep.analysis.sm.ceiling.total === 98 && s05.rep.analysis.sm.ceiling.perGpc[7] === 0);
    check('C05: warns about TPC fields inside the defective GPC', hasMsg(s05.rep.warnings, 'GPC 7 is marked defective'));
  }
  const s14 = parityRuns['C14-10gb'];
  if (s14) { check('C14: 10 GB card uses 4 GiB per FBP', s14.rep.sku === '10gb' && s14.rep.analysis.fbp.ceilGib === 40); }
  const s01 = parityRuns['C01-sample'];
  if (s01) {
    check('C01: sample keeps bit 1 of chain 2 block 39 (no block 39 record)', plannerRecs(s01.rep).every((x) => !(x.chain === 2 && x.block === 39)));
    check('C01: sample flags masks that are not the pair expansion', hasMsg(s01.rep.warnings, 'not the pair expansion'));
  }
}

/* ======================================================================= */
sec('vfi_snap');
{
  const c = loadCase('C03-published-full');
  const base = FP.run(JSON.stringify(c.dump), {});
  const snap = FP.run(JSON.stringify(c.vfi_snap), {});
  check('snapshot accepted and planned', snap.ok && snap.planState === 'ok', snap.refusals);
  if (snap.plan && base.plan) {
    check('snapshot plan = dump plan (rows, words, order)', eq(snap.plan.records.map((x) => [x.row, x.word]), base.plan.records.map((x) => [x.row, x.word])));
  }
  const w = snap.card.words;
  const map = { gpc_disable: 0x13, gpc_defective: 0, pes_disable: 0x703F, pes_defective: 0, fbp_disable: 0x852, fbp_defective: 0x840,
    fbpa_disable: 0xC0330C, fbpa_defective: 0xC03000, fbio_disable: 0xC0330C, fbio_defective: 0xC03000, rop_l2_disable: 0xC0330C,
    rop_l2_defective: 0xC03000, tpc_gpc0_disable: 0xFF, tpc_gpc5_defective: 0x01 };
  check('register names map onto ffcalc option-word keys', Object.keys(map).every((k) => w[k] === map[k]), Object.keys(map).filter((k) => w[k] !== map[k]));
  check('no NVLink or SYS_PIPE words invented', !('nvlink_disable' in w) && !('nvlink_defective' in w) && !('sys_pipe_disable' in w) && !('sys_pipe_defective' in w));
  check('live PCIe registers read at the right bits (stock: all four 1)', snap.pcie.every((p) => p.live === 1 && p.ff === 1));
  check('every floorsweep and PCIe field was checked against the FF rows', ['fbp_disable', 'fbpa_disable', 'gpc_disable', 'pes_disable', 'disable_gen3_speed_bit9',
    'pcie_magic_gen4_dis', 'pcie_boot_gen23_dis', 'pcie_boot_gen3_dis'].every((k) => snap.liveChecked.indexOf(k) >= 0), snap.liveChecked);
  check("SM now / ceiling agree with the snapshot's own counts", snap.analysis.sm.now.total === c.vfi_snap.sm_status_now && snap.analysis.sm.ceiling.total === c.vfi_snap.sm_ceiling_nondefective);
  const rc = FP.run(JSON.stringify(c.vfi_snap_reconfig), {});
  check('status differing from fused (RECONFIG): SM now from status, plan unchanged', rc.planState === 'ok' && rc.analysis.sm.now.total === 68 &&
    rc.analysis.sm.fused && rc.analysis.sm.fused.total === 70 && eq(rc.plan.records.map((x) => x.word), base.plan.records.map((x) => x.word)));
  check('status differing from fused is stored as ffcalc does (key__fused)', rc.card.words.tpc_gpc3_disable === 0x03 && rc.card.words.tpc_gpc3_disable__fused === 0x01);
  const noRows = clone(c.vfi_snap);
  delete noRows.rows; delete noRows.rows_match; delete noRows.rows_nonzero; delete noRows.state_unchanged_by_row_read;
  const nr = FP.run(JSON.stringify(noRows), {});
  check('snapshot without --rows: analysis works, plan refused', nr.ok && nr.planState === 'refused' && nr.analysis.sm.ceiling.total === 126 && nr.analysis.fbp.ceilGib === 80 &&
    hasMsg(nr.refusals, 'No FF rows'));
  const s10 = clone(c.vfi_snap); s10.identity.device = '0x2082';
  check('device 0x2082 is read as the 10 GB SKU', FP.run(JSON.stringify(s10), {}).sku === '10gb');
}

/* ======================================================================= */
sec('rows file');
{
  const c = loadCase('C03-published-full');
  const text = rowsText(c.dump);
  const rep = FP.run(text, {});
  check('rows file accepted as a decoded view with no targets', rep.ok && rep.planState === 'none' && !rep.targets && !rep.plan);
  const r = refRows(text);
  const nz = Object.keys(r.rows).filter((k) => +k >= 222 && +k <= 486 && r.rows[k] !== 0).length;
  check('decoded record count = nonzero FF rows', rep.decoded.length === nz, [rep.decoded.length, nz]);
  const diff = FP.FIELDS.filter((f) => Object.prototype.hasOwnProperty.call(r.current, f.key) && rep.current[f.key] !== r.current[f.key]).map((f) => f.key);
  check('decoded field values = ffcalc decode_current', diff.length === 0, diff);
  check('superseded records are marked', rep.decoded.filter((x) => x.supersededBy).length === 4);
  const samples = [
    '# comment\n222 0x0fe805c1\n0xde 0xfe805c1\nFFROW 223 141\n[ 1569.145419] FFROW 224 0x19801c1   # trailing comment\n486 0\n',
    '222 1\n222 0x1\n',
    '  300   0X0FE805C1  \r\n301\t0\r\n',
  ];
  samples.forEach((s, i) => {
    let mine;
    try { mine = Object.fromEntries([...FP.parseRowsText(s)].map(([k, v]) => [String(k), v])); } catch (e) { mine = { error: e.message }; }
    const theirs = refRows(s);
    check('rows parse parity with ffcalc parse_rows #' + (i + 1), !theirs.error && eq(Object.keys(mine).sort(), Object.keys(theirs.rows).sort()) &&
      Object.keys(mine).every((k) => mine[k] === theirs.rows[k]), { mine, theirs: theirs.rows || theirs.error });
  });
}

/* ======================================================================= */
sec('refusals');
function expectRefused(name, rep, sub) {
  const ok = rep.ok && (rep.planState === 'refused' || rep.planState === 'sim-failed') && !rep.plan && hasMsg(rep.refusals.concat(rep.simulation ? rep.simulation.errors : []), sub);
  return check(name + ': refused, no records ("' + sub + '")', ok, { state: rep.planState, refusals: rep.refusals, errors: rep.errors });
}
function expectError(name, rep, sub) {
  return check(name + ': input rejected ("' + sub + '")', !rep.ok && hasMsg(rep.errors, sub) && !rep.plan, { errors: rep.errors, state: rep.planState });
}
const ffcalcNotes = [];
function noteFfcalc(name, r) {
  let s;
  if (r.load_error) { s = 'ffcalc refuses to load: ' + r.load_error; } else if (r.plan_error) { s = 'ffcalc refuses: ' + r.plan_error.type + ': ' + r.plan_error.message.split('\n')[0]; } else {
    s = 'ffcalc plans ' + r.plan.burn.length + ' records' + (r.plan.warnings.length ? ' (warnings: ' + r.plan.warnings.length + ')' : ', no warning');
  }
  ffcalcNotes.push(name + ': ' + s);
  return r;
}
{
  /* case files R* */
  fs.readdirSync(path.join(HERE, 'cases')).filter((f) => /^R\d+/.test(f)).sort().forEach((f) => {
    const c = JSON.parse(fs.readFileSync(path.join(HERE, 'cases', f), 'utf8'));
    const rep = FP.run(JSON.stringify(c.dump), { groups: c.groups });
    expectRefused(c.name, rep, c.refuse);
    noteFfcalc(c.name, ref('plan', [path.join(HERE, 'cases', f)]));
  });
  /* coverage */
  const s = loadCase('C01-sample').dump;
  const d1 = clone(s); d1.ff_rows = {};
  expectRefused('R01 ff_rows empty', FP.run(JSON.stringify(d1), {}), 'No FF rows in the input');
  check('R01 ffcalc also refuses (FFRowsNotRead)', noteFfcalc('R01', refPlanFor(d1)).plan_error.type === 'FFRowsNotRead');
  const d2 = clone(s); delete d2.ff_rows['486'];
  expectRefused('R02 row 486 missing', FP.run(JSON.stringify(d2), {}), 'covers only 264 of 265');
  check('R02 ffcalc also refuses (FFRowsNotRead)', noteFfcalc('R02', refPlanFor(d2)).plan_error.type === 'FFRowsNotRead');
  const d3 = clone(s); Object.keys(d3.ff_rows).forEach((k) => { if (parseInt(d3.ff_rows[k], 16) === 0) { delete d3.ff_rows[k]; } });
  expectRefused('R03 only the nonzero rows listed', FP.run(JSON.stringify(d3), {}), 'Unburnt rows must be listed as 0');
  check('R03 ffcalc also refuses (FFRowsNotRead)', noteFfcalc('R03', refPlanFor(d3)).plan_error.type === 'FFRowsNotRead');
  const rf = Object.keys(s.ff_rows).filter((k) => parseInt(d3.ff_rows[k] || '0', 16)).map((k) => k + ' ' + s.ff_rows[k]).join('\n');
  const rr = FP.run(rf, {});
  check('R03b partial rows file: decoded view, coverage partial, no plan', rr.ok && rr.planState === 'none' && rr.coverage.state === 'partial');

  /* vfi_snap refusals */
  const c3 = loadCase('C03-published-full');
  const v = c3.vfi_snap;
  const v1 = clone(v); v1.rows_match = false;
  expectRefused('R04 vfi_snap rows_match false', FP.run(JSON.stringify(v1), {}), 'did not match');
  const v1b = clone(v); delete v1b.rows_match;
  expectRefused('R04b vfi_snap rows without rows_match', FP.run(JSON.stringify(v1b), {}), 'did not match');
  const v2 = clone(v); v2.rows.pop();
  expectRefused('R05 vfi_snap with 511 rows', FP.run(JSON.stringify(v2), {}), 'not 512');
  const v3 = clone(v); v3.rows_error = 'CMD_READ timeout at row 300';
  expectRefused('R06a vfi_snap rows_error', FP.run(JSON.stringify(v3), {}), 'failed row read');
  const v4 = clone(v); v4.state_unchanged_by_row_read = false;
  expectRefused('R06b vfi_snap state changed during the read', FP.run(JSON.stringify(v4), {}), 'changed during the row read');
  const v5 = clone(v); v5.die_id_match = false;
  expectRefused('R26 vfi_snap die ID mismatch', FP.run(JSON.stringify(v5), {}), 'die ID differs');
  const v6 = clone(v); v6.sm_status_now = 72;
  expectRefused("R27 vfi_snap SM counts disagree with its registers", FP.run(JSON.stringify(v6), {}), 'may have been edited');
  expectRefused('R20 vfi_snap with NVLink ticked', FP.run(JSON.stringify(v), { groups: { nvlink: true } }), 'lacks nvlink_defective, nvlink_disable');
  const v7 = clone(v); delete v7.regs.FBP_DEFECTIVE;
  expectRefused('R19b vfi_snap without FBP_DEFECTIVE, memory ticked', FP.run(JSON.stringify(v7), {}), 'lacks fbp_defective');
  const v7r = FP.run(JSON.stringify(v7), { groups: { memory: false } });
  check('R19b ... and plans the rest once memory is unticked', v7r.planState === 'ok' && v7r.plan.records.every((x) => x.placedIn !== 'memory'));
  const v8 = clone(v); v8.identity.device = '0x1234';
  expectError('R22 vfi_snap device 0x1234', FP.run(JSON.stringify(v8), {}), 'is not a CMP 170HX');
  const v9 = clone(v); v9.regs.OPT_DISABLE_GEN3_SPEED = '0x00000000';
  expectRefused('R28 live Gen3 register 0 but block 39 bit 9 set', FP.run(JSON.stringify(v9), {}), 'do not explain the live PCIe state');
  const v10 = clone(v); v10.regs.OPT_PCIE_MAGIC_BITS_D = '0x12680000';
  expectRefused('R29 MAGIC_BITS_D bits 22 to 31 differ from block 47', FP.run(JSON.stringify(v10), {}), 'cannot be rewritten safely');
  const v11 = clone(v); v11.regs.FBP_DISABLE = '0x00001852';
  expectRefused('R30 live FBP register wider than the field', FP.run(JSON.stringify(v11), {}), 'outside the 12-bit field');
  const v12 = clone(v); v12.regs.FBP_R_820368 = '0x00c03000';
  expectRefused('R31 FBPA register (0x820368) not reproduced by the FF rows', FP.run(JSON.stringify(v12), {}), 'OPT_FBPA_DISABLE: the card reports 0xc03000');
  const v13 = clone(v); v13.rows[300] = '0x00000021';
  expectRefused('R32 vfi_snap with a bit-5 word at row 300', FP.run(JSON.stringify(v13), {}), 'bit 5 set');
  const v14 = clone(v); v14.regs.GPC_STATUS = '0x00000013'; v14.regs.GPC_DISABLE = '0x00000011';
  expectRefused('R33 fused GPC mask not reproduced by the FF rows', FP.run(JSON.stringify(v14), {}), 'OPT_GPC_DISABLE: the card reports 0x11');

  /* dump-level input errors, with ffcalc's behaviour */
  const e1 = clone(s); e1.ff_rows['512'] = '0x0';
  expectError('R11 dump row 512', FP.run(JSON.stringify(e1), {}), 'fuse row out of range');
  check('R11 ffcalc also refuses to load it', !!noteFfcalc('R11', refPlanFor(e1)).load_error);
  const e2 = clone(s); e2.ff_rows['-1'] = '0x0';
  expectError('R13 dump row -1', FP.run(JSON.stringify(e2), {}), 'fuse row out of range');
  check('R13 ffcalc also refuses to load it', !!noteFfcalc('R13', refPlanFor(e2)).load_error);
  const e3 = clone(s); e3.sku = '12gb';
  expectError('R21 sku 12gb', FP.run(JSON.stringify(e3), {}), 'sku must be');
  check('R21 ffcalc also refuses to load it', !!noteFfcalc('R21', refPlanFor(e3)).load_error);
  const e4 = clone(s); e4.ff_rows['300'] = '0x100000000';
  expectError('R15b dump value wider than 32 bits', FP.run(JSON.stringify(e4), {}), 'wider than 32 bits');
  noteFfcalc('R15b (dump value 0x100000000)', refPlanFor(e4));
  const e5 = clone(s); e5.regs = {};
  expectError('R23 JSON with fields of both formats', FP.run(JSON.stringify(e5), {}), 'refusing to guess');
  expectError('R23b unrecognised JSON', FP.run('{"hello": 1}', {}), 'Unrecognised JSON');
  expectError('R23c broken JSON', FP.run('{"sku": "8gb", ', {}), 'does not parse');
  expectError('R34 SKU selector disagrees with the read', FP.run(JSON.stringify(s), { sku: '10gb' }), 'Set the selector to match');
  expectRefused('R35 no group ticked', FP.run(JSON.stringify(s), { groups: { compute: false, memory: false, pcie: false } }), 'No group is ticked');

  /* rows-file input errors, each checked against ffcalc parse_rows */
  [['R12 rows file row 600', '222 0\n600 0x0\n', 'out of range 0 to 511'],
    ['R15 rows file value above 32 bits', '222 0x100000000\n', 'wider than 32 bits'],
    ['R16 rows file row twice with different values', '222 1\n222 2\n', 'given twice'],
    ['R36 rows file line without a value', '222\n', "expected '<row> <value>'"],
    ['R37 rows file decimal with a leading zero', '0222 0\n', 'leading zero']].forEach(([name, text, sub]) => {
    expectError(name, FP.run(text, {}), sub);
    const t = refRows(text);
    check(name + ': ffcalc parse_rows also refuses', !!t.error, t);
  });
}

/* ======================================================================= */
sec('simulation tamper');
(function () {
  const c = loadCase('C03-published-full');
  const rep = FP.run(JSON.stringify(c.dump), {});
  const rows = rowsOfDump(c.dump);
  const good = rep.plan ? rep.plan.records : null;
  if (!check('C03 plans (needed for the tamper tests)', !!good, rep.refusals)) { return; }
  function tamper(name, fn, sub, ffcalcMust) {
    const recs = good.map((r) => Object.assign({}, r));
    fn(recs);
    const sim = FP.simulatePlan(rows, recs, rep.targets, rep.selectedKeys);
    check(name + ': page simulation fails ("' + sub + '")', !sim.ok && hasMsg(sim.errors, sub), sim.errors);
    if (ffcalcMust) {
      const ex = JSON.parse(FP.exportPlan(rep));
      ex.burn = recs.map((r) => ({ row: r.row, chain: r.chain, block: r.block, old: FP.hex(r.oldValue, 4), new: FP.hex(r.newValue, 4), record: FP.hex(r.word, 8), fields: r.fields }));
      const s = refSim(c.dump, ex);
      check(name + ': ffcalc simulate also reports an error', s.errors.length > 0, s);
    }
  }
  check('untampered plan passes the page simulation', FP.simulatePlan(rows, good, rep.targets, rep.selectedKeys).ok);
  tamper('T1 word with bit 5 set', (r) => { r[0].word = (r[0].word | 0x20) >>> 0; }, 'has bit 5 set', true);
  tamper('T2 wrong old value', (r) => { r[1].oldValue ^= 1; }, 'is not the replayed', true);
  tamper('T3 row already burned', (r) => { r[0].row = 250; }, 'is not blank in the read', true);
  tamper('T4 row past 486', (r) => { r[r.length - 1].row = 487; }, 'outside the FF rows', true);
  tamper('T5 word that does not encode its chain/block/data', (r) => { r[2].word = FP.encode(1, r[2].block + 1, r[2].newValue); }, 'does not encode', true);
  tamper('T6 two records on one row', (r) => { r[3].row = r[2].row; }, 'used by two records', true);
  tamper('T7 change to a bit no planned field owns (block 39 bit 1)', (r) => {
    const x = r.filter((y) => y.chain === 2 && y.block === 39)[0];
    x.newValue ^= 2; x.word = FP.encode(2, 39, x.newValue);
  }, 'not a planned field', true);
  tamper('T8 target not reached', (r) => { const x = r.filter((y) => y.block === 19)[0]; x.newValue ^= 0x0200; x.word = FP.encode(1, 19, x.newValue); }, 'target', true);
  tamper('T9 two records for one block', (r) => { r.push(Object.assign({}, r[0], { row: r[r.length - 1].row + 1 })); }, 'second record', false);
  tamper('T10 a record that changes nothing', (r) => { r[0].newValue = r[0].oldValue; r[0].word = FP.encode(r[0].chain, r[0].block, r[0].newValue); }, 'changes nothing', false);
  tamper('T11 row before the last used row', (r) => { r[0].row = 240; }, 'not after the last used row', false);
})();

/* ======================================================================= */
sec('after the burn');
(function () {
  const c = loadCase('C03-published-full');
  const rep = FP.run(JSON.stringify(c.dump), {});
  if (!check('C03 plans (needed for the after-the-burn test)', !!rep.plan, rep.refusals)) { return; }
  const d = clone(c.dump);
  rep.plan.records.forEach((r) => { d.ff_rows[String(r.row)] = FP.hex(r.word, 8); });
  Object.keys(rep.targets).forEach((k) => { if (FP.BY_KEY[k].group !== 'pcie') { d.option_words[k] = FP.pyHex(rep.targets[k]); } });
  const again = FP.run(JSON.stringify(d), {});
  check('read after the burn: nothing left to burn (no-op)', again.ok && again.planState === 'noop', { state: again.planState, refusals: again.refusals });
  const r = refPlanFor(d);
  check('ffcalc agrees: empty plan after the burn', !r.plan_error && r.plan.burn.length === 0, r.plan_error || r.plan.burn.length);
  check('PCIe fields all read 0 from the new FF rows', again.pcie.every((p) => p.ff === 0));
  check('MAGIC_BITS_D from the new rows is 0x14680000', again.magicFromRows === 0x14680000);
})();

/* ======================================================================= */
sec('extended mig/media');
(function () {
  const c = loadCase('C03-published-full');
  const oldSnap = clone(c.vfi_snap);
  const oldCoreRep = FP.run(JSON.stringify(oldSnap), {});
  const oldCoreExport = FP.exportPlan(oldCoreRep);
  const oldCoreObj = oldCoreExport ? JSON.parse(oldCoreExport) : null;
  const SWEEP_SHA = 'a'.repeat(64);
  const SWEEP_SHA_UP = 'A'.repeat(64);
  const SWEEP_SNAP_SHA = 'b'.repeat(64);
  const SWEEP_LOG_SHA = 'c'.repeat(64);
  const SWEEP_TOOL = 'tools/burn/media_sweep.py';
  const SWEEP_UTC = '2026-01-02T00:00:00Z';

  function snapDieId(snapObj) {
    return snapObj.rows.slice(8, 16)
      .map((v) => (parseInt(v, 16) >>> 0).toString(16).padStart(8, '0'))
      .join('');
  }
  const SNAP_DIE_ID = snapDieId(oldSnap);
  const OTHER_DIE_ID = (SNAP_DIE_ID[0] === '0' ? '1' : '0') + SNAP_DIE_ID.slice(1);

  function makeSweep(masks, extra) {
    const out = Object.assign({
      die_id: SNAP_DIE_ID,
      log_sha256: SWEEP_LOG_SHA,
      mode: 'log',
      sha256: SWEEP_SHA,
      snapshot_sha256: SWEEP_SNAP_SHA,
      tool: SWEEP_TOOL,
      utc: SWEEP_UTC
    }, masks || {}, extra || {});
    return out;
  }
  function makeAttestSweep(masks, extra) {
    const out = Object.assign({
      attested_card: 'card-test-01',
      die_id: SNAP_DIE_ID,
      mode: 'owner_attestation',
      sha256: SWEEP_SHA,
      snapshot_sha256: SWEEP_SNAP_SHA,
      tool: SWEEP_TOOL,
      utc: SWEEP_UTC
    }, masks || {}, extra || {});
    return out;
  }
  function extGroups(extra) {
    return Object.assign({ compute: false, memory: false, pcie: false }, extra || {});
  }

  check('core-only export omits allow_extended_groups, media_keep_off and media_sweep',
    !!oldCoreObj && !('allow_extended_groups' in oldCoreObj) && !('media_keep_off' in oldCoreObj) && !('media_sweep' in oldCoreObj));
  check('core-only exportPlan ignores stray media_sweep opts (b9a113d byte-identity)',
    FP.exportPlan(oldCoreRep, { media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }) === oldCoreExport);
  check('FusePlan exposes FIELDS, KEEP_FIELDS and EXTENDED_GROUPS',
    Array.isArray(FP.FIELDS) && Array.isArray(FP.KEEP_FIELDS) && eq(FP.EXTENDED_GROUPS, ['sys_pipe', 'nvdec', 'nvjpg_ofa']));
  check('no "or plan all groups together" escape wording in fuseplan.html',
    HTML.indexOf('or plan all groups together') < 0);

  const ALL_EXT_REGS = [
    'OPT_SYS_PIPE_DISABLE', 'OPT_SYS_PIPE_DEFECTIVE', 'OPT_SYS_PIPE_STATUS',
    'OPT_NVDEC_DISABLE', 'OPT_NVDEC_STATUS',
    'OPT_NVJPG_DISABLE', 'OPT_NVJPG_STATUS',
    'OPT_OFA_DISABLE', 'OPT_OFA_STATUS',
    'OPT_NVLINK_DISABLE', 'OPT_NVLINK_DEFECTIVE', 'OPT_NVLINK_STATUS'
  ];

  function makeExtSnap(opts) {
    opts = opts || {};
    const s = clone(c.vfi_snap);
    /* Put chain 1 block 9 = 0x0004 (bit146=1) into a free FF row if requested. */
    if (opts.withBlk9 !== false) {
      let last = 221;
      for (let r = 222; r <= 486; r++) { if (parseInt(s.rows[r], 16) !== 0) { last = r; } }
      s.rows[last + 1] = FP.hex(FP.encode(1, 9, opts.blk9 !== undefined ? opts.blk9 : 0x0004), 8);
      s.rows_nonzero = s.rows.filter((x) => parseInt(x, 16) !== 0).length;
    }
    s.ext_regs_captured = true;
    s.regs.OPT_SYS_PIPE_DISABLE = FP.hex(opts.sysDis !== undefined ? opts.sysDis : 0xfe, 8);
    s.regs.OPT_SYS_PIPE_DEFECTIVE = FP.hex(opts.sysDef !== undefined ? opts.sysDef : 0x00, 8);
    s.regs.OPT_SYS_PIPE_STATUS = FP.hex(opts.sysSt !== undefined ? opts.sysSt : 0xfe, 8);
    s.regs.OPT_NVDEC_DISABLE = FP.hex(opts.nvdecDis !== undefined ? opts.nvdecDis : 0x1f, 8);
    s.regs.OPT_NVDEC_STATUS = FP.hex(opts.nvdecSt !== undefined ? opts.nvdecSt : 0x1f, 8);
    s.regs.OPT_NVJPG_DISABLE = FP.hex(opts.nvjpgDis !== undefined ? opts.nvjpgDis : 1, 8);
    s.regs.OPT_NVJPG_STATUS = FP.hex(opts.nvjpgSt !== undefined ? opts.nvjpgSt : 1, 8);
    s.regs.OPT_OFA_DISABLE = FP.hex(opts.ofaDis !== undefined ? opts.ofaDis : 1, 8);
    s.regs.OPT_OFA_STATUS = FP.hex(opts.ofaSt !== undefined ? opts.ofaSt : 1, 8);
    s.regs.OPT_NVLINK_DISABLE = FP.hex(opts.nvlinkDis !== undefined ? opts.nvlinkDis : 0x7, 8);
    s.regs.OPT_NVLINK_DEFECTIVE = FP.hex(opts.nvlinkDef !== undefined ? opts.nvlinkDef : 0x0, 8);
    s.regs.OPT_NVLINK_STATUS = FP.hex(opts.nvlinkSt !== undefined ? opts.nvlinkSt : 0x7, 8);
    s.row_read_watch = [
      'CRC_STATUS', 'DEBUGCTRL', 'DSOV', 'FBP_DEFECTIVE', 'FBP_DISABLE', 'FBP_R_820368', 'FBP_STATUS',
      'FBIO_DEFECTIVE', 'FBIO_DISABLE', 'FBPA_DEFECTIVE', 'GPC_DEFECTIVE', 'GPC_DISABLE', 'GPC_STATUS',
      'IFF_RECORD', 'OPT_DISABLE_GEN3_SPEED', 'OPT_PCIE_BOOT_GEN23_DIS', 'OPT_PCIE_BOOT_GEN3_DIS',
      'OPT_PCIE_MAGIC_BITS_D', 'PES_DEFECTIVE', 'PES_DISABLE', 'PMC_BOOT_0', 'ROP_L2_DEFECTIVE', 'ROP_L2_DISABLE'
    ].concat(ALL_EXT_REGS);
    return s;
  }

  function applyCoreGroups(s, grp) {
    const repG = FP.run(JSON.stringify(s), { groups: grp });
    if (!repG.plan) { throw new Error('core group fixture failed: ' + repG.refusals.join(' | ')); }
    const out = clone(s);
    repG.plan.records.forEach((r) => { out.rows[r.row] = FP.hex(r.word, 8); });
    out.rows_nonzero = out.rows.filter((x) => parseInt(x, 16) !== 0).length;
    if (grp.compute) {
      out.regs.GPC_DISABLE = FP.hex(repG.targets.gpc_disable, 8);
      out.regs.GPC_STATUS = FP.hex(repG.targets.gpc_disable, 8);
      out.regs.PES_DISABLE = FP.hex(repG.targets.pes_disable, 8);
      out.per_gpc.tpc_disable = [];
      for (let i = 0; i < 8; i++) { out.per_gpc.tpc_disable.push(FP.pyHex(repG.targets['tpc_gpc' + i + '_disable'])); }
      out.per_gpc.tpc_status = out.per_gpc.tpc_disable.slice();
      out.sm_status_now = repG.analysis.sm.ceiling.total;
    }
    if (grp.memory) {
      out.regs.FBP_DISABLE = FP.hex(repG.targets.fbp_disable, 8);
      out.regs.FBP_STATUS = FP.hex(repG.targets.fbp_disable, 8);
      out.regs.FBP_R_820368 = FP.hex(repG.targets.fbpa_disable, 8);
      out.regs.FBIO_DISABLE = FP.hex(repG.targets.fbio_disable, 8);
      out.regs.ROP_L2_DISABLE = FP.hex(repG.targets.rop_l2_disable, 8);
    }
    if (grp.pcie) {
      out.regs.OPT_DISABLE_GEN3_SPEED = '0x00000000';
      out.regs.OPT_PCIE_MAGIC_BITS_D = '0x14680000';
      out.regs.OPT_PCIE_BOOT_GEN23_DIS = '0x00000000';
      out.regs.OPT_PCIE_BOOT_GEN3_DIS = '0x00000000';
    }
    return out;
  }

  function applyCoreGreen(s) {
    return applyCoreGroups(s, { compute: true, memory: true, pcie: true });
  }

  function makePostGreenExtSnap(opts) {
    return applyCoreGreen(makeExtSnap(opts));
  }

  function appendRow(s, chain, block, data) {
    let last = 221;
    for (let r = 222; r <= 486; r++) { if (parseInt(s.rows[r], 16) !== 0) { last = r; } }
    s.rows[last + 1] = FP.hex(FP.encode(chain, block, data), 8);
    s.rows_nonzero = s.rows.filter((x) => parseInt(x, 16) !== 0).length;
    return last + 1;
  }

  /* Core-only export on a snapshot with the new MIG/Media regs (same FF rows) is byte-identical to the old snapshot */
  const newSnapSameRows = makeExtSnap({ withBlk9: false });
  const newCoreRep = FP.run(JSON.stringify(newSnapSameRows), {});
  check('core-only export on new snapshot is byte-identical to old snapshot',
    newCoreRep.planState === 'ok' && FP.exportPlan(newCoreRep) === oldCoreExport);

  /* parity-01 / gates-03 / mutants-08: core-only export unaffected by inconsistent/out-of-field extended registers */
  const badExtCoreSnap = makeExtSnap({
    withBlk9: false,
    sysDis: 0xbadf5040, sysSt: 0xbadf5040, sysDef: 0x1ff,
    nvdecDis: 0x0f, nvdecSt: 0x0f,
    nvlinkDis: 0x0, nvlinkSt: 0x0
  });
  const badExtCoreRep = FP.run(JSON.stringify(badExtCoreSnap), {});
  check('parity-01: core-only export on snapshot with inconsistent/out-of-field extended regs is byte-identical to b9a113d',
    badExtCoreRep.planState === 'ok' && FP.exportPlan(badExtCoreRep) === oldCoreExport, badExtCoreRep.refusals);

  /* Green-only refusal list returns early on pre-planning refusals (SM self-check) */
  const sGreenEarlyRef = clone(oldSnap);
  sGreenEarlyRef.sm_status_now = 999;
  sGreenEarlyRef.regs.FBP_DISABLE = '0x00000850';
  const repGreenEarlyRef = FP.run(JSON.stringify(sGreenEarlyRef), {});
  check('Green-only SM-count refusal stops before checkLive',
    repGreenEarlyRef.planState === 'refused' && repGreenEarlyRef.refusals.length === 1 &&
    hasMsg(repGreenEarlyRef.refusals, "snapshot's own SM counts") &&
    !hasMsg(repGreenEarlyRef.refusals, 'OPT_FBP_DISABLE'), repGreenEarlyRef.refusals);

  /* Single-pass Green + Extended/Red gate (updated Red line 7):
     (1) Full all-core + extended (and post-Green combined) SUCCEEDS in one single pass.
     (2) Partial core + extended (missing any pending Green core group) is STILL REFUSED.
     (3) Standalone extended on pre-Green or partial-Green (without selecting the pending core group) is STILL REFUSED. */
  const sPre = makeExtSnap();
  const sPost = makePostGreenExtSnap();
  [
    ['all-core+sys_pipe', { compute: true, memory: true, pcie: true, sys_pipe: true }, {}, null],
    ['all-core+nvdec', { compute: true, memory: true, pcie: true, nvdec: true }, { nvdec: 0 }, makeSweep({ nvdec_mask: 0 })],
    ['all-core+nvjpg_ofa', { compute: true, memory: true, pcie: true, nvjpg_ofa: true }, { nvjpg_ofa: 0 }, makeSweep({ nvjpg_ofa: 0 })],
    ['all-core+all-ext', { compute: true, memory: true, pcie: true, nvdec: true, nvjpg_ofa: true, sys_pipe: true }, { nvdec: 0, nvjpg_ofa: 0 }, makeSweep({ nvdec_mask: 0, nvjpg_ofa: 0 })]
  ].forEach(([label, grp, mko, ms]) => {
    const opts = { groups: grp };
    if (Object.keys(mko).length) { opts.media_keep_off = mko; }
    if (ms) { opts.media_sweep = ms; }
    const rPre = FP.run(JSON.stringify(sPre), opts);
    check('RL7 combined pre-Green ' + label + ' succeeds in 1 shot',
      rPre.planState === 'ok' && rPre.plan && rPre.plan.records.length > 0 && rPre.refusals.length === 0,
      rPre.refusals);
    const rPost = FP.run(JSON.stringify(sPost), opts);
    check('RL7 combined post-Green ' + label + ' succeeds (core already at target)',
      rPost.planState === 'ok' && rPost.plan && rPost.plan.records.length > 0 && rPost.refusals.length === 0,
      rPost.refusals);
  });

  [
    ['compute+sys_pipe', { compute: true, memory: false, pcie: false, sys_pipe: true }, {}, null, 'fbp_disable'],
    ['memory+nvdec', { compute: false, memory: true, pcie: false, nvdec: true }, { nvdec: 0 }, makeSweep({ nvdec_mask: 0 }), 'gpc_disable'],
    ['pcie+nvjpg_ofa', { compute: false, memory: false, pcie: true, nvjpg_ofa: true }, { nvjpg_ofa: 0 }, makeSweep({ nvjpg_ofa: 0 }), 'fbp_disable'],
    ['compute+memory+sys_pipe', { compute: true, memory: true, pcie: false, sys_pipe: true }, {}, null, 'disable_gen3_speed_bit9'],
    ['compute+pcie+nvdec', { compute: true, memory: false, pcie: true, nvdec: true }, { nvdec: 0 }, makeSweep({ nvdec_mask: 0 }), 'fbp_disable']
  ].forEach(([label, grp, mko, ms, missingField]) => {
    const opts = { groups: grp };
    if (Object.keys(mko).length) { opts.media_keep_off = mko; }
    if (ms) { opts.media_sweep = ms; }
    const rPre = FP.run(JSON.stringify(sPre), opts);
    expectRefused('RL7 partial combined pre-Green ' + label + ' (gate)', rPre, 'already at Green target');
    expectRefused('RL7 partial combined pre-Green ' + label + ' (missing field)', rPre, missingField);
    const rPost = FP.run(JSON.stringify(sPost), opts);
    check('RL7 partial combined post-Green ' + label + ' succeeds (Green already at target)',
      rPost.planState === 'ok' && rPost.refusals.length === 0, rPost.refusals);
  });

  expectRefused('RL7 pre-Green sys_pipe alone',
    FP.run(JSON.stringify(sPre), { groups: extGroups({ sys_pipe: true }) }),
    'already at Green target');
  expectRefused('RL7 pre-Green nvdec alone',
    FP.run(JSON.stringify(sPre), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'already at Green target');
  expectRefused('RL7 pre-Green nvjpg_ofa alone',
    FP.run(JSON.stringify(sPre), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 0 }, media_sweep: makeSweep({ nvjpg_ofa: 0 }) }),
    'already at Green target');

  /* Single-pass Green + Red gate: Red alone on pre-Green refused, partial core + Red refused, all-core + Red succeeds */
  expectRefused('RL7 pre-Green Red nvlink alone refused',
    FP.run(JSON.stringify(sPre), { groups: { compute: false, memory: false, pcie: false, nvlink: true }, allow_red_groups: ['nvlink'] }),
    'Red groups require');
  expectRefused('RL7 partial core + Red nvlink on pre-Green refused',
    FP.run(JSON.stringify(sPre), { groups: { compute: true, memory: true, pcie: false, nvlink: true }, allow_red_groups: ['nvlink'] }),
    'Red groups require disable_gen3_speed_bit9 already at Green target');
  const rFullRedPre = FP.run(JSON.stringify(sPre), {
    groups: { compute: true, memory: true, pcie: true, sys_pipe: true, nvdec: true, nvjpg_ofa: true, nvlink: true },
    allow_red_groups: ['nvlink'],
    media_keep_off: { nvdec: 0, nvjpg_ofa: 0 },
    media_sweep: makeSweep({ nvdec_mask: 0, nvjpg_ofa: 0 })
  });
  check('RL7 full 1-shot Green + Yellow + Red nvlink on pre-Green succeeds',
    rFullRedPre.planState === 'ok' && rFullRedPre.plan && rFullRedPre.refusals.length === 0 &&
    rFullRedPre.targets.sys_pipe_disable === 0 && rFullRedPre.targets.nvlink_disable === 0,
    rFullRedPre.refusals);
  const sPreA100 = makeExtSnap();
  let lastR = 222;
  for (let ri = 222; ri <= 486; ri++) { if (sPreA100.rows[ri] !== '0x00000000') { lastR = ri; } }
  sPreA100.rows[lastR + 1] = '0xdb6d1382';
  sPreA100.rows[lastR + 2] = '0x2db613c2';
  const r239 = FP.run(JSON.stringify(sPreA100), {
    groups: { compute: true, memory: true, pcie: true, speed_select: true, a100_devid: true },
    allow_red_groups: ['speed_select', 'a100_devid'],
    devid_target: 0x20b5
  });
  const rec239 = r239.plan && r239.plan.records.find((r) => r.chain === 2 && r.block === 39);
  check('block (2,39) lists only changed field disable_gen3_speed_bit9, not unchanged pcie_devidb',
    r239.planState === 'ok' && !!rec239 &&
    rec239.fields.indexOf('disable_gen3_speed_bit9') >= 0 && rec239.fields.indexOf('pcie_devidb') < 0,
    rec239 || r239.refusals);

  /* Partial Green fixtures isolating each core group alone: PCIe-pending, memory-pending, compute-pending (green-complete-02) */
  const sPciePending = applyCoreGroups(makeExtSnap(), { compute: true, memory: true, pcie: false });
  const sMemPending = applyCoreGroups(makeExtSnap(), { compute: true, memory: false, pcie: true });
  const sCompPending = applyCoreGroups(makeExtSnap(), { compute: false, memory: true, pcie: true });
  check('RL7 fixture sMemPending has only memory pending',
    FP.run(JSON.stringify(sMemPending), {}).plan.records.every((r) => r.placedIn === 'memory'));
  check('RL7 fixture sCompPending has only compute pending',
    FP.run(JSON.stringify(sCompPending), {}).plan.records.every((r) => r.placedIn === 'compute'));
  check('RL7 fixture sPciePending has only pcie pending',
    FP.run(JSON.stringify(sPciePending), {}).plan.records.every((r) => r.placedIn === 'pcie'));

  [
    ['pcie-pending', sPciePending, 'disable_gen3_speed_bit9', 'pcie'],
    ['memory-pending', sMemPending, 'fbp_disable', 'memory'],
    ['compute-pending', sCompPending, 'gpc_disable', 'compute']
  ].forEach(([kind, snapObj, expectedField, missingGroup]) => {
    [
      ['sys_pipe', { groups: extGroups({ sys_pipe: true }) }],
      ['nvdec', { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }],
      ['nvjpg_ofa', { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 0 }, media_sweep: makeSweep({ nvjpg_ofa: 0 }) }]
    ].forEach(([gname, runOpts]) => {
      const r = FP.run(JSON.stringify(snapObj), runOpts);
      expectRefused('RL7 ' + kind + ' ' + gname + ' (gate)', r, 'already at Green target');
      expectRefused('RL7 ' + kind + ' ' + gname + ' (field)', r, expectedField);
    });
    const rWithMissing = FP.run(JSON.stringify(snapObj), { groups: Object.assign(extGroups({ sys_pipe: true }), { [missingGroup]: true }) });
    check('RL7 ' + kind + ' + ' + missingGroup + ' + sys_pipe succeeds',
      rWithMissing.planState === 'ok' && rWithMissing.refusals.length === 0, rWithMissing.refusals);
  });

  /* Post-Green snapshot: SYS_PIPE alone on vfi_snap */
  const repSp = FP.run(JSON.stringify(sPost), { groups: extGroups({ sys_pipe: true }) });
  check('sys_pipe alone post-Green plans 1 record on block 23 preserving nvlink and bit371',
    repSp.planState === 'ok' && repSp.plan.records.length === 1 &&
    repSp.plan.records[0].chain === 1 && repSp.plan.records[0].block === 23 &&
    repSp.plan.records[0].newValue === 0x000f, repSp.refusals);
  const expSp = repSp.plan ? JSON.parse(FP.exportPlan(repSp)) : null;
  check('sys_pipe export sets allow_extended_groups=["sys_pipe"] and omits media_keep_off and media_sweep',
    !!expSp && eq(expSp.allow_extended_groups, ['sys_pipe']) && !('media_keep_off' in expSp) && !('media_sweep' in expSp));
  check('sys_pipe exportPlan omits media_sweep even if opts passed',
    !('media_sweep' in JSON.parse(FP.exportPlan(repSp, { media_sweep: makeSweep({ nvdec_mask: 0 }) }))));

  /* SYS_PIPE with defective pipe 1 keeps bit 1 set */
  const sSpDef = makePostGreenExtSnap({ sysDef: 0x02 });
  const repSpDef = FP.run(JSON.stringify(sSpDef), { groups: extGroups({ sys_pipe: true }) });
  check('sys_pipe targets OPT_SYS_PIPE_DEFECTIVE (0x02)',
    repSpDef.planState === 'ok' && repSpDef.targets.sys_pipe_disable === 0x02 &&
    repSpDef.plan.records[0].newValue === 0x002f, repSpDef.refusals);

  /* hw-risk-3: SYS_PIPE targets OPT_SYS_PIPE_DEFECTIVE directly without ORing dead GPC 0 (both 1-shot combined and post-Green standalone ok) */
  const sDeadGpcPre = makeExtSnap({ sysDef: 0x80 });
  sDeadGpcPre.regs.GPC_DEFECTIVE = '0x00000001';
  sDeadGpcPre.regs.GPC_DISABLE = '0x00000013';
  sDeadGpcPre.regs.GPC_STATUS = '0x00000013';
  sDeadGpcPre.regs.PES_DEFECTIVE = '0x00000007';
  sDeadGpcPre.per_gpc.tpc_defective[0] = '0xff';
  sDeadGpcPre.sm_ceiling_nondefective = 110;
  sDeadGpcPre.sm_status_now = 70;
  const repDeadComb = FP.run(JSON.stringify(sDeadGpcPre), { groups: { compute: true, memory: true, pcie: true, sys_pipe: true } });
  check('hw-risk-3: combined all-core + sys_pipe on dead-GPC card succeeds and targets 0x80 not 0x81',
    repDeadComb.planState === 'ok' && repDeadComb.targets.sys_pipe_disable === 0x80 &&
    repDeadComb.plan.records.some((r) => r.chain === 1 && r.block === 23 && r.newValue === 0x080f),
    repDeadComb.refusals);
  const sDeadGpcPost = applyCoreGreen(sDeadGpcPre);
  const repDeadPost = FP.run(JSON.stringify(sDeadGpcPost), {
    groups: extGroups({ sys_pipe: true })
  });
  check('hw-risk-3: post-Green sys_pipe with dead GPC 0 and SYS_PIPE_DEFECTIVE=0x80 targets 0x80 not 0x81 (block 23 0x080f)',
    repDeadPost.planState === 'ok' && repDeadPost.targets.sys_pipe_disable === 0x80 &&
    repDeadPost.plan.records.length === 1 && repDeadPost.plan.records[0].newValue === 0x080f, repDeadPost.refusals);

  /* green-complete-05: simulatePlan catches forged sys_pipe record disabling primary SYS_PIPE 0 (bit 0) when not defective */
  {
    const deadRows = new Map();
    sDeadGpcPost.rows.forEach((v, r) => { deadRows.set(r, parseInt(v, 16)); });
    const nextRow = repDeadPost.plan.records[0].row;
    const forgedRec = [{
      row: nextRow, chain: 1, block: 23,
      oldValue: 0x0fef, newValue: 0x081f,
      word: FP.encode(1, 23, 0x081f)
    }];
    const simBad = FP.simulatePlan(deadRows, forgedRec, { sys_pipe_disable: 0x81 }, ['sys_pipe_disable'], false, 0x80);
    check('green-complete-05: simulatePlan refuses sys_pipe record that disables primary SYS_PIPE 0 when not defective',
      !simBad.ok && hasMsg(simBad.errors, 'disables primary SYS_PIPE 0'), simBad.errors);
    const simBad2 = FP.simulatePlan(deadRows, forgedRec, { sys_pipe_disable: 0x80 }, ['sys_pipe_disable']);
    check('green-complete-05b: simulatePlan refuses forged 0x81 record against target 0x80',
      !simBad2.ok && hasMsg(simBad2.errors, 'disables primary SYS_PIPE 0'), simBad2.errors);
  }

  /* Recovery 0x81 -> 0x80 single-row plan on GPC 0-defective die */
  {
    const sRecov = clone(sDeadGpcPost);
    sRecov.regs.OPT_SYS_PIPE_DISABLE = '0x00000081';
    sRecov.regs.OPT_SYS_PIPE_DEFECTIVE = '0x00000080';
    sRecov.regs.OPT_SYS_PIPE_STATUS = '0x00000081';
    appendRow(sRecov, 1, 23, 0x081f);
    const repRecov = FP.run(JSON.stringify(sRecov), { groups: extGroups({ sys_pipe: true }) });
    check('sys_pipe recovery 0x81 -> 0x80 plans single block 23 row (0x081f -> 0x080f)',
      repRecov.planState === 'ok' && repRecov.targets.sys_pipe_disable === 0x80 &&
      repRecov.plan.records.length === 1 && repRecov.plan.records[0].chain === 1 &&
      repRecov.plan.records[0].block === 23 && repRecov.plan.records[0].oldValue === 0x081f &&
      repRecov.plan.records[0].newValue === 0x080f, repRecov.refusals);
  }

  /* NVDEC alone post-Green with explicit media_keep_off + media_sweep (0 and non-zero mask) + warning */
  const repNv = FP.run(JSON.stringify(sPost), {
    groups: extGroups({ nvdec: true }),
    media_keep_off: { nvdec: 0 },
    media_sweep: makeSweep({ nvdec_mask: 0 })
  });
  check('nvdec alone post-Green with media_keep_off=0 plans 1 record on block 8 (0x0006)',
    repNv.planState === 'ok' && repNv.plan.records.length === 1 &&
    repNv.plan.records[0].chain === 1 && repNv.plan.records[0].block === 8 &&
    repNv.plan.records[0].newValue === 0x0006, repNv.refusals);
  check('nvdec all-disabled (0x1f) emits functional-sweep warning',
    hasMsg(repNv.warnings, 'volatile functional sweep') && hasMsg(repNv.warnings, '0x1f'), repNv.warnings);
  const expNv = repNv.plan ? JSON.parse(FP.exportPlan(repNv)) : null;
  check('nvdec export sets allow_extended_groups, media_keep_off and sorted media_sweep (log mode)',
    !!expNv && eq(expNv.allow_extended_groups, ['nvdec']) && eq(expNv.media_keep_off, { nvdec: 0 }) &&
    !!expNv.media_sweep && eq(Object.keys(expNv.media_sweep), ['die_id', 'log_sha256', 'mode', 'nvdec_mask', 'sha256', 'snapshot_sha256', 'tool', 'utc']) &&
    eq(expNv.media_sweep, {
      die_id: SNAP_DIE_ID, log_sha256: SWEEP_LOG_SHA, mode: 'log', nvdec_mask: 0,
      sha256: SWEEP_SHA, snapshot_sha256: SWEEP_SNAP_SHA, tool: SWEEP_TOOL, utc: SWEEP_UTC
    }));

  const sPostLeap = clone(sPost);
  sPostLeap.utc = '2024-02-29T00:00:00+00:00';
  const repNvKeep1 = FP.run(JSON.stringify(sPostLeap), {
    groups: extGroups({ nvdec: true }),
    mediaKeepOff: { nvdec: 0x02 },
    mediaSweep: makeAttestSweep({ nvdec_mask: 0x02 }, { utc: '2024-02-29T23:59:59Z' })
  });
  const expNvKeep1 = repNvKeep1.plan ? JSON.parse(FP.exportPlan(repNvKeep1)) : null;
  check('nvdec with mediaKeepOff/mediaSweep (owner_attestation + leap-day UTC) keeps NVDEC1 off (block 8 0x1006)',
    repNvKeep1.planState === 'ok' && repNvKeep1.targets.nvdec_disable === 2 &&
    repNvKeep1.plan.records.length === 1 && repNvKeep1.plan.records[0].newValue === 0x1006 &&
    !!expNvKeep1 && eq(expNvKeep1.media_keep_off, { nvdec: 2 }) &&
    !!expNvKeep1.media_sweep && eq(Object.keys(expNvKeep1.media_sweep), ['attested_card', 'die_id', 'mode', 'nvdec_mask', 'sha256', 'snapshot_sha256', 'tool', 'utc']) &&
    expNvKeep1.media_sweep.attested_card === 'card-test-01' &&
    !('log_sha256' in expNvKeep1.media_sweep) &&
    expNvKeep1.media_sweep.nvdec_mask === 2, repNvKeep1.refusals);

  /* NVJPG / OFA alone post-Green, swapped pair, and combined with sys_pipe */
  const repJo = FP.run(JSON.stringify(sPost), {
    groups: extGroups({ nvjpg_ofa: true }),
    media_keep_off: { nvjpg_ofa: 0 },
    media_sweep: makeSweep({ nvjpg_ofa: 0 })
  });
  check('nvjpg_ofa alone post-Green plans block 9 (0x0000) and block 23 (0x0fe7)',
    repJo.planState === 'ok' && repJo.plan.records.length === 2 &&
    repJo.plan.records[0].block === 9 && repJo.plan.records[0].newValue === 0x0000 &&
    repJo.plan.records[1].block === 23 && repJo.plan.records[1].newValue === 0x0fe7, repJo.refusals);
  const expJo = repJo.plan ? JSON.parse(FP.exportPlan(repJo)) : null;
  check('nvjpg_ofa DISABLE==1 emits functional-sweep warning and exports media_keep_off + sorted media_sweep with die_id',
    hasMsg(repJo.warnings, 'volatile functional sweep') && !!expJo &&
    eq(expJo.media_keep_off, { nvjpg_ofa: 0 }) &&
    eq(Object.keys(expJo.media_sweep), ['die_id', 'log_sha256', 'mode', 'nvjpg_ofa', 'sha256', 'snapshot_sha256', 'tool', 'utc']) &&
    eq(expJo.media_sweep, {
      die_id: SNAP_DIE_ID, log_sha256: SWEEP_LOG_SHA, mode: 'log', nvjpg_ofa: 0,
      sha256: SWEEP_SHA, snapshot_sha256: SWEEP_SNAP_SHA, tool: SWEEP_TOOL, utc: SWEEP_UTC
    }), repJo.warnings);

  const sSwap = makePostGreenExtSnap({ withBlk9: false, nvjpgDis: 1, nvjpgSt: 1, ofaDis: 0, ofaSt: 0 });
  const repSwap = FP.run(JSON.stringify(sSwap), {
    groups: extGroups({ nvjpg_ofa: true }),
    media_keep_off: { nvjpg_ofa: 0 },
    media_sweep: makeSweep({ nvjpg_ofa: 0 })
  });
  check('nvjpg_ofa accepts swapped pair [0,1] == [1,0] and clears only block 23 bit 3',
    repSwap.planState === 'ok' && repSwap.plan.records.length === 1 &&
    repSwap.plan.records[0].block === 23 && repSwap.plan.records[0].newValue === 0x0fe7, repSwap.refusals);

  const repJoSp = FP.run(JSON.stringify(sPost), {
    groups: extGroups({ nvjpg_ofa: true, sys_pipe: true }),
    media_keep_off: { nvjpg_ofa: 0 },
    media_sweep: makeSweep({ nvjpg_ofa: 0 })
  });
  const b23s = repJoSp.plan ? repJoSp.plan.records.filter((r) => r.chain === 1 && r.block === 23) : [];
  const expJoSp = repJoSp.plan ? JSON.parse(FP.exportPlan(repJoSp)) : null;
  check('nvjpg_ofa + sys_pipe writes block 23 once in nvjpg_ofa, never repeated in sys_pipe',
    repJoSp.planState === 'ok' && b23s.length === 1 && b23s[0].placedIn === 'nvjpg_ofa' &&
    b23s[0].newValue === 0x0007 && repJoSp.plan.records.every((r) => r.placedIn !== 'sys_pipe'), repJoSp.refusals);
  check('nvjpg_ofa + sys_pipe sets sorted allow_extended_groups, media_keep_off and media_sweep',
    !!expJoSp &&
    eq(expJoSp.allow_extended_groups, ['nvjpg_ofa', 'sys_pipe']) &&
    eq(expJoSp.media_keep_off, { nvjpg_ofa: 0 }) &&
    eq(Object.keys(expJoSp.media_sweep), ['die_id', 'log_sha256', 'mode', 'nvjpg_ofa', 'sha256', 'snapshot_sha256', 'tool', 'utc']));

  /* All 3 extended groups together on a post-Green snapshot */
  const repAllExt = FP.run(JSON.stringify(sPost), {
    groups: extGroups({ nvdec: true, nvjpg_ofa: true, sys_pipe: true }),
    media_keep_off: { nvdec: 0, nvjpg_ofa: 0 },
    media_sweep: makeSweep({ nvdec_mask: 0, nvjpg_ofa: 0 })
  });
  const expAllExt = repAllExt.plan ? JSON.parse(FP.exportPlan(repAllExt)) : null;
  check('all 3 extended groups post-Green plan and simulate cleanly with sorted media_sweep',
    repAllExt.planState === 'ok' && repAllExt.simulation && repAllExt.simulation.ok &&
    !!expAllExt && eq(expAllExt.allow_extended_groups, ['nvdec', 'nvjpg_ofa', 'sys_pipe']) &&
    !!expAllExt.media_keep_off && eq(Object.keys(expAllExt.media_keep_off), ['nvdec', 'nvjpg_ofa']) &&
    eq(expAllExt.media_keep_off, { nvdec: 0, nvjpg_ofa: 0 }) &&
    !!expAllExt.media_sweep && eq(Object.keys(expAllExt.media_sweep), ['die_id', 'log_sha256', 'mode', 'nvdec_mask', 'nvjpg_ofa', 'sha256', 'snapshot_sha256', 'tool', 'utc']) &&
    eq(expAllExt.media_sweep, {
      die_id: SNAP_DIE_ID, log_sha256: SWEEP_LOG_SHA, mode: 'log', nvdec_mask: 0, nvjpg_ofa: 0,
      sha256: SWEEP_SHA, snapshot_sha256: SWEEP_SNAP_SHA, tool: SWEEP_TOOL, utc: SWEEP_UTC
    }), repAllExt.refusals);

  /* Post-burn cold no-op AND media re-disable (hw-risk-2) */
  const sAfter = clone(sPost);
  if (repAllExt.plan) { repAllExt.plan.records.forEach((r) => { sAfter.rows[r.row] = FP.hex(r.word, 8); }); }
  sAfter.regs.OPT_SYS_PIPE_DISABLE = '0x00000000'; sAfter.regs.OPT_SYS_PIPE_STATUS = '0x00000000';
  sAfter.regs.OPT_NVDEC_DISABLE = '0x00000000'; sAfter.regs.OPT_NVDEC_STATUS = '0x00000000';
  sAfter.regs.OPT_NVJPG_DISABLE = '0x00000000'; sAfter.regs.OPT_NVJPG_STATUS = '0x00000000';
  sAfter.regs.OPT_OFA_DISABLE = '0x00000000'; sAfter.regs.OPT_OFA_STATUS = '0x00000000';
  const repNoop = FP.run(JSON.stringify(sAfter), {
    groups: extGroups({ nvdec: true, nvjpg_ofa: true, sys_pipe: true }),
    media_keep_off: { nvdec: 0, nvjpg_ofa: 0 },
    media_sweep: makeSweep({ nvdec_mask: 0, nvjpg_ofa: 0 })
  });
  check('post-burn cold snapshot with all extended groups is noop', repNoop.ok && repNoop.planState === 'noop', repNoop.refusals);

  /* Re-disable NVDEC1 (0x00 -> 0x02) keeping bits 0..10 (FBPA=0x6, GPC=0) */
  const repRedisNv = FP.run(JSON.stringify(sAfter), {
    groups: extGroups({ nvdec: true }),
    media_keep_off: { nvdec: 2 },
    media_sweep: makeSweep({ nvdec_mask: 2 })
  });
  check('hw-risk-2: re-disable NVDEC1 (0 -> 2) plans 1 block-8 record 0x1006',
    repRedisNv.planState === 'ok' && repRedisNv.plan.records.length === 1 &&
    repRedisNv.plan.records[0].chain === 1 && repRedisNv.plan.records[0].block === 8 &&
    repRedisNv.plan.records[0].oldValue === 0x0006 && repRedisNv.plan.records[0].newValue === 0x1006 &&
    eq(JSON.parse(FP.exportPlan(repRedisNv)).media_keep_off, { nvdec: 2 }), repRedisNv.refusals);

  /* Re-disable NVJPG/OFA (0 -> 1) keeping bits 146 & 371 together and NVLink/SYS_PIPE untouched */
  const repRedisJo = FP.run(JSON.stringify(sAfter), {
    groups: extGroups({ nvjpg_ofa: true }),
    media_keep_off: { nvjpg_ofa: 1 },
    media_sweep: makeSweep({ nvjpg_ofa: 1 })
  });
  check('hw-risk-2: re-disable NVJPG/OFA (0 -> 1) plans block 9 (0x0004) and block 23 (0x000f)',
    repRedisJo.planState === 'ok' && repRedisJo.plan.records.length === 2 &&
    repRedisJo.plan.records[0].block === 9 && repRedisJo.plan.records[0].newValue === 0x0004 &&
    repRedisJo.plan.records[1].block === 23 && repRedisJo.plan.records[1].newValue === 0x000f &&
    eq(JSON.parse(FP.exportPlan(repRedisJo)).media_keep_off, { nvjpg_ofa: 1 }), repRedisJo.refusals);

  /* Clearing a non-stock prior NVDEC mask (0x02 -> 0x00) succeeds when media_keep_off.nvdec === 0 */
  const sPriorMask = clone(sAfter);
  appendRow(sPriorMask, 1, 8, 0x1006);
  sPriorMask.regs.OPT_NVDEC_DISABLE = '0x00000002';
  sPriorMask.regs.OPT_NVDEC_STATUS = '0x00000002';
  const repClearPrior = FP.run(JSON.stringify(sPriorMask), {
    groups: extGroups({ nvdec: true }),
    media_keep_off: { nvdec: 0 },
    media_sweep: makeSweep({ nvdec_mask: 0 })
  });
  check('clearing prior NVDEC mask (0x02 -> 0x00) plans block 8 0x1006 -> 0x0006',
    repClearPrior.planState === 'ok' && repClearPrior.plan.records.length === 1 &&
    repClearPrior.plan.records[0].oldValue === 0x1006 && repClearPrior.plan.records[0].newValue === 0x0006, repClearPrior.refusals);

  /* Extended group refusals: media_keep_off required & validated */
  expectRefused('M01 nvdec missing media_keep_off',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_keep_off.nvdec');
  expectRefused('M02 nvdec invalid media_keep_off (32)',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 32 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_keep_off.nvdec');
  expectRefused('M03 nvdec invalid media_keep_off (-1)',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: -1 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_keep_off.nvdec');
  expectRefused('M04 nvdec non-int media_keep_off (string)',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: '0' }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_keep_off.nvdec');
  expectRefused('M05 nvdec boolean media_keep_off',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: false }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_keep_off.nvdec');
  expectRefused('M06 nvjpg_ofa missing media_keep_off',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_sweep: makeSweep({ nvjpg_ofa: 0 }) }),
    'media_keep_off.nvjpg_ofa');
  expectRefused('M07 nvjpg_ofa invalid media_keep_off (2)',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 2 }, media_sweep: makeSweep({ nvjpg_ofa: 0 }) }),
    'media_keep_off.nvjpg_ofa');
  expectRefused('M08 nvjpg_ofa boolean media_keep_off',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: true }, media_sweep: makeSweep({ nvjpg_ofa: 0 }) }),
    'media_keep_off.nvjpg_ofa');
  expectRefused('M09 stray media_keep_off on core-only',
    FP.run(JSON.stringify(sPre), { groups: { compute: true, memory: true, pcie: true }, media_keep_off: { nvdec: 0 } }),
    'media_keep_off');
  expectRefused('M10 stray media_keep_off key for unselected group',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0, nvjpg_ofa: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'unknown or unselected key');

  /* media_sweep required, validated, die-bound, matched, and no stray keys */
  {
    const rMs01 = FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 } });
    expectRefused('MS01 nvdec missing media_sweep', rMs01, 'media_sweep');
    expectRefused('MS01 nvdec missing media_sweep names media_sweep.py', rMs01, 'tools/burn/media_sweep.py');
    const rMs02 = FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 0 } });
    expectRefused('MS02 nvjpg_ofa missing media_sweep', rMs02, 'media_sweep');
    expectRefused('MS02 nvjpg_ofa missing media_sweep names media_sweep.py', rMs02, 'tools/burn/media_sweep.py');
  }
  [null, [], 'bad', 123].forEach((badMs, idx) => {
    expectRefused('MS03 malformed media_sweep #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: badMs }),
      'media_sweep');
  });
  [undefined, '', 'a'.repeat(63), 'a'.repeat(65), SWEEP_SHA_UP, 'g'.repeat(64), 123].forEach((badSha, idx) => {
    expectRefused('MS04 bad media_sweep.sha256 #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { sha256: badSha }) }),
      'media_sweep.sha256');
  });
  [undefined, '', '   ', 123, 'banana', '2026-02-30T00:00:00Z', '2026-02-29T00:00:00Z', '2026-01-02T00:00:00+00:00', '2026-01-02T00:00:00.000Z', ' 2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z\n'].forEach((badUtc, idx) => {
    expectRefused('MS05 bad media_sweep.utc #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: badUtc }) }),
      'must be a valid ISO-8601 UTC timestamp');
  });
  {
    const futureUtc = new Date(Date.now() + 600 * 1000).toISOString().slice(0, 19) + 'Z';
    expectRefused('MS05b future media_sweep.utc (> +300s)',
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: futureUtc }) }),
      'in the future');
    const fixedNowMs = Date.parse('2026-06-01T12:00:00Z');
    const repWithinSkew = FP.run(JSON.stringify(sPost), {
      groups: extGroups({ nvdec: true }),
      media_keep_off: { nvdec: 0 },
      media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2026-06-01T12:05:00Z' }),
      nowUtcMs: fixedNowMs
    });
    check('MS05c media_sweep.utc exactly +300s ahead is accepted', repWithinSkew.planState === 'ok', repWithinSkew.refusals);
    expectRefused('MS05c media_sweep.utc +301s ahead is refused',
      FP.run(JSON.stringify(sPost), {
        groups: extGroups({ nvdec: true }),
        media_keep_off: { nvdec: 0 },
        media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2026-06-01T12:05:01Z' }),
        nowUtcMs: fixedNowMs
      }),
      'in the future');
    expectRefused('MS05d media_sweep.utc earlier than snapshot utc is refused',
      FP.run(JSON.stringify(sPost), {
        groups: extGroups({ nvdec: true }),
        media_keep_off: { nvdec: 0 },
        media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2025-12-31T23:59:59Z' })
      }),
      'earlier than the snapshot');
    const repEqSnap = FP.run(JSON.stringify(sPost), {
      groups: extGroups({ nvdec: true }),
      media_keep_off: { nvdec: 0 },
      media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2026-01-01T00:00:00Z' })
    });
    check('MS05e media_sweep.utc equal to snapshot utc is accepted', repEqSnap.planState === 'ok', repEqSnap.refusals);
    const sPostTz = clone(sPost);
    delete sPostTz.utc;
    sPostTz.timestamp = '2026-01-01T06:00:00+06:00';
    expectRefused('MS05f snapshot timestamp with +06:00 offset refuses sweep 1s earlier',
      FP.run(JSON.stringify(sPostTz), {
        groups: extGroups({ nvdec: true }),
        media_keep_off: { nvdec: 0 },
        media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2025-12-31T23:59:59Z' })
      }),
      'earlier than the snapshot');
    const repTzOk = FP.run(JSON.stringify(sPostTz), {
      groups: extGroups({ nvdec: true }),
      media_keep_off: { nvdec: 0 },
      media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2026-01-01T00:00:00Z' })
    });
    check('MS05f snapshot timestamp with +06:00 offset accepts exact UTC match', repTzOk.planState === 'ok', repTzOk.refusals);
    const repPostBurnBypass = FP.run(JSON.stringify(sPost), {
      groups: extGroups({ nvdec: true }),
      media_keep_off: { nvdec: 0 },
      media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: '2025-12-31T23:59:59Z' }),
      allow_postburn_snap_sha: true
    });
    check('MS05g allow_postburn_snap_sha skips pre-snapshot lower bound', repPostBurnBypass.planState === 'ok', repPostBurnBypass.refusals);
    expectRefused('MS05g allow_postburn_snap_sha still refuses future sweep utc',
      FP.run(JSON.stringify(sPost), {
        groups: extGroups({ nvdec: true }),
        media_keep_off: { nvdec: 0 },
        media_sweep: makeSweep({ nvdec_mask: 0 }, { utc: futureUtc }),
        allow_postburn_snap_sha: true
      }),
      'in the future');
  }
  [undefined, -1, 32, '0', false].forEach((badMask, idx) => {
    expectRefused('MS06 bad media_sweep.nvdec_mask #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: badMask }) }),
      'media_sweep.nvdec_mask');
  });
  expectRefused('MS07 nvdec_mask != media_keep_off.nvdec',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 2 }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_sweep.nvdec_mask');
  [undefined, -1, 2, '0', true].forEach((badJo, idx) => {
    expectRefused('MS08 bad media_sweep.nvjpg_ofa #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 0 }, media_sweep: makeSweep({ nvjpg_ofa: badJo }) }),
      'media_sweep.nvjpg_ofa');
  });
  expectRefused('MS09 nvjpg_ofa != media_keep_off.nvjpg_ofa',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 0 }, media_sweep: makeSweep({ nvjpg_ofa: 1 }) }),
    'media_sweep.nvjpg_ofa');
  expectRefused('MS10a stray nvjpg_ofa key in media_sweep on nvdec-only',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0, nvjpg_ofa: 0 }) }),
    'media_sweep has unknown or unselected key');
  expectRefused('MS10b stray nvdec_mask key in media_sweep on nvjpg_ofa-only',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvjpg_ofa: true }), media_keep_off: { nvjpg_ofa: 0 }, media_sweep: makeSweep({ nvdec_mask: 0, nvjpg_ofa: 0 }) }),
    'media_sweep has unknown or unselected key');
  expectRefused('MS10c stray unknown key in media_sweep',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { extra: 1 }) }),
    'media_sweep has unknown or unselected key');
  expectRefused('MS11a stray media_sweep on core-only',
    FP.run(JSON.stringify(sPre), { groups: { compute: true, memory: true, pcie: true }, media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_sweep is set without nvdec or nvjpg_ofa selected');
  expectRefused('MS11b stray media_sweep on sys_pipe-only',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ sys_pipe: true }), media_sweep: makeSweep({ nvdec_mask: 0 }) }),
    'media_sweep is set without nvdec or nvjpg_ofa selected');
  {
    const msNoDie = makeSweep({ nvdec_mask: 0 });
    delete msNoDie.die_id;
    const rNoDie = FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: msNoDie });
    expectRefused('MS12 missing media_sweep.die_id', rNoDie, 'media_sweep.die_id must be a 64-character lowercase hex');
    expectRefused('MS12 missing media_sweep.die_id names media_sweep.py', rNoDie, 'tools/burn/media_sweep.py');
  }
  [undefined, '', 'a'.repeat(63), 'a'.repeat(65), SNAP_DIE_ID.toUpperCase(), 'A'.repeat(64), 'g'.repeat(64), '0'.repeat(64), 'ffffffff' + '1'.repeat(56), 123].forEach((badDie, idx) => {
    const rBadDie = FP.run(JSON.stringify(sPost), {
      groups: extGroups({ nvdec: true }),
      media_keep_off: { nvdec: 0 },
      media_sweep: makeSweep({ nvdec_mask: 0 }, { die_id: badDie })
    });
    expectRefused('MS13 bad media_sweep.die_id #' + idx, rBadDie, 'media_sweep.die_id must be a 64-character lowercase hex');
    expectRefused('MS13 bad media_sweep.die_id names media_sweep.py #' + idx, rBadDie, 'tools/burn/media_sweep.py');
  });
  {
    const rWrongNv = FP.run(JSON.stringify(sPost), {
      groups: extGroups({ nvdec: true }),
      media_keep_off: { nvdec: 0 },
      media_sweep: makeSweep({ nvdec_mask: 0 }, { die_id: OTHER_DIE_ID })
    });
    expectRefused('MS14a wrong-card die_id on nvdec', rWrongNv, 'media_sweep.die_id does not match');
    expectRefused('MS14a wrong-card die_id names media_sweep.py', rWrongNv, 'tools/burn/media_sweep.py');
    const rWrongJo = FP.run(JSON.stringify(sPost), {
      groups: extGroups({ nvjpg_ofa: true }),
      media_keep_off: { nvjpg_ofa: 0 },
      media_sweep: makeSweep({ nvjpg_ofa: 0 }, { die_id: OTHER_DIE_ID })
    });
    expectRefused('MS14b wrong-card die_id on nvjpg_ofa', rWrongJo, 'media_sweep.die_id does not match');
    /* Boundary rows 8 and 15 both contribute to die_id */
    [8, 15].forEach((rowIdx) => {
      const sFlipped = clone(sPost);
      sFlipped.rows[rowIdx] = FP.hex((parseInt(sFlipped.rows[rowIdx], 16) ^ 1) >>> 0, 8);
      const rFlip = FP.run(JSON.stringify(sFlipped), {
        groups: extGroups({ nvdec: true }),
        media_keep_off: { nvdec: 0 },
        media_sweep: makeSweep({ nvdec_mask: 0 })
      });
      expectRefused('MS14c die_id mismatch when fuse row ' + rowIdx + ' differs', rFlip, 'media_sweep.die_id does not match');
    });
  }
  [undefined, '', 'b'.repeat(63), 'b'.repeat(65), 'B'.repeat(64), 'g'.repeat(64), 123].forEach((badSnapSha, idx) => {
    expectRefused('MS15 bad media_sweep.snapshot_sha256 #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { snapshot_sha256: badSnapSha }) }),
      'media_sweep.snapshot_sha256');
  });
  [undefined, '', '   ', 'a\nb', 'a\rb', 'a\x00b', 'a\x7fb', 123].forEach((badTool, idx) => {
    expectRefused('MS16 bad media_sweep.tool #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { tool: badTool }) }),
      'media_sweep.tool');
  });
  [undefined, '', 'manual', 'waiver', 123].forEach((badMode, idx) => {
    expectRefused('MS17 bad media_sweep.mode #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { mode: badMode }) }),
      'media_sweep.mode');
  });
  [undefined, '', 'c'.repeat(63), 'c'.repeat(65), 'C'.repeat(64), 'g'.repeat(64), 123].forEach((badLogSha, idx) => {
    expectRefused('MS18a mode=log bad log_sha256 #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { log_sha256: badLogSha }) }),
      'media_sweep.log_sha256');
  });
  expectRefused('MS18b mode=log forbids attested_card',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeSweep({ nvdec_mask: 0 }, { attested_card: 'card-test-01' }) }),
    'attested_card');
  [undefined, '', '   ', ' card-test-01', 'card-test-01 ', 'card\n1', 'card\r1', 'card\x001', 123].forEach((badAttest, idx) => {
    expectRefused('MS19a mode=owner_attestation bad attested_card #' + idx,
      FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeAttestSweep({ nvdec_mask: 0 }, { attested_card: badAttest }) }),
      'media_sweep.attested_card');
  });
  expectRefused('MS19b mode=owner_attestation forbids log_sha256',
    FP.run(JSON.stringify(sPost), { groups: extGroups({ nvdec: true }), media_keep_off: { nvdec: 0 }, media_sweep: makeAttestSweep({ nvdec_mask: 0 }, { log_sha256: SWEEP_LOG_SHA }) }),
    'log_sha256');

  function extOptsFor(grp) {
    const o = { groups: extGroups(grp) };
    const mko = {};
    const sw = {};
    if (grp.nvdec) { mko.nvdec = 0; sw.nvdec_mask = 0; }
    if (grp.nvjpg_ofa) { mko.nvjpg_ofa = 0; sw.nvjpg_ofa = 0; }
    if (Object.keys(mko).length) {
      o.media_keep_off = mko;
      o.media_sweep = makeSweep(sw);
    }
    return o;
  }

  /* Extended group refusals: missing regs, row_read_watch, out-of-field, consistency, NVLink */
  expectRefused('E01 old vfi_snap with sys_pipe', FP.run(JSON.stringify(oldSnap), extOptsFor({ sys_pipe: true })), 'OPT_SYS_PIPE_DISABLE');
  expectRefused('E02 old vfi_snap with nvdec', FP.run(JSON.stringify(oldSnap), extOptsFor({ nvdec: true })), 'OPT_NVDEC_DISABLE');
  expectRefused('E03 old vfi_snap with nvjpg_ofa', FP.run(JSON.stringify(oldSnap), extOptsFor({ nvjpg_ofa: true })), 'OPT_NVJPG_DISABLE');
  expectRefused('E04 ffcalc dump with nvdec', FP.run(JSON.stringify(c.dump), extOptsFor({ nvdec: true })), 'OPT_NVDEC_DISABLE');
  expectRefused('E05 ffcalc dump with nvjpg_ofa', FP.run(JSON.stringify(c.dump), extOptsFor({ nvjpg_ofa: true })), 'OPT_NVJPG_DISABLE');

  const sNoWatch = makePostGreenExtSnap(); delete sNoWatch.row_read_watch;
  expectRefused('E06 sys_pipe missing row_read_watch', FP.run(JSON.stringify(sNoWatch), extOptsFor({ sys_pipe: true })), 'row_read_watch');
  expectRefused('E07 nvdec missing row_read_watch', FP.run(JSON.stringify(sNoWatch), extOptsFor({ nvdec: true })), 'row_read_watch');
  expectRefused('E08 nvjpg_ofa missing row_read_watch', FP.run(JSON.stringify(sNoWatch), extOptsFor({ nvjpg_ofa: true })), 'row_read_watch');

  /* mutants-03: dropping ANY of the 12 extended/NVLink registers from regs OR row_read_watch is refused naming it */
  ALL_EXT_REGS.forEach((regName) => {
    const grp = regName.indexOf('SYS_PIPE') >= 0 ? { sys_pipe: true }
      : regName.indexOf('NVDEC') >= 0 ? { nvdec: true }
        : regName.indexOf('NVLINK') >= 0 ? { sys_pipe: true }
          : { nvjpg_ofa: true };
    const sDropW = makePostGreenExtSnap();
    sDropW.row_read_watch = sDropW.row_read_watch.filter((x) => x !== regName);
    expectRefused('E09w unwatched ' + regName, FP.run(JSON.stringify(sDropW), extOptsFor(grp)), regName);
    const sDropR = makePostGreenExtSnap();
    delete sDropR.regs[regName];
    expectRefused('E09r missing reg ' + regName, FP.run(JSON.stringify(sDropR), extOptsFor(grp)), regName);
  });

  /* mutants-04: out-of-field value for EVERY ONE of the 12 extended/NVLink registers is refused */
  [
    ['OPT_SYS_PIPE_DISABLE', { sysDis: 0x1fe }, { sys_pipe: true }, 'outside the 8-bit'],
    ['OPT_SYS_PIPE_DEFECTIVE', { sysDef: 0x100 }, { sys_pipe: true }, 'wider than the 8-bit'],
    ['OPT_SYS_PIPE_STATUS', { sysSt: 0x1fe }, { sys_pipe: true }, 'outside the 8-bit'],
    ['OPT_NVDEC_DISABLE', { nvdecDis: 0x3f }, { nvdec: true }, 'outside the 5-bit'],
    ['OPT_NVDEC_STATUS', { nvdecSt: 0x3f }, { nvdec: true }, 'outside the 5-bit'],
    ['OPT_NVJPG_DISABLE', { nvjpgDis: 2, nvjpgSt: 2 }, { nvjpg_ofa: true }, 'outside the 1-bit'],
    ['OPT_NVJPG_STATUS', { nvjpgSt: 3 }, { nvjpg_ofa: true }, 'outside the 1-bit'],
    ['OPT_OFA_DISABLE', { ofaDis: 2, ofaSt: 2 }, { nvjpg_ofa: true }, 'outside the 1-bit'],
    ['OPT_OFA_STATUS', { ofaSt: 3 }, { nvjpg_ofa: true }, 'outside the 1-bit'],
    ['OPT_NVLINK_DISABLE', { nvlinkDis: 8 }, { sys_pipe: true }, 'outside the 3-bit'],
    ['OPT_NVLINK_DEFECTIVE', { nvlinkDef: 8 }, { sys_pipe: true }, 'outside the 3-bit'],
    ['OPT_NVLINK_STATUS', { nvlinkSt: 8 }, { nvjpg_ofa: true }, 'outside the 3-bit']
  ].forEach(([regName, patch, grp, widthSub]) => {
    const r = FP.run(JSON.stringify(makePostGreenExtSnap(patch)), extOptsFor(grp));
    const wantReg = regName === 'OPT_SYS_PIPE_DEFECTIVE' ? 'sys_pipe_defective' : regName;
    expectRefused('E10w out-of-field ' + regName, r, wantReg);
    expectRefused('E10w width message ' + regName, r, widthSub);
  });

  expectRefused('E11 sys_pipe status != disable', FP.run(JSON.stringify(makePostGreenExtSnap({ sysSt: 0xff })), extOptsFor({ sys_pipe: true })), 'OPT_SYS_PIPE_STATUS');
  expectRefused('E12 sys_pipe live != replay', FP.run(JSON.stringify(makePostGreenExtSnap({ sysDis: 0xfc, sysSt: 0xfc })), extOptsFor({ sys_pipe: true })), 'do not explain');

  /* parity-02: OPT_SYS_PIPE_DEFECTIVE marks pipes defective that OPT_SYS_PIPE_DISABLE leaves enabled */
  expectRefused('E12b parity-02 sys_pipe defective outside disable',
    FP.run(JSON.stringify(makePostGreenExtSnap({ sysDef: 0x01, sysDis: 0xfe, sysSt: 0xfe })), extOptsFor({ sys_pipe: true })),
    'marks pipes defective');

  expectRefused('E14 nvdec status != disable (status < disable)',
    FP.run(JSON.stringify(makePostGreenExtSnap({ nvdecSt: 0x1e })), extOptsFor({ nvdec: true })),
    'OPT_NVDEC_STATUS');
  expectRefused('E15 nvdec live != replay',
    FP.run(JSON.stringify(makePostGreenExtSnap({ nvdecDis: 0x0f, nvdecSt: 0x0f })), extOptsFor({ nvdec: true })),
    'do not explain');

  /* mutants-06: NVDEC status has extra disabled bit beyond disable (DIS=0x0f, ST=0x1f, block 8 replay 0x0f) */
  const sNvStBeyond = makePostGreenExtSnap({ nvdecDis: 0x0f, nvdecSt: 0x1f });
  appendRow(sNvStBeyond, 1, 8, (0x0f << 11) | 0x0006);
  expectRefused('E15b mutants-06 nvdec status beyond disable (0x1f vs 0x0f)',
    FP.run(JSON.stringify(sNvStBeyond), extOptsFor({ nvdec: true })),
    'OPT_NVDEC_STATUS');

  expectRefused('E17 nvjpg status != disable',
    FP.run(JSON.stringify(makePostGreenExtSnap({ nvjpgSt: 0 })), extOptsFor({ nvjpg_ofa: true })),
    'OPT_NVJPG_STATUS');
  expectRefused('E18 ofa status != disable',
    FP.run(JSON.stringify(makePostGreenExtSnap({ ofaSt: 0 })), extOptsFor({ nvjpg_ofa: true })),
    'OPT_OFA_STATUS');
  expectRefused('E19 nvjpg_ofa pair live != replay',
    FP.run(JSON.stringify(makePostGreenExtSnap({ withBlk9: false })), extOptsFor({ nvjpg_ofa: true })),
    'does not match replayed FF bits');

  /* snap-ext-nvlink-01 & hw-risk-4: OPT_NVLINK_DISABLE bits 368 (0x6), 369 (0x5) and 370 (0x3) all checked on block-23 writers */
  [
    ['bit368-0x6', 0x6],
    ['bit369-0x5', 0x5],
    ['bit370-0x3', 0x3]
  ].forEach(([blabel, badNl]) => {
    expectRefused('E20 nvlink live != replay (' + blabel + ') on sys_pipe',
      FP.run(JSON.stringify(makePostGreenExtSnap({ nvlinkDis: badNl, nvlinkSt: badNl })), extOptsFor({ sys_pipe: true })),
      'OPT_NVLINK_DISABLE');
    expectRefused('E21 nvlink live != replay (' + blabel + ') on nvjpg_ofa',
      FP.run(JSON.stringify(makePostGreenExtSnap({ nvlinkDis: badNl, nvlinkSt: badNl })), extOptsFor({ nvjpg_ofa: true })),
      'OPT_NVLINK_DISABLE');
  });

  /* MED #3 (green-complete-syspipe-03 / snap-ext-nvlink-02): check ONLY registers required by ticked extended groups */
  const sNoNvlink = makePostGreenExtSnap();
  delete sNoNvlink.regs.OPT_NVLINK_DISABLE;
  delete sNoNvlink.regs.OPT_NVLINK_DEFECTIVE;
  delete sNoNvlink.regs.OPT_NVLINK_STATUS;
  sNoNvlink.row_read_watch = sNoNvlink.row_read_watch.filter((x) => x.indexOf('OPT_NVLINK_') < 0);
  const repNvNoNl = FP.run(JSON.stringify(sNoNvlink), extOptsFor({ nvdec: true }));
  check('hw-risk-4: nvdec alone does not require OPT_NVLINK_*', repNvNoNl.planState === 'ok', repNvNoNl.refusals);

  const sBadUntickedForNvdec = makePostGreenExtSnap({
    nvlinkDis: 0x6, nvlinkSt: 0x9, nvlinkDef: 0x8,
    sysDis: 0xfe, sysSt: 0x1ff, sysDef: 0x01,
    nvjpgDis: 1, nvjpgSt: 0, ofaDis: 1, ofaSt: 0
  });
  const repNvIgnoresOthers = FP.run(JSON.stringify(sBadUntickedForNvdec), extOptsFor({ nvdec: true }));
  check('green-complete-syspipe-03: nvdec-only ignores bad OPT_NVLINK_*, OPT_SYS_PIPE_*, OPT_NVJPG_*, OPT_OFA_*',
    repNvIgnoresOthers.planState === 'ok' && repNvIgnoresOthers.plan.records.length === 1 &&
    repNvIgnoresOthers.plan.records[0].block === 8, repNvIgnoresOthers.refusals);

  const sBadUntickedForSysPipe = makePostGreenExtSnap({
    nvdecDis: 0x1f, nvdecSt: 0x3f,
    nvjpgDis: 1, nvjpgSt: 0, ofaDis: 1, ofaSt: 0
  });
  const repSpIgnoresOthers = FP.run(JSON.stringify(sBadUntickedForSysPipe), extOptsFor({ sys_pipe: true }));
  check('green-complete-syspipe-03: sys_pipe-only ignores bad OPT_NVDEC_*, OPT_NVJPG_*, OPT_OFA_*',
    repSpIgnoresOthers.planState === 'ok' && repSpIgnoresOthers.plan.records.length === 1 &&
    repSpIgnoresOthers.plan.records[0].block === 23, repSpIgnoresOthers.refusals);

  const sBadUntickedForNvjpg = makePostGreenExtSnap({
    sysDis: 0xfe, sysSt: 0x1ff, sysDef: 0x01,
    nvdecDis: 0x1f, nvdecSt: 0x3f
  });
  const repJoIgnoresOthers = FP.run(JSON.stringify(sBadUntickedForNvjpg), extOptsFor({ nvjpg_ofa: true }));
  check('green-complete-syspipe-03: nvjpg_ofa-only ignores bad OPT_SYS_PIPE_* and OPT_NVDEC_*',
    repJoIgnoresOthers.planState === 'ok' && repJoIgnoresOthers.plan.records.length === 2, repJoIgnoresOthers.refusals);

  /* col_row_remap ECC safety guards:
     (1) Refuse on (1,1)/(0,1) dies with r6/r7 bit 29 (OPT_ECC_EN_CONTROL) set.
     (2) Refuse on (0,0) dies when OPT_ECC_EN (r6/r7 bit 28) is unset on both rows and col_ecc is not selected.
     (3) Allow when paired with col_ecc (col_ecc ordered before col_row_remap), when OPT_ECC_EN is already 1/1,
         or as a no-op when r48/r49 bit 5 is already 1/1. */
  const sRedCol = makePostGreenExtSnap();
  sRedCol.rows[6] = '0x86500003';
  sRedCol.rows[7] = '0x86500003';
  sRedCol.rows[48] = '0x000fdfd6';
  sRedCol.rows[49] = '0xa62fdfd6';

  const sRedB29 = clone(sRedCol);
  sRedB29.rows[6] = '0xb6500003';
  sRedB29.rows[7] = '0xb6500003';
  const repRrmB29 = FP.run(JSON.stringify(sRedB29), {
    groups: { compute: false, memory: false, pcie: false, col_row_remap: true },
    allow_red_groups: ['col_row_remap']
  });
  check('col_row_remap refused when OPT_ECC_EN_CONTROL (r6/r7 bit 29) is set',
    repRrmB29.planState === 'refused' && hasMsg(repRrmB29.refusals, 'col_row_remap refused') &&
    hasMsg(repRrmB29.refusals, 'bit 29') && hasMsg(repRrmB29.refusals, '0x57'), repRrmB29.refusals);

  const repRrmNoEcc = FP.run(JSON.stringify(sRedCol), {
    groups: { compute: false, memory: false, pcie: false, col_row_remap: true },
    allow_red_groups: ['col_row_remap']
  });
  check('col_row_remap refused alone when OPT_ECC_EN (r6/r7 bit 28) is unset and col_ecc is not selected',
    repRrmNoEcc.planState === 'refused' && hasMsg(repRrmNoEcc.refusals, 'col_row_remap refused') &&
    hasMsg(repRrmNoEcc.refusals, 'OPT_ECC_EN'), repRrmNoEcc.refusals);

  const repRrmWithEcc = FP.run(JSON.stringify(sRedCol), {
    groups: { compute: false, memory: false, pcie: false, col_ecc: true, col_row_remap: true },
    allow_red_groups: ['col_ecc', 'col_row_remap']
  });
  check('col_row_remap allowed alongside col_ecc (col_ecc ordered before col_row_remap)',
    repRrmWithEcc.planState === 'ok' && repRrmWithEcc.plan && repRrmWithEcc.plan.columnWrites.length === 4 &&
    repRrmWithEcc.plan.columnWrites[0].group === 'col_ecc' &&
    repRrmWithEcc.plan.columnWrites[2].group === 'col_row_remap', repRrmWithEcc.refusals);

  const sRedEccDone = clone(sRedCol);
  sRedEccDone.rows[6] = '0x96500003';
  sRedEccDone.rows[7] = '0x96500003';
  const repRrmAfterEcc = FP.run(JSON.stringify(sRedEccDone), {
    groups: { compute: false, memory: false, pcie: false, col_row_remap: true },
    allow_red_groups: ['col_row_remap']
  });
  check('col_row_remap allowed alone once OPT_ECC_EN (r6/r7 bit 28) is 1/1 on silicon',
    repRrmAfterEcc.planState === 'ok' && repRrmAfterEcc.plan && repRrmAfterEcc.plan.columnWrites.length === 2 &&
    repRrmAfterEcc.plan.columnWrites[0].row === 48 && repRrmAfterEcc.plan.columnWrites[1].row === 49, repRrmAfterEcc.refusals);

  const sRedRrmDone = clone(sRedB29);
  sRedRrmDone.rows[48] = '0x000fdff6';
  sRedRrmDone.rows[49] = '0xa62fdff6';
  const repRrmNoop = FP.run(JSON.stringify(sRedRrmDone), {
    groups: { compute: false, memory: false, pcie: false, col_row_remap: true },
    allow_red_groups: ['col_row_remap']
  });
  check('col_row_remap no-op when r48/r49 bit 5 already 1/1',
    repRrmNoop.planState === 'noop' && (!repRrmNoop.plan || repRrmNoop.plan.columnWrites.length === 0), repRrmNoop.refusals);
})();


/* ======================================================================= */
sec('page rules');
{
  const nonAscii = [...HTML].filter((ch) => ch.charCodeAt(0) > 127);
  check('fuseplan.html is plain ASCII (no em or en dashes)', nonAscii.length === 0, nonAscii.slice(0, 5));
  check('no dash entities', !/&(m|n)dash;|&#821[12];|&#x201[34];/i.test(HTML));
  check('no " -- " used as a dash in page text', !/\s--\s/.test(HTML.replace(/<script[\s\S]*?<\/script>/g, '')));
  check('content security policy blocks the network', /http-equiv="Content-Security-Policy" content="default-src 'none'/.test(HTML));
  check('no external scripts, styles or fonts', !/<script[^>]+src=|<link\b|@import|url\(|@font-face/i.test(HTML));
  check('no http(s) URLs anywhere', !/https?:\/\//i.test(HTML));
  check('no network APIs in the code', !/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|\bimport\(/.test(HTML));
  check('no storage APIs', !/localStorage|sessionStorage|indexedDB|document\.cookie/.test(HTML));
  check('upstream credit present', HTML.indexOf('field map and record format from cmp170hx-ffcalc (github.com/sayhellotojungle/cmp170hx-ffcalc)'.replace(/^f/, 'F')) >= 0);
  check('says nothing leaves the browser', HTML.indexOf('Nothing leaves this browser') >= 0);
  check('top warning: permanent, own cold read, ffcalc sim, second person', /Burns are permanent/.test(HTML) && /your own cold read/.test(HTML) && /ffcalc sim/.test(HTML) && /second person/.test(HTML));
  check('no burn or register-write commands', !/burntool|CMD_WRITE|setpci|FUSEWDATA|reg w |writel|devmem|FUSECTRL/i.test(HTML));
  const PRIVATE = (process.env.FUSEPLAN_PRIVATE_WORDS || '').split(',').map((w) => w.trim().toLowerCase()).filter(Boolean);
  check('no private words (FUSEPLAN_PRIVATE_WORDS), hostnames or IPs', !PRIVATE.some((w) => HTML.toLowerCase().indexOf(w) >= 0) &&
    !/\b192\.168\.|\b10\.\d+\.\d+\.\d+|localhost/i.test(HTML));
  check('no AI or tool credit', !/\bclaude\b|anthropic|chatgpt|generated by|\bAI\b|copilot/i.test(HTML));
  check('light and dark mode via prefers-color-scheme', /@media \(prefers-color-scheme: dark\)/.test(HTML));
  check('viewport meta for phone width', /name="viewport" content="width=device-width, initial-scale=1"/.test(HTML));
  check('MAGIC_D whole-word rewrite, device ID and Gen3 bit 1 are not targets', FP.FIELDS.every((f) => !/magic_d$|devid|bit1$/.test(f.key)));
}

/* ======================================================================= */
let total = 0;
console.log('fuseplan test results (ffcalc at ' + FFCALC + ')');
Object.keys(results.bySection).forEach((k) => {
  const s = results.bySection[k];
  total += s.pass + s.fail;
  console.log('  ' + (k + ':').padEnd(20) + s.pass + ' passed, ' + s.fail + ' failed');
});
console.log('  ' + 'TOTAL:'.padEnd(20) + results.pass + ' passed, ' + results.fail + ' failed (' + total + ' checks)');
console.log('\nffcalc on the same refusal inputs:');
ffcalcNotes.forEach((n) => console.log('  ' + n));
if (results.failures.length) {
  console.log('\nFAILURES:');
  results.failures.forEach((f) => console.log('  ' + f));
}
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(results.fail ? 1 : 0);
