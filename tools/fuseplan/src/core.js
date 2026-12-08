/* fuseplan core: pure planning logic, no DOM, no network. Field map and record format from cmp170hx-ffcalc. */
(function (root) {
  'use strict';

  var FF_ROW_MIN = 222;
  var FF_ROW_MAX = 486;
  var N_FF_ROWS = FF_ROW_MAX - FF_ROW_MIN + 1;
  var N_ROWS = 512;
  var RESERVE_ROWS = 16;
  var TOTAL_GPC = 8;
  var TPC_PER_GPC = 8;
  var SM_PER_TPC = 2;
  var TOTAL_FBP = 12;
  var PES_PER_GPC = 3;

  var SKUS = {
    '8gb': { id: '8gb', label: '8 GB', pci: '10de:20c2', device: 0x20c2, gibPerFbp: 8 },
    '10gb': { id: '10gb', label: '10 GB', pci: '10de:2082', device: 0x2082, gibPerFbp: 4 }
  };

  var GROUP_ORDER = ['compute', 'memory', 'pcie', 'nvdec', 'nvjpg_ofa', 'sys_pipe', 'nvlink'];
  var CORE_GROUPS = ['compute', 'memory', 'pcie'];
  var EXTENDED_GROUPS = ['sys_pipe', 'nvdec', 'nvjpg_ofa'];
  var RED_FF_GROUPS = ['speed_select', 'reconfig', 'nvlink', 'a100_devid'];
  var RED_COL_GROUPS = ['col_ecc', 'col_row_remap', 'col_fp64', 'col_opengl'];
  var RED_GROUPS = RED_FF_GROUPS.concat(RED_COL_GROUPS);
  var ALL_GROUP_ORDER = ['compute', 'memory', 'pcie', 'nvdec', 'nvjpg_ofa', 'sys_pipe', 'speed_select', 'reconfig', 'nvlink', 'a100_devid'];
  var DEVID_MIN_BLANK_ROWS = 12;
  var ALLOWED_DEVID_TARGETS = [0x20b5, 0x20c2];
  var COLUMN_ALLOWLIST = {
    col_fp64:      { key: 'col_fp64',      name: 'OPT_SM_SPEED_SELECT_DP_CONTROL', rows: [6, 7],   bit: 27, deltaMask: 0x08000000 },
    col_ecc:       { key: 'col_ecc',       name: 'OPT_ECC_EN',                     rows: [6, 7],   bit: 28, deltaMask: 0x10000000 },
    col_row_remap: { key: 'col_row_remap', name: 'OPT_ROW_REMAPPER_EN',            rows: [48, 49], bit: 5,  deltaMask: 0x00000020 },
    col_opengl:    { key: 'col_opengl',    name: 'OPT_OPENGL_EN',                  rows: [6, 7],   bit: 18, deltaMask: 0x00040000 }
  };
  var COLUMN_ORDER = ['col_fp64', 'col_ecc', 'col_row_remap', 'col_opengl'];
  var GROUPS = {
    compute: { id: 'compute', label: 'Compute', detail: 'TPC, PES and GPC disables', def: true },
    memory: { id: 'memory', label: 'Memory', detail: 'FBIO, FBPA, ROP_L2 and FBP disables', def: true },
    pcie: { id: 'pcie', label: 'PCIe link speed', def: true,
      detail: 'Gen3 speed (block 39 bit 9), MAGIC_D bit 25, BOOT_GEN3, BOOT_GEN23' },
    nvdec: { id: 'nvdec', label: 'NVDEC', def: false,
      detail: 'Hardware video decode engines (chain 1 bits 139 to 143, block 8 bits 11 to 15; no defect register, requires media_keep_off.nvdec and media_sweep from a functional sweep)' },
    nvjpg_ofa: { id: 'nvjpg_ofa', label: 'NVJPG / OFA', def: false,
      detail: 'Hardware JPEG and optical flow pair (chain 1 bit 146 block 9 bit 2, bit 371 block 23 bit 3; no defect register, requires media_keep_off.nvjpg_ofa and media_sweep from a functional sweep)' },
    sys_pipe: { id: 'sys_pipe', label: 'SYS_PIPE', def: false,
      detail: 'MIG system pipes (chain 1 bits 372 to 379, block 23 bits 4 to 11; targets OPT_SYS_PIPE_DEFECTIVE)' },
    nvlink: { id: 'nvlink', label: 'NVLink', def: false,
      detail: 'CMP 170HX boards lack physical NVLink fingers; opt-in for full A100 parity or testing only.' },
    speed_select: { id: 'speed_select', label: 'Speed Selects', def: false, red: true,
      detail: 'Native compute speed selects (C2/O78 + C2/O79[7:0]); preserves die-private C2/O79[15:8].' },
    reconfig: { id: 'reconfig', label: 'RECONFIG Clear', def: false, red: true,
      detail: 'Clears non-zero OPT_TPC_GPC0..7_RECONFIG bytes across C1/O24..O28 dynamically.' },
    a100_devid: { id: 'a100_devid', label: 'A100 DevID', def: false, red: true,
      detail: 'Rebrands DEVIDA/DEVIDB to A100 80GB PCIe (0x20B5 / 0x20F5) or rolls back to 0x20C2.' },
    col_ecc: { id: 'col_ecc', label: 'Column ECC Enable', def: false, red: true, column: true,
      detail: 'One-shot column fuse OPT_ECC_EN (rows 6/7 bit 28; delta-only 0x10000000).' },
    col_row_remap: { id: 'col_row_remap', label: 'Column Row Remapper', def: false, red: true, column: true,
      detail: 'One-shot column fuse OPT_ROW_REMAPPER_EN (rows 48/49 bit 5; delta-only 0x00000020; requires OPT_ECC_EN, refused if r6/r7 bit 29 ECC kill bit is set).' },
    col_fp64: { id: 'col_fp64', label: 'Column FP64 Undo', def: false, red: true, column: true,
      detail: 'One-shot column fuse OPT_SM_SPEED_SELECT_DP_CONTROL (rows 6/7 bit 27; delta-only 0x08000000).' },
    col_opengl: { id: 'col_opengl', label: 'Column OpenGL Enable', def: false, red: true, column: true,
      detail: 'One-shot column fuse OPT_OPENGL_EN (rows 6/7 bit 18; delta-only 0x00040000).' }
  };
  /* Within a group, this block is written last (the lab's order). */
  var LAST_BLOCK = { compute: '1:8', memory: '1:19' };

  function Field(key, name, chain, bit, width, group, defectKey, extra) {
    var f = { key: key, name: name, chain: chain, bit: bit, width: width, group: group, defectKey: defectKey || '' };
    if (extra) { for (var k in extra) { if (Object.prototype.hasOwnProperty.call(extra, k)) { f[k] = extra[k]; } } }
    return f;
  }

  /* Same order as ffcalc optionmap.FIELDS, without the fields this page leaves out. */
  var FIELDS = [
    Field('fbio_disable', 'OPT_FBIO_DISABLE', 1, 83, 24, 'memory', 'fbio_defective'),
    Field('fbpa_disable', 'OPT_FBPA_DISABLE', 1, 107, 24, 'memory', 'fbpa_defective'),
    Field('gpc_disable', 'OPT_GPC_DISABLE', 1, 131, 8, 'compute', 'gpc_defective'),
    Field('nvdec_disable', 'OPT_NVDEC_DISABLE', 1, 139, 5, 'nvdec', ''),
    Field('nvjpg_ofa_bit146', 'OPT_NVJPG_OFA_BIT146', 1, 146, 1, 'nvjpg_ofa', '')
  ];
  (function () {
    for (var i = 0; i < TOTAL_GPC; i++) {
      FIELDS.push(Field('tpc_gpc' + i + '_disable', 'OPT_TPC_GPC' + i + '_DISABLE', 1, 187 + 8 * i, 8, 'compute',
        'tpc_gpc' + i + '_defective'));
    }
  })();
  FIELDS.push(
    Field('pes_disable', 'OPT_PES_DISABLE', 1, 251, 24, 'compute', 'pes_defective'),
    Field('fbp_disable', 'OPT_FBP_DISABLE', 1, 307, 12, 'memory', 'fbp_defective'),
    Field('rop_l2_disable', 'OPT_ROP_L2_DISABLE', 1, 319, 24, 'memory', 'rop_l2_defective'),
    Field('nvlink_disable', 'OPT_NVLINK_DISABLE', 1, 368, 3, 'nvlink', 'nvlink_defective'),
    Field('nvjpg_ofa_bit371', 'OPT_NVJPG_OFA_BIT371', 1, 371, 1, 'nvjpg_ofa', ''),
    Field('sys_pipe_disable', 'OPT_SYS_PIPE_DISABLE', 1, 372, 8, 'sys_pipe', 'sys_pipe_defective'),
    Field('disable_gen3_speed_bit9', 'OPT_DISABLE_GEN3_SPEED', 2, 39 * 16 + 9, 1, 'pcie', '',
      { reg: '0x820250', regBit: 0, loc: 'chain 2 block 39 bit 9' }),
    Field('pcie_magic_gen4_dis', 'PCIE_MAGIC_BITS_D bit 25 (Gen4 disable)', 2, 47 * 16 + 3, 1, 'pcie', '',
      { reg: '0x820520', regBit: 25, loc: 'chain 2 block 47 bit 3' }),
    Field('pcie_boot_gen23_dis', 'OPT_PCIE_BOOT_GEN23_DIS', 2, 49 * 16 + 6, 1, 'pcie', '',
      { reg: '0x82057C', regBit: 0, loc: 'chain 2 block 49 bit 6' }),
    Field('pcie_boot_gen3_dis', 'OPT_PCIE_BOOT_GEN3_DIS', 2, 49 * 16 + 7, 1, 'pcie', '',
      { reg: '0x820580', regBit: 0, loc: 'chain 2 block 49 bit 7' })
  );
  /* Never targeted. A plan must leave them exactly as they are (checked in the simulation). */
  var KEEP_FIELDS = [
    Field('keep_c2_593_16', 'chain 2 bits 593 to 608', 2, 593, 16, 'keep'),
    Field('keep_c2_609_16', 'chain 2 bits 609 to 624', 2, 609, 16, 'keep'),
    Field('keep_c2_b39_bit1', 'chain 2 block 39 bit 1', 2, 39 * 16 + 1, 1, 'keep')
  ];
  var RED_FIELDS = [
    Field('speed_select_o78', 'OPT_SM_SPEED_SELECT_O78', 2, 78 * 16, 16, 'speed_select', ''),
    Field('speed_select_o79', 'OPT_SM_SPEED_SELECT_O79_LO', 2, 79 * 16, 8, 'speed_select', ''),
    Field('reconfig_gpc0', 'OPT_TPC_GPC0_RECONFIG', 1, 392, 8, 'reconfig', ''),
    Field('reconfig_gpc1', 'OPT_TPC_GPC1_RECONFIG', 1, 400, 8, 'reconfig', ''),
    Field('reconfig_gpc2', 'OPT_TPC_GPC2_RECONFIG', 1, 408, 8, 'reconfig', ''),
    Field('reconfig_gpc3', 'OPT_TPC_GPC3_RECONFIG', 1, 416, 8, 'reconfig', ''),
    Field('reconfig_gpc4', 'OPT_TPC_GPC4_RECONFIG', 1, 424, 8, 'reconfig', ''),
    Field('reconfig_gpc5', 'OPT_TPC_GPC5_RECONFIG', 1, 432, 8, 'reconfig', ''),
    Field('reconfig_gpc6', 'OPT_TPC_GPC6_RECONFIG', 1, 440, 8, 'reconfig', ''),
    Field('reconfig_gpc7', 'OPT_TPC_GPC7_RECONFIG', 1, 448, 8, 'reconfig', ''),
    Field('pcie_devida', 'OPT_PCIE_DEVIDA', 2, 593, 16, 'a100_devid', ''),
    Field('pcie_devidb', 'OPT_PCIE_DEVIDB', 2, 609, 16, 'a100_devid', '')
  ];
  var BY_KEY = {};
  var BIT_OWNER = {};
  var RED_BY_KEY = {};
  var RED_BIT_OWNER = {};
  FIELDS.forEach(function (f) {
    BY_KEY[f.key] = f;
    for (var i = 0; i < f.width; i++) { BIT_OWNER[f.chain + ':' + (f.bit + i)] = { field: f, index: i }; }
  });
  RED_FIELDS.forEach(function (f) {
    RED_BY_KEY[f.key] = f;
    for (var i = 0; i < f.width; i++) { RED_BIT_OWNER[f.chain + ':' + (f.bit + i)] = { field: f, index: i }; }
  });
  var PCIE_KEYS = FIELDS.filter(function (f) { return f.group === 'pcie'; }).map(function (f) { return f.key; });
  var REG_GROUP = {
    OPT_SYS_PIPE_DISABLE: 'sys_pipe', OPT_SYS_PIPE_DEFECTIVE: 'sys_pipe', OPT_SYS_PIPE_STATUS: 'sys_pipe',
    OPT_NVDEC_DISABLE: 'nvdec', OPT_NVDEC_STATUS: 'nvdec',
    OPT_NVJPG_DISABLE: 'nvjpg_ofa', OPT_NVJPG_STATUS: 'nvjpg_ofa',
    OPT_OFA_DISABLE: 'nvjpg_ofa', OPT_OFA_STATUS: 'nvjpg_ofa'
  };

  /* ---------- small helpers ---------- */

  function FPError(code, message) {
    var e = new Error(message);
    e.code = code;
    e.fp = true;
    return e;
  }
  function hex(v, width) {
    var s = (v >>> 0).toString(16);
    while (width && s.length < width) { s = '0' + s; }
    return '0x' + s;
  }
  function hexU(v, width) { return '0x' + hex(v, width).slice(2).toUpperCase(); }
  function pyHex(v) { return '0x' + (v >>> 0).toString(16); }
  function pow2(i) { return Math.pow(2, i); }
  function fieldMask(width) { return pow2(width) - 1; }
  function popcount(v) {
    var c = 0;
    v = v >>> 0;
    while (v) { c += v & 1; v = v >>> 1; }
    return c;
  }
  function bitsOf(v, width) {
    var out = [];
    for (var i = 0; i < width; i++) { if (Math.floor(v / pow2(i)) % 2 === 1) { out.push(i); } }
    return out;
  }
  function isInt(v) { return typeof v === 'number' && Number.isInteger(v); }
  function andNot(a, b) { /* a & ~b for values up to 32 bits */ return (a & ~b) >>> 0; }
  function blockKey(chain, block) { return chain + ':' + block; }
  function sortNum(a, b) { return a - b; }
  function fmtRows(rows, limit) {
    limit = limit || 8;
    var s = rows.slice(0, limit).join(', ');
    if (rows.length > limit) { s += ' and ' + (rows.length - limit) + ' more'; }
    return s;
  }

  /* Strict integer parsing: a JSON number, or a string in decimal or 0x hex. Stricter than Python int(x, 0). */
  function parseUInt(v, what, max) {
    var n;
    if (typeof v === 'number') {
      if (!Number.isInteger(v) || v < 0) { throw FPError('bad-number', what + ': ' + v + ' is not a non-negative integer'); }
      n = v;
    } else if (typeof v === 'string') {
      var s = v.trim();
      if (/^0[xX][0-9a-fA-F]+$/.test(s)) {
        if (s.replace(/^0[xX]0*/, '').length > 8) { throw FPError('bad-number', what + ': ' + s + ' is wider than 32 bits'); }
        n = parseInt(s.slice(2), 16);
      } else if (/^(0+|[1-9][0-9]*)$/.test(s)) {
        if (s.length > 10) { throw FPError('bad-number', what + ': ' + s + ' is out of range'); }
        n = parseInt(s, 10);
      } else {
        throw FPError('bad-number', what + ': "' + v + '" is not a decimal or 0x hex number');
      }
    } else {
      throw FPError('bad-number', what + ': expected a number or a hex string, got ' + (v === null ? 'null' : typeof v));
    }
    if (max !== undefined && n > max) { throw FPError('bad-number', what + ': ' + pyHex(n) + ' is above ' + pyHex(max)); }
    return n;
  }

  /* ---------- FF record format (ffcalc ffrecord.py) ---------- */

  function encode(chain, block, data) {
    if (!isInt(chain) || chain < 0 || chain > 31) { throw FPError('encode', 'chain out of range: ' + chain); }
    if (!isInt(block) || block < 0 || block > 1023) { throw FPError('encode', 'block out of range: ' + block); }
    if (!isInt(data) || data < 0 || data > 0xffff) { throw FPError('encode', 'data out of range: ' + data); }
    return data * 65536 + block * 64 + chain;
  }
  function hasBit5(word) { return ((word >>> 5) & 1) === 1; }
  function decode(word) {
    if (hasBit5(word)) { throw FPError('bit5', 'not an FF record (bit 5 set): ' + hex(word, 8)); }
    return { chain: word & 0x1f, block: (word >>> 6) & 0x3ff, data: (word >>> 16) & 0xffff };
  }

  function cloneBlocks(blocks) {
    var out = new Map();
    blocks.forEach(function (cb, chain) { out.set(chain, new Map(cb)); });
    return out;
  }
  function getBlock(blocks, chain, block) {
    var cb = blocks.get(chain);
    return cb && cb.has(block) ? cb.get(block) : 0;
  }
  function hasBlock(blocks, chain, block) {
    var cb = blocks.get(chain);
    return !!(cb && cb.has(block));
  }
  function setBlock(blocks, chain, block, value) {
    if (!blocks.has(chain)) { blocks.set(chain, new Map()); }
    blocks.get(chain).set(block, value);
  }
  function getBits(blocks, chain, bit, width) {
    var value = 0;
    for (var i = 0; i < width; i++) {
      var b = bit + i;
      var blk = getBlock(blocks, chain, Math.floor(b / 16));
      if ((blk >>> (b % 16)) & 1) { value += pow2(i); }
    }
    return value;
  }
  function setBits(blocks, chain, bit, width, value) {
    for (var i = 0; i < width; i++) {
      var b = bit + i;
      var k = Math.floor(b / 16);
      var blk = getBlock(blocks, chain, k);
      var v = Math.floor(value / pow2(i)) % 2;
      blk = ((blk & ~(1 << (b % 16))) | (v << (b % 16))) & 0xffff;
      setBlock(blocks, chain, k, blk);
    }
  }
  function blocksTouched(f) {
    var s = {};
    for (var i = 0; i < f.width; i++) { s[Math.floor((f.bit + i) / 16)] = true; }
    return Object.keys(s).map(Number).sort(sortNum);
  }
  function decodeField(blocks, f) { return getBits(blocks, f.chain, f.bit, f.width); }
  function decodeAll(blocks, fields) {
    var out = {};
    (fields || FIELDS).forEach(function (f) { out[f.key] = decodeField(blocks, f); });
    return out;
  }
  function magicFromBlocks(blocks) {
    return (getBlock(blocks, 2, 47) & 0x3ff) * pow2(22) + getBlock(blocks, 2, 46) * 64;
  }

  /* Replay the FF region: rows in order, the last record per (chain, block) wins. Refuses a bit-5 word. */
  function replayRows(rows) {
    var blocks = new Map();
    var origin = {};
    var records = [];
    var bad = null;
    var nums = [];
    rows.forEach(function (_v, r) { if (r >= FF_ROW_MIN && r <= FF_ROW_MAX) { nums.push(r); } });
    nums.sort(sortNum);
    for (var i = 0; i < nums.length; i++) {
      var row = nums[i];
      var word = rows.get(row);
      if (word === 0) { continue; }
      if (hasBit5(word)) { bad = { row: row, word: word }; break; }
      var d = decode(word);
      setBlock(blocks, d.chain, d.block, d.data);
      var k = blockKey(d.chain, d.block);
      if (origin[k] !== undefined) {
        records[origin[k].index].supersededBy = row;
      }
      origin[k] = { row: row, index: records.length };
      records.push({ row: row, word: word, chain: d.chain, block: d.block, data: d.data, supersededBy: null });
    }
    return { blocks: blocks, origin: origin, records: records, bit5: bad };
  }

  /* ---------- input parsing ---------- */

  /* ffcalc ffrows.parse_rows: '<row> <value>' lines, '#' comments, optional dmesg prefix and FFROW tag. */
  var ROW_LINE = /^\s*(?:\[[^\]]*\]\s*)?(?:FFROW\s+)?(0[xX][0-9a-fA-F]+|[0-9]+)\s+(0[xX][0-9a-fA-F]+|[0-9]+)\s*$/;
  function pyIntBase0(s, lineno, raw) {
    if (/^[0-9]+$/.test(s) && /^0[0-9]*[1-9]/.test(s)) {
      throw FPError('rows-parse', 'rows line ' + lineno + ': "' + s + '" has a leading zero (write it in decimal without one, or as 0x hex): ' + raw.trim());
    }
    return parseUInt(s, 'rows line ' + lineno);
  }
  function parseRowsText(text) {
    var out = new Map();
    var lines = String(text).split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/);
    if (lines.length && lines[lines.length - 1] === '') { lines.pop(); }
    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      var line = raw.split('#')[0];
      if (!line.trim()) { continue; }
      var m = ROW_LINE.exec(line);
      if (!m) { throw FPError('rows-parse', "rows line " + (i + 1) + ": expected '<row> <value>', got \"" + raw.trim().slice(0, 80) + '"'); }
      var row = pyIntBase0(m[1], i + 1, raw);
      var value = pyIntBase0(m[2], i + 1, raw);
      if (row > 511) { throw FPError('row-range', 'rows line ' + (i + 1) + ': physical row ' + row + ' out of range 0 to 511'); }
      if (value > 0xffffffff) { throw FPError('value-range', 'rows line ' + (i + 1) + ': value ' + pyHex(value) + ' out of 32-bit range'); }
      if (out.has(row) && out.get(row) !== value) {
        throw FPError('rows-dup', 'rows line ' + (i + 1) + ': row ' + row + ' given twice with different values (' + hex(out.get(row), 8) + ' and ' + hex(value, 8) + ')');
      }
      out.set(row, value);
    }
    if (out.size === 0) { throw FPError('rows-parse', 'no rows found in the input'); }
    return out;
  }

  function parseRowKey(k) {
    var row;
    try {
      row = parseUInt(k, 'ff_rows key');
    } catch (e) {
      if (/^\s*-/.test(String(k))) { throw FPError('row-range', 'fuse row out of range: ' + k); }
      throw e;
    }
    if (row > 511) { throw FPError('row-range', 'fuse row out of range: ' + k + ' (physical rows are 0 to 511)'); }
    return row;
  }

  function fromFfcalc(obj) {
    var card = { format: 'ffcalc', formatLabel: 'ffcalc card dump', notes: [], inputRefusals: [], ids: {} };
    var sku = obj.sku === undefined ? '8gb' : obj.sku;
    if (sku !== '8gb' && sku !== '10gb') { throw FPError('sku', 'sku must be "8gb" or "10gb", got ' + JSON.stringify(sku)); }
    card.sku = sku;
    card.skuFromInput = obj.sku !== undefined;
    if (obj.ff_rows !== undefined && obj.ff_rows !== null && (typeof obj.ff_rows !== 'object' || Array.isArray(obj.ff_rows))) {
      throw FPError('shape', 'ff_rows must be an object of "row": value pairs');
    }
    if (obj.option_words !== undefined && obj.option_words !== null && (typeof obj.option_words !== 'object' || Array.isArray(obj.option_words))) {
      throw FPError('shape', 'option_words must be an object');
    }
    var rows = new Map();
    var ffr = obj.ff_rows || {};
    Object.keys(ffr).forEach(function (k) {
      var row = parseRowKey(k);
      var v = parseUInt(ffr[k], 'ff_rows[' + k + ']', 0xffffffff);
      if (rows.has(row) && rows.get(row) !== v) { throw FPError('rows-dup', 'row ' + row + ' appears twice with different values'); }
      rows.set(row, v);
    });
    card.rows = rows.size ? rows : null;
    var words = {};
    var ow = obj.option_words || {};
    Object.keys(ow).forEach(function (k) { words[k] = parseUInt(ow[k], 'option_words.' + k, 0xffffffff); });
    card.words = words;
    var ignored = PCIE_KEYS.concat(['disable_gen3_speed_bit1', 'magic_d', 'pcie_devida', 'pcie_devidb']).filter(function (k) { return k in words; });
    if (ignored.length) {
      card.notes.push('Ignored option words: ' + ignored.join(', ') + '. ffcalc reads the PCIe registers at the chain bit position, which is not where these registers hold the field, so the PCIe state is read from the FF rows instead.');
    }
    if (typeof obj.uuid === 'string') { card.ids.uuid = obj.uuid; }
    if (typeof obj.fingerprint === 'string') { card.ids.fingerprint = obj.fingerprint; }
    card.pcieLive = null;
    card.mediaLive = null;
    card.watched = null;
    var ffTs = typeof obj.utc === 'string' ? obj.utc : (typeof obj.timestamp === 'string' ? obj.timestamp : null);
    card.snapUtcMs = ffTs ? parseSnapUtcMs(ffTs) : null;
    return card;
  }

  /* vfi_snap.py register names -> ffcalc option-word keys (by register address, see ga100-fuses.json). */
  var VFI_MAP = [
    /* [ffcalc key, status reg name or null, fused reg name] */
    ['gpc_disable', 'GPC_STATUS', 'GPC_DISABLE'],
    ['pes_disable', null, 'PES_DISABLE'],
    ['fbp_disable', 'FBP_STATUS', 'FBP_DISABLE'],
    ['fbpa_disable', null, 'FBP_R_820368'],
    ['fbio_disable', null, 'FBIO_DISABLE'],
    ['rop_l2_disable', null, 'ROP_L2_DISABLE']
  ];
  var VFI_DEFECTIVE = [
    ['gpc_defective', 'GPC_DEFECTIVE'],
    ['pes_defective', 'PES_DEFECTIVE'],
    ['fbp_defective', 'FBP_DEFECTIVE'],
    ['fbpa_defective', 'FBPA_DEFECTIVE'],
    ['fbio_defective', 'FBIO_DEFECTIVE'],
    ['rop_l2_defective', 'ROP_L2_DEFECTIVE']
  ];
  var VFI_PCIE = [
    ['disable_gen3_speed_bit9', 'OPT_DISABLE_GEN3_SPEED', 0],
    ['pcie_magic_gen4_dis', 'OPT_PCIE_MAGIC_BITS_D', 25],
    ['pcie_boot_gen23_dis', 'OPT_PCIE_BOOT_GEN23_DIS', 0],
    ['pcie_boot_gen3_dis', 'OPT_PCIE_BOOT_GEN3_DIS', 0]
  ];

  function fromVfiSnap(obj) {
    var card = { format: 'vfi_snap', formatLabel: 'vfi_snap snapshot', notes: [], inputRefusals: [], ids: {} };
    var ident = obj.identity;
    if (!ident || typeof ident !== 'object') { throw FPError('shape', 'snapshot has no identity block'); }
    var vendor = parseUInt(ident.vendor, 'identity.vendor');
    var device = parseUInt(ident.device, 'identity.device');
    if (vendor !== 0x10de) { throw FPError('sku', 'identity.vendor ' + pyHex(vendor) + ' is not NVIDIA (0x10de)'); }
    if (device === SKUS['8gb'].device || device === 0x20b5) { card.sku = '8gb'; } else if (device === SKUS['10gb'].device) { card.sku = '10gb'; } else {
      throw FPError('sku', 'identity.device ' + pyHex(device) + ' is not a CMP 170HX (0x20c2 for 8 GB, 0x2082 for 10 GB) or A100 80GB rebrand (0x20b5)');
    }
    card.pciDid = device;
    card.skuFromInput = true;
    var regs = obj.regs;
    if (!regs || typeof regs !== 'object') { throw FPError('shape', 'snapshot has no regs block'); }
    function reg(name) {
      if (regs[name] === undefined) { return undefined; }
      return parseUInt(regs[name], 'regs.' + name, 0xffffffff);
    }
    var words = {};
    function put(key, status, fused) {
      if (status === undefined && fused === undefined) { return; }
      var cur = status !== undefined ? status : fused;
      words[key] = cur;
      if (status !== undefined && fused !== undefined && status !== fused) { words[key + '__fused'] = fused; }
    }
    VFI_MAP.forEach(function (m) { put(m[0], m[1] ? reg(m[1]) : undefined, reg(m[2])); });
    VFI_DEFECTIVE.forEach(function (m) { var v = reg(m[1]); if (v !== undefined) { words[m[0]] = v; } });
    var pg = obj.per_gpc || {};
    function gpcList(name) {
      var a = pg[name];
      if (a === undefined) { return null; }
      if (!Array.isArray(a) || a.length !== TOTAL_GPC) { throw FPError('shape', 'per_gpc.' + name + ' must list 8 values'); }
      return a.map(function (v, i) { return parseUInt(v, 'per_gpc.' + name + '[' + i + ']', 0xffffffff); });
    }
    var tStatus = gpcList('tpc_status');
    var tFused = gpcList('tpc_disable');
    var tDef = gpcList('tpc_defective');
    card.tpcReconfig = gpcList('tpc_reconfig');
    card.devidaReg = reg('DEVIDA');
    for (var i = 0; i < TOTAL_GPC; i++) {
      put('tpc_gpc' + i + '_disable', tStatus ? tStatus[i] : undefined, tFused ? tFused[i] : undefined);
      if (tDef) { words['tpc_gpc' + i + '_defective'] = tDef[i]; }
    }
    var sysDis = reg('OPT_SYS_PIPE_DISABLE');
    var sysDef = reg('OPT_SYS_PIPE_DEFECTIVE');
    var sysSt = reg('OPT_SYS_PIPE_STATUS');
    if (sysDis !== undefined) { put('sys_pipe_disable', sysSt, sysDis); }
    if (sysDef !== undefined) { words['sys_pipe_defective'] = sysDef; }
    var mediaLive = {};
    if (sysDis !== undefined || sysDef !== undefined || sysSt !== undefined) {
      mediaLive.sys_pipe = { fused: sysDis, defective: sysDef, status: sysSt };
    }
    var nvdecDis = reg('OPT_NVDEC_DISABLE');
    var nvdecSt = reg('OPT_NVDEC_STATUS');
    if (nvdecDis !== undefined || nvdecSt !== undefined) {
      mediaLive.nvdec = { fused: nvdecDis, status: nvdecSt };
      if (nvdecDis !== undefined) { put('nvdec_disable', nvdecSt, nvdecDis); }
    }
    var nvjpgDis = reg('OPT_NVJPG_DISABLE');
    var nvjpgSt = reg('OPT_NVJPG_STATUS');
    var ofaDis = reg('OPT_OFA_DISABLE');
    var ofaSt = reg('OPT_OFA_STATUS');
    if (nvjpgDis !== undefined || nvjpgSt !== undefined || ofaDis !== undefined || ofaSt !== undefined) {
      mediaLive.nvjpg_ofa = {
        nvjpg_fused: nvjpgDis, nvjpg_status: nvjpgSt,
        ofa_fused: ofaDis, ofa_status: ofaSt
      };
    }
    var nvlinkDis = reg('OPT_NVLINK_DISABLE');
    var nvlinkDef = reg('OPT_NVLINK_DEFECTIVE');
    var nvlinkSt = reg('OPT_NVLINK_STATUS');
    if (nvlinkDis !== undefined || nvlinkDef !== undefined || nvlinkSt !== undefined) {
      mediaLive.nvlink = { fused: nvlinkDis, defective: nvlinkDef, status: nvlinkSt };
    }
    card.words = words;
    card.mediaLive = mediaLive;
    card.watched = Array.isArray(obj.row_read_watch) ? obj.row_read_watch.slice() : null;
    var live = {};
    var haveLive = false;
    VFI_PCIE.forEach(function (m) {
      var v = reg(m[1]);
      if (v === undefined) { return; }
      haveLive = true;
      live[m[0]] = { raw: v, value: Math.floor(v / pow2(m[2])) % 2, regBit: m[2], reg: m[1] };
    });
    card.pcieLive = haveLive ? live : null;

    if (obj.die_id_match === false) {
      card.inputRefusals.push('The snapshot says the die ID differs from the dump it was compared with (die_id_match false): this may not be the card you think it is.');
    }
    if (obj.rows !== undefined) {
      if (!Array.isArray(obj.rows)) { throw FPError('shape', 'rows must be a list of 512 values'); }
    }
    if (obj.rows_error) {
      card.inputRefusals.push('The snapshot reports a failed row read (rows_error). Read the card again.');
    }
    if (obj.state_unchanged_by_row_read === false) {
      card.inputRefusals.push('The gate or status registers changed during the row read (state_unchanged_by_row_read false). Read the card again.');
    }
    card.rows = null;
    if (Array.isArray(obj.rows)) {
      if (obj.rows_match !== true) {
        card.inputRefusals.push('The two passes of the 512-row read did not match (rows_match is ' + JSON.stringify(obj.rows_match) + '). The FF rows from this snapshot are not used. Read the card again.');
      } else if (obj.rows.length !== N_ROWS) {
        card.inputRefusals.push('The snapshot lists ' + obj.rows.length + ' rows, not 512. The FF rows from this snapshot are not used.');
      } else {
        var rows = new Map();
        obj.rows.forEach(function (v, r) { rows.set(r, parseUInt(v, 'rows[' + r + ']', 0xffffffff)); });
        card.rows = rows;
      }
    } else if (!obj.rows_error) {
      card.notes.push('No FF rows in this snapshot (it was not taken with --rows): analysis only, no records.');
    }
    if (isInt(obj.sm_status_now) && isInt(obj.sm_ceiling_nondefective)) {
      card.snapCheck = { smNow: obj.sm_status_now, smCeiling: obj.sm_ceiling_nondefective };
    }
    var vsTs = typeof obj.utc === 'string' ? obj.utc : (typeof obj.timestamp === 'string' ? obj.timestamp : null);
    card.snapUtcMs = vsTs ? parseSnapUtcMs(vsTs) : null;
    if (sysDis !== undefined && sysDef !== undefined && sysSt !== undefined) {
      card.notes.push('NVLink is not planned from a vfi_snap snapshot.');
    } else {
      card.notes.push('NVLink and SYS_PIPE masks are not in a vfi_snap snapshot, so those groups cannot be planned from it.');
    }
    return card;
  }

  function parseInput(text) {
    var t = String(text || '');
    if (!t.trim()) { throw FPError('empty', 'Nothing to read: paste a read or drop a file.'); }
    var first = t.replace(/^\uFEFF/, '').trim().charAt(0);
    if (first === '{' || first === '[') {
      var obj;
      try { obj = JSON.parse(t.replace(/^\uFEFF/, '')); } catch (e) { throw FPError('json', 'The input looks like JSON but does not parse: ' + e.message); }
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) { throw FPError('json', 'Expected a JSON object (an ffcalc card dump or a vfi_snap snapshot).'); }
      var isSnap = 'regs' in obj || 'per_gpc' in obj || 'rows_match' in obj;
      var isDump = 'option_words' in obj || 'ff_rows' in obj;
      if (isSnap && isDump) { throw FPError('json', 'The JSON has fields of both an ffcalc dump and a vfi_snap snapshot; refusing to guess which it is.'); }
      if (isSnap) { return fromVfiSnap(obj); }
      if (isDump) { return fromFfcalc(obj); }
      throw FPError('json', 'Unrecognised JSON: an ffcalc card dump has option_words and ff_rows; a vfi_snap snapshot has regs, per_gpc and rows.');
    }
    var rows = parseRowsText(t);
    return { format: 'rows', formatLabel: 'rows file', sku: null, skuFromInput: false, rows: rows, words: null,
      pcieLive: null, mediaLive: null, watched: null,
      notes: ['A rows file has no defective masks: this is a decoded view of the current FF records only, with no targets.'],
      inputRefusals: [], ids: {} };
  }

  /* ---------- analysis ---------- */

  function coverageOf(rows) {
    if (!rows) { return { state: 'missing', missing: N_FF_ROWS }; }
    var missing = [];
    var any = false;
    for (var r = FF_ROW_MIN; r <= FF_ROW_MAX; r++) { if (rows.has(r)) { any = true; } else { missing.push(r); } }
    if (!any) { return { state: 'missing', missing: missing.length, missingRows: missing }; }
    return { state: missing.length ? 'partial' : 'complete', missing: missing.length, missingRows: missing };
  }

  function pairExpand(fbp) {
    var v = 0;
    for (var n = 0; n < TOTAL_FBP; n++) { if (Math.floor(fbp / pow2(n)) % 2) { v += pow2(2 * n) + pow2(2 * n + 1); } }
    return v;
  }

  function smFrom(gpcMask, tpcMasks) {
    var per = [];
    var total = 0;
    for (var i = 0; i < TOTAL_GPC; i++) {
      if ((gpcMask >>> i) & 1) { per.push(0); continue; }
      var t = TPC_PER_GPC - popcount(tpcMasks[i] & 0xff);
      per.push(t * SM_PER_TPC);
      total += t * SM_PER_TPC;
    }
    return { perGpc: per, total: total };
  }

  function wordOr(words, key) { return words && Object.prototype.hasOwnProperty.call(words, key) ? words[key] : undefined; }
  function liveWord(words, key) {
    var f = wordOr(words, key + '__fused');
    return f !== undefined ? f : wordOr(words, key);
  }

  function computeAnalysis(card, sku) {
    var w = card.words;
    var a = { sm: null, fbp: null, masks: null, layout: null };
    if (!w) { return a; }
    var gib = SKUS[sku].gibPerFbp;
    var i;
    var tpcNow = [];
    var tpcFused = [];
    var tpcDef = [];
    var nowOk = wordOr(w, 'gpc_disable') !== undefined;
    var defOk = wordOr(w, 'gpc_defective') !== undefined;
    for (i = 0; i < TOTAL_GPC; i++) {
      var k = 'tpc_gpc' + i;
      tpcNow.push(wordOr(w, k + '_disable'));
      tpcFused.push(liveWord(w, k + '_disable'));
      tpcDef.push(wordOr(w, k + '_defective'));
      if (tpcNow[i] === undefined) { nowOk = false; }
      if (tpcDef[i] === undefined) { defOk = false; }
    }
    var sm = { now: null, fused: null, ceiling: null, gpcDefective: null, gpcDisabledNow: null };
    if (nowOk) {
      sm.now = smFrom(w.gpc_disable, tpcNow);
      sm.gpcDisabledNow = [];
      for (i = 0; i < TOTAL_GPC; i++) { sm.gpcDisabledNow.push(((w.gpc_disable >>> i) & 1) === 1); }
      var fusedSm = smFrom(liveWord(w, 'gpc_disable'), tpcFused);
      if (fusedSm.total !== sm.now.total || fusedSm.perGpc.join() !== sm.now.perGpc.join()) { sm.fused = fusedSm; }
    }
    if (defOk) {
      sm.ceiling = smFrom(w.gpc_defective, tpcDef);
      sm.gpcDefective = [];
      for (i = 0; i < TOTAL_GPC; i++) { sm.gpcDefective.push(((w.gpc_defective >>> i) & 1) === 1); }
    }
    a.sm = sm;

    var fbp = { gibPerFbp: gib };
    var fNow = wordOr(w, 'fbp_disable');
    var fDef = wordOr(w, 'fbp_defective');
    if (fNow !== undefined) {
      fbp.nowMask = fNow;
      fbp.nowActive = TOTAL_FBP - popcount(fNow & 0xfff);
      fbp.nowGib = fbp.nowActive * gib;
    }
    if (fDef !== undefined) {
      fbp.defMask = fDef;
      fbp.defCount = popcount(fDef & 0xfff);
      fbp.ceilActive = TOTAL_FBP - fbp.defCount;
      fbp.ceilGib = fbp.ceilActive * gib;
    }
    a.fbp = fbp;

    var masks = { now: [], target: [] };
    ['fbio_disable', 'fbpa_disable', 'rop_l2_disable'].forEach(function (key) {
      var f = BY_KEY[key];
      var now = wordOr(w, key);
      var def = wordOr(w, f.defectKey);
      if (now !== undefined && fNow !== undefined) {
        masks.now.push({ key: key, name: f.name, value: now, expected: pairExpand(fNow & 0xfff), equal: now === pairExpand(fNow & 0xfff) });
      } else {
        masks.now.push({ key: key, name: f.name, value: now, expected: fNow !== undefined ? pairExpand(fNow & 0xfff) : undefined, equal: null });
      }
      if (def !== undefined && fDef !== undefined) {
        masks.target.push({ key: key, name: f.name, value: def, expected: pairExpand(fDef & 0xfff), equal: def === pairExpand(fDef & 0xfff) });
      } else {
        masks.target.push({ key: key, name: f.name, value: def, expected: fDef !== undefined ? pairExpand(fDef & 0xfff) : undefined, equal: null });
      }
    });
    a.masks = masks;

    var layout = { verdict: 'unknown', text: 'The FBP defective mask is missing, so the memory layout after a burn is unknown.' };
    if (fDef !== undefined) {
      var targetPairs = masks.target.every(function (m) { return m.equal === true; });
      if (sku === '10gb') {
        layout = { verdict: 'na', text: 'The 80 GB rule is for the 8 GB card. On the 10 GB card each FBP is 4 GiB: ' + fbp.ceilActive + ' of 12 FBPs is ' + fbp.ceilGib + ' GiB at most.' };
      } else if (fbp.defCount === 4) {
        layout = { verdict: 'dud64', text: '64 GB card: 4 FBPs are marked defective, so the card stays at 64 GiB (8 of 12 FBPs) whatever you burn. It can still gain SMs and PCIe.' };
      } else if (fbp.ceilActive === 10 && targetPairs) {
        layout = { verdict: '80gb', text: '80 GB layout: exactly 10 of 12 FBPs active after the burn, and the FBIO, FBPA and ROP_L2 targets equal the pair expansion of the FBP target.' };
      } else if (fbp.ceilActive === 10) {
        layout = { verdict: 'pairs', text: '10 of 12 FBPs after the burn, but the FBIO, FBPA or ROP_L2 target is not the pair expansion of the FBP target: this is not the tested 80 GB layout.' };
      } else {
        layout = { verdict: 'other', text: fbp.ceilActive + ' of 12 FBPs after the burn (' + fbp.ceilGib + ' GiB): neither the tested 80 GB layout (exactly 10 of 12) nor the 64 GB case (4 marked defective).' };
      }
    }
    a.layout = layout;
    return a;
  }

  function pcieState(card, blocks) {
    return PCIE_KEYS.map(function (key) {
      var f = BY_KEY[key];
      var ff = blocks ? decodeField(blocks, f) : null;
      var live = card.pcieLive && card.pcieLive[key] ? card.pcieLive[key] : null;
      return { key: key, name: f.name, loc: f.loc, reg: f.reg, ff: ff, live: live ? live.value : null, liveRaw: live ? live.raw : null };
    });
  }

  /* ---------- planning ---------- */

  function normGroups(groups, allowRed) {
    var g = {};
    GROUP_ORDER.forEach(function (id) {
      g[id] = groups && Object.prototype.hasOwnProperty.call(groups, id) ? !!groups[id] : GROUPS[id].def;
    });
    if (allowRed) {
      RED_GROUPS.forEach(function (id) {
        g[id] = groups && Object.prototype.hasOwnProperty.call(groups, id) ? !!groups[id] : false;
      });
    }
    return g;
  }

  function isDeniedColumnWrite(row, bit, deltaMask) {
    if (!isInt(row) || !isInt(bit) || bit < 0 || bit > 31) { return true; }
    if (row === 0 || row === 1 || (row >= 16 && row <= 47)) { return true; }
    if ((row === 6 || row === 7) && (bit === 29 || (((deltaMask >>> 29) & 1) === 1))) { return true; }
    if (deltaMask !== ((1 << bit) >>> 0)) { return true; }
    return false;
  }

  function parseAllowRedGroups(opts, groups, card, refusals) {
    var raw = opts.allow_red_groups !== undefined ? opts.allow_red_groups : opts.allowRedGroups;
    var allowSet = {};
    if (raw === true) {
      RED_GROUPS.forEach(function (g) { if (groups[g]) { allowSet[g] = true; } });
    } else if (Array.isArray(raw)) {
      raw.forEach(function (g) {
        if (RED_GROUPS.indexOf(g) < 0) {
          refusals.push('allow_red_groups contains unknown red group: ' + String(g) + '.');
        } else {
          allowSet[g] = true;
        }
      });
    } else if (raw !== undefined && raw !== null && raw !== false) {
      refusals.push('allow_red_groups must be an array of red group names.');
    }
    var redSelected = RED_GROUPS.filter(function (g) {
      if (!groups[g]) { return false; }
      if (g === 'nvlink' && card.format !== 'vfi_snap' && !allowSet.nvlink) { return false; }
      return true;
    });
    var redOnVfi = redSelected.filter(function (g) {
      if (g === 'nvlink' && card.format === 'vfi_snap' && !(card.mediaLive && card.mediaLive.nvlink) && !allowSet.nvlink) {
        return false;
      }
      return true;
    });
    if (redOnVfi.length) {
      redOnVfi.forEach(function (g) {
        if (!allowSet[g]) {
          refusals.push('red group ' + g + ' requires explicit allow_red_groups authorization.');
        }
      });
    }
    return { allowSet: allowSet, redSelected: redOnVfi };
  }

  function parseDevidOptions(opts, groups, refusals) {
    var hasTarget = opts.devid_target !== undefined || opts.devidTarget !== undefined;
    var rawTarget = opts.devid_target !== undefined ? opts.devid_target : opts.devidTarget;
    var target = 0x20b5;
    if (hasTarget && rawTarget !== null && rawTarget !== '') {
      try {
        target = parseUInt(rawTarget, 'devid_target', 0xffff);
      } catch (e) {
        refusals.push('devid_target invalid: ' + e.message);
        target = 0x20b5;
      }
      if (ALLOWED_DEVID_TARGETS.indexOf(target) < 0) {
        refusals.push('devid_target ' + pyHex(target) + ' is not supported (only 0x20b5 or 0x20c2).');
      }
      if (!groups.a100_devid) {
        refusals.push('devid_target is set without a100_devid selected.');
      }
    }
    var includeDevidb = true;
    if (opts.include_devidb === false || opts.includeDevidb === false) {
      includeDevidb = false;
    }
    return { devidTarget: target, includeDevidb: includeDevidb };
  }

  var HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
  var UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
  var SWEEP_UTC_FUTURE_SKEW_MS = 300 * 1000;
  var SNAP_TS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

  function parseUtcIsoMs(s) {
    if (typeof s !== 'string' || !UTC_ISO_RE.test(s)) { return null; }
    var ms = Date.parse(s);
    if (isNaN(ms)) { return null; }
    if (new Date(ms).toISOString().slice(0, 19) + 'Z' !== s) { return null; }
    return ms;
  }

  function isValidUtcIso(s) {
    return parseUtcIsoMs(s) !== null;
  }

  function parseSnapUtcMs(s) {
    if (typeof s !== 'string') { return null; }
    var m = SNAP_TS_RE.exec(s.trim());
    if (!m) { return null; }
    var y = parseInt(m[1], 10), mo = parseInt(m[2], 10), d = parseInt(m[3], 10);
    var hh = parseInt(m[4], 10), mm = parseInt(m[5], 10), ss = parseInt(m[6], 10);
    var tz = m[8];
    var offsetMs = 0;
    if (tz !== 'Z') {
      var sign = tz.charAt(0) === '+' ? 1 : -1;
      var tzh = parseInt(tz.slice(1, 3), 10), tzm = parseInt(tz.slice(4, 6), 10);
      if (tzh > 23 || tzm > 59) { return null; }
      offsetMs = sign * (tzh * 3600 + tzm * 60) * 1000;
    }
    var utcMs = Date.UTC(y, mo - 1, d, hh, mm, ss);
    var chk = new Date(utcMs);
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
    for (var i = 0; i < 64; i += 8) {
      if (s.slice(i, i + 8) === 'ffffffff') { return false; }
    }
    return true;
  }

  function dieIdFromRows(rows) {
    if (!rows) { return null; }
    var out = '';
    for (var r = 8; r <= 15; r++) {
      if (!rows.has(r)) { return null; }
      var v = rows.get(r);
      if (!isInt(v) || v < 0 || v > 0xffffffff) { return null; }
      out += (v >>> 0).toString(16).padStart(8, '0');
    }
    return isValidDieId(out) ? out : null;
  }

  function parseMediaKeepOff(opts, groups, refusals) {
    var hasRaw = opts.media_keep_off !== undefined || opts.mediaKeepOff !== undefined;
    var raw = opts.media_keep_off !== undefined ? opts.media_keep_off : opts.mediaKeepOff;
    var obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
    var out = {};
    var anyMedia = !!(groups.nvdec || groups.nvjpg_ofa);
    if (!anyMedia) {
      if (hasRaw) {
        refusals.push('media_keep_off is set without nvdec or nvjpg_ofa selected.');
      }
      return out;
    }
    if (obj) {
      var allowed = [];
      if (groups.nvdec) { allowed.push('nvdec'); }
      if (groups.nvjpg_ofa) { allowed.push('nvjpg_ofa'); }
      var extra = Object.keys(obj).filter(function (k) { return allowed.indexOf(k) < 0; }).sort();
      if (extra.length) {
        refusals.push('media_keep_off has unknown or unselected key(s): ' + extra.join(', ') + '.');
      }
    }
    if (groups.nvdec) {
      var nv = obj ? obj.nvdec : undefined;
      if (!isInt(nv) || nv < 0 || nv > 0x1f) {
        refusals.push('NVDEC requires an explicit integer media_keep_off.nvdec (0 to 31) from a volatile functional sweep; refusing to assume 0.');
      } else {
        out.nvdec = nv;
      }
    }
    if (groups.nvjpg_ofa) {
      var jo = obj ? obj.nvjpg_ofa : undefined;
      if (!isInt(jo) || (jo !== 0 && jo !== 1)) {
        refusals.push('NVJPG / OFA requires an explicit integer media_keep_off.nvjpg_ofa (0 or 1) from a volatile functional sweep; refusing to assume 0.');
      } else {
        out.nvjpg_ofa = jo;
      }
    }
    return out;
  }

  function parseMediaSweep(opts, groups, mediaKeepOff, cardRows, refusals, snapUtcMs) {
    var hasRaw = opts.media_sweep !== undefined || opts.mediaSweep !== undefined;
    var raw = opts.media_sweep !== undefined ? opts.media_sweep : opts.mediaSweep;
    var anyMedia = !!(groups.nvdec || groups.nvjpg_ofa);
    if (!anyMedia) {
      if (hasRaw) {
        refusals.push('media_sweep is set without nvdec or nvjpg_ofa selected.');
      }
      return null;
    }
    var obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
    if (!obj) {
      refusals.push('media_sweep is required for nvdec/nvjpg_ofa (object with die_id, snapshot_sha256, sha256, utc, tool, mode and matching mask keys from tools/burn/media_sweep.py).');
      return null;
    }
    var allowed = ['die_id', 'mode', 'sha256', 'snapshot_sha256', 'tool', 'utc'];
    if (obj.mode === 'log') { allowed.push('log_sha256'); }
    else if (obj.mode === 'owner_attestation') { allowed.push('attested_card'); }
    if (groups.nvdec) { allowed.push('nvdec_mask'); }
    if (groups.nvjpg_ofa) { allowed.push('nvjpg_ofa'); }
    var extra = Object.keys(obj).filter(function (k) {
      return obj[k] !== undefined && allowed.indexOf(k) < 0;
    }).sort();
    if (extra.length) {
      refusals.push('media_sweep has unknown or unselected key(s): ' + extra.join(', ') + '.');
    }
    var out = {};
    var expectedDieId = dieIdFromRows(cardRows);
    if (!expectedDieId) {
      refusals.push('snapshot lacks valid fuse rows 8 to 15 needed to verify media_sweep.die_id from tools/burn/media_sweep.py.');
    }
    if (!isValidDieId(obj.die_id)) {
      refusals.push('media_sweep.die_id must be a 64-character lowercase hex die ID (non-zero, no 0xffffffff word) from tools/burn/media_sweep.py.');
    } else {
      if (expectedDieId && obj.die_id !== expectedDieId) {
        refusals.push('media_sweep.die_id does not match this card\'s die ID (fuse rows 8 to 15); re-run tools/burn/media_sweep.py on this card.');
      }
      out.die_id = obj.die_id;
    }
    if (typeof obj.snapshot_sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.snapshot_sha256)) {
      refusals.push('media_sweep.snapshot_sha256 must be a 64-character lowercase hex SHA-256 digest from tools/burn/media_sweep.py.');
    } else {
      out.snapshot_sha256 = obj.snapshot_sha256;
    }
    if (typeof obj.sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.sha256)) {
      refusals.push('media_sweep.sha256 must be a 64-character lowercase hex SHA-256 digest.');
    } else {
      out.sha256 = obj.sha256;
    }
    var sweepUtcMs = parseUtcIsoMs(obj.utc);
    if (sweepUtcMs === null) {
      refusals.push('media_sweep.utc must be a valid ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ).');
    } else {
      var nowMs = (opts && typeof opts.nowUtcMs === 'number' && !isNaN(opts.nowUtcMs)) ? opts.nowUtcMs : Date.now();
      if (sweepUtcMs > nowMs + SWEEP_UTC_FUTURE_SKEW_MS) {
        refusals.push('media_sweep.utc is in the future (more than 300s ahead of current UTC time).');
      }
      var skipSnapUtc = !!(opts && (opts.allow_postburn_snap_sha || opts.allowPostburnSnapSha));
      if (!skipSnapUtc && typeof snapUtcMs === 'number' && !isNaN(snapUtcMs) && sweepUtcMs < snapUtcMs) {
        refusals.push('media_sweep.utc is earlier than the snapshot UTC timestamp; re-run tools/burn/media_sweep.py after taking the snapshot.');
      }
      out.utc = obj.utc;
    }
    if (!isCleanSingleLine(obj.tool)) {
      refusals.push('media_sweep.tool must be a non-empty single-line string from tools/burn/media_sweep.py.');
    } else {
      out.tool = obj.tool.trim();
    }
    if (obj.mode === 'log') {
      out.mode = 'log';
      if (typeof obj.log_sha256 !== 'string' || !HEX64_LOWER_RE.test(obj.log_sha256)) {
        refusals.push('media_sweep.log_sha256 must be a 64-character lowercase hex SHA-256 digest when mode is "log".');
      } else {
        out.log_sha256 = obj.log_sha256;
      }
    } else if (obj.mode === 'owner_attestation') {
      out.mode = 'owner_attestation';
      if (!isCleanSingleLine(obj.attested_card) || obj.attested_card !== obj.attested_card.trim()) {
        refusals.push('media_sweep.attested_card must be a non-empty single-line string without surrounding whitespace when mode is "owner_attestation".');
      } else {
        out.attested_card = obj.attested_card;
      }
    } else {
      refusals.push('media_sweep.mode must be "log" or "owner_attestation" (from tools/burn/media_sweep.py).');
    }
    if (groups.nvdec) {
      var nm = obj.nvdec_mask;
      if (!isInt(nm) || nm < 0 || nm > 0x1f) {
        refusals.push('media_sweep.nvdec_mask must be an integer in 0 to 31.');
      } else {
        if (mediaKeepOff && mediaKeepOff.nvdec !== undefined && nm !== mediaKeepOff.nvdec) {
          refusals.push('media_sweep.nvdec_mask (' + pyHex(nm) + ') does not match media_keep_off.nvdec (' + pyHex(mediaKeepOff.nvdec) + ').');
        }
        out.nvdec_mask = nm;
      }
    }
    if (groups.nvjpg_ofa) {
      var jo = obj.nvjpg_ofa;
      if (!isInt(jo) || (jo !== 0 && jo !== 1)) {
        refusals.push('media_sweep.nvjpg_ofa must be 0 or 1.');
      } else {
        if (mediaKeepOff && mediaKeepOff.nvjpg_ofa !== undefined && jo !== mediaKeepOff.nvjpg_ofa) {
          refusals.push('media_sweep.nvjpg_ofa (' + jo + ') does not match media_keep_off.nvjpg_ofa (' + mediaKeepOff.nvjpg_ofa + ').');
        }
        out.nvjpg_ofa = jo;
      }
    }
    return out;
  }

  function finalGpcDisableOf(card, groups, current) {
    var w = card.words || {};
    if (groups.compute) {
      var gd = wordOr(w, 'gpc_defective');
      return gd !== undefined ? (gd & 0xff) : 0;
    }
    if (current && current.gpc_disable !== undefined) {
      return current.gpc_disable & 0xff;
    }
    var gl = liveWord(w, 'gpc_disable');
    return gl !== undefined ? (gl & 0xff) : 0;
  }

  /* Targets by ffcalc's rule: floorsweep fields target their defective word, SYS_PIPE ORs final GPC_DISABLE, PCIe goes to 0, media uses media_keep_off. */
  function resolveTargets(card, groups, current, mediaKeepOff) {
    var targets = {};
    var missing = [];
    var w = card.words || {};
    var ml = card.mediaLive || {};
    var mko = mediaKeepOff || {};
    FIELDS.forEach(function (f) {
      if (!groups[f.group]) { return; }
      if (f.group === 'pcie') { targets[f.key] = 0; return; }
      if (f.group === 'nvdec') {
        if (card.format !== 'vfi_snap') {
          missing.push('OPT_NVDEC_DISABLE', 'OPT_NVDEC_STATUS');
          return;
        }
        var nv = ml.nvdec || {};
        if (nv.fused === undefined) { missing.push('OPT_NVDEC_DISABLE'); }
        if (nv.status === undefined) { missing.push('OPT_NVDEC_STATUS'); }
        if (nv.fused !== undefined && nv.status !== undefined && mko.nvdec !== undefined) {
          targets[f.key] = mko.nvdec;
        }
        return;
      }
      if (f.group === 'nvjpg_ofa') {
        var jo = ml.nvjpg_ofa || {};
        if (f.key === 'nvjpg_ofa_bit146') {
          if (card.format !== 'vfi_snap') {
            missing.push('OPT_NVJPG_DISABLE', 'OPT_NVJPG_STATUS', 'OPT_OFA_DISABLE', 'OPT_OFA_STATUS');
            return;
          }
          if (jo.nvjpg_fused === undefined) { missing.push('OPT_NVJPG_DISABLE'); }
          if (jo.nvjpg_status === undefined) { missing.push('OPT_NVJPG_STATUS'); }
          if (jo.ofa_fused === undefined) { missing.push('OPT_OFA_DISABLE'); }
          if (jo.ofa_status === undefined) { missing.push('OPT_OFA_STATUS'); }
        }
        if (card.format === 'vfi_snap' && jo.nvjpg_fused !== undefined && jo.nvjpg_status !== undefined &&
            jo.ofa_fused !== undefined && jo.ofa_status !== undefined && mko.nvjpg_ofa !== undefined) {
          targets[f.key] = mko.nvjpg_ofa;
        }
        return;
      }
      if (f.group === 'sys_pipe' && card.format === 'vfi_snap') {
        var sp = ml.sys_pipe || {};
        if (sp.fused === undefined) { missing.push('OPT_SYS_PIPE_DISABLE'); }
        if (sp.defective === undefined) { missing.push('OPT_SYS_PIPE_DEFECTIVE'); }
        if (sp.status === undefined) { missing.push('OPT_SYS_PIPE_STATUS'); }
        if (sp.fused !== undefined && sp.defective !== undefined && sp.status !== undefined) {
          targets[f.key] = sp.defective & 0xff;
        }
        return;
      }
      if (f.group === 'nvlink' && card.format === 'vfi_snap') {
        var nl = ml.nvlink || {};
        if (nl.defective !== undefined && nl.fused !== undefined && nl.status !== undefined) {
          targets[f.key] = nl.defective & 0x7;
          return;
        }
      }
      var def = wordOr(w, f.defectKey);
      var cur = wordOr(w, f.key);
      if (def === undefined) { missing.push(f.defectKey); }
      if (cur === undefined) { missing.push(f.key); }
      if (def !== undefined) {
        targets[f.key] = f.key === 'sys_pipe_disable'
          ? (def & 0xff)
          : def;
      }
    });
    return { targets: targets, missing: missing };
  }

  function ownerOf(chain, bitIndex, includeRed) {
    var k = chain + ':' + bitIndex;
    return BIT_OWNER[k] || (includeRed ? (RED_BIT_OWNER[k] || null) : null);
  }

  function describeChanges(chain, block, oldV, newV, includeRed) {
    var out = [];
    for (var b = 0; b < 16; b++) {
      var o = (oldV >>> b) & 1;
      var n = (newV >>> b) & 1;
      if (o === n) { continue; }
      var own = ownerOf(chain, block * 16 + b, includeRed);
      out.push({ bit: b, from: o, to: n, field: own ? own.field.key : null, fieldName: own ? own.field.name : null,
        fieldBit: own ? own.index : null, group: own ? own.field.group : null });
    }
    return out;
  }

  function orderBlocks(changed, groupOrder) {
    var seq = [];
    var placed = {};
    (groupOrder || GROUP_ORDER).forEach(function (g) {
      var inG = changed.filter(function (c) { return c.groups.indexOf(g) >= 0; });
      inG.sort(function (x, y) { return x.chain - y.chain || x.block - y.block; });
      var last = LAST_BLOCK[g];
      if (last) {
        var idx = -1;
        inG.forEach(function (c, i) { if (blockKey(c.chain, c.block) === last) { idx = i; } });
        if (idx >= 0) { inG.push(inG.splice(idx, 1)[0]); }
      }
      inG.forEach(function (c) {
        var k = blockKey(c.chain, c.block);
        if (placed[k]) { return; }
        placed[k] = g;
        c.placedIn = g;
        seq.push(c);
      });
    });
    return seq;
  }

  function sharedBlockWarning(c) {
    return 'Chain ' + c.chain + ' block ' + c.block + ' carries changes for ' +
      c.groups.map(function (g) { return GROUPS[g].label.toLowerCase(); }).join(' and ') +
      '. It is written once, at row ' + c.row + ' in the ' + GROUPS[c.placedIn].label.toLowerCase() +
      ' set (its earlier position), with all of those changes; the later set does not repeat it.';
  }

  function checkLive(card, groups, current, blocks, refusals, warnings, info) {
    var w = card.words;
    if (w) {
      FIELDS.forEach(function (f) {
        if (f.group === 'pcie') { return; }
        if (card.format === 'vfi_snap' && EXTENDED_GROUPS.indexOf(f.group) >= 0 && !groups[f.group]) { return; }
        var live = liveWord(w, f.key);
        if (live === undefined) { return; }
        if (live > fieldMask(f.width)) {
          refusals.push(f.name + ': the live register reads ' + pyHex(live) + ', which has bits outside the ' + f.width + '-bit field. The read does not fit the field map.');
          return;
        }
        info.checked.push(f.key);
        if (live !== current[f.key]) {
          refusals.push(f.name + ': the card reports ' + pyHex(live) + ' but the FF rows replay to ' + pyHex(current[f.key]) +
            '. The existing records do not explain the live mask, so the old block values cannot be trusted.');
        }
      });
    }
    if (card.pcieLive) {
      PCIE_KEYS.forEach(function (key) {
        var l = card.pcieLive[key];
        if (!l) { return; }
        var f = BY_KEY[key];
        info.checked.push(key);
        if (l.value !== current[key]) {
          refusals.push(f.name + ': the register reads ' + l.value + ' but ' + f.loc + ' replays to ' + current[key] + '. The FF rows do not explain the live PCIe state.');
        }
        if (l.regBit === 0 && l.raw > 1) {
          warnings.push(f.name + ' (' + f.reg + ') reads ' + hex(l.raw, 8) + ': bits other than bit 0 are set, which the lab has not seen.');
        }
      });
      var m = card.pcieLive.pcie_magic_gen4_dis;
      if (m) {
        var b47 = getBlock(blocks, 2, 47) & 0x3ff;
        if (Math.floor(m.raw / pow2(22)) !== b47) {
          refusals.push('PCIE_MAGIC_BITS_D reads ' + hex(m.raw, 8) + ': bits 22 to 31 should equal chain 2 block 47 bits 0 to 9 (' + hex(b47, 3) + ' from the FF rows) and do not. Block 47 cannot be rewritten safely.');
        } else if (m.raw !== magicFromBlocks(blocks)) {
          warnings.push('PCIE_MAGIC_BITS_D reads ' + hex(m.raw, 8) + ' but (block47 << 22) | (block46 << 6) from the FF rows gives ' + hex(magicFromBlocks(blocks), 8) + '. The plan never writes block 46; check your read.');
        }
      }
    }
  }

  function checkDefective(card, groups, targets, current, refusals, warnings) {
    var w = card.words || {};
    FIELDS.forEach(function (f) {
      if (!groups[f.group] || !f.defectKey || targets[f.key] === undefined) { return; }
      var def = w[f.defectKey];
      if (def === undefined && f.key === 'nvlink_disable' && card.mediaLive && card.mediaLive.nvlink) {
        def = card.mediaLive.nvlink.defective;
      }
      if (def === undefined) { return; }
      var tgt = targets[f.key];
      var cur = current[f.key];
      if (def > fieldMask(f.width)) {
        refusals.push(f.defectKey + ' reads ' + pyHex(def) + ', wider than the ' + f.width + '-bit ' + f.name + ' field. The read does not fit the field map.');
        return;
      }
      if ((tgt & def) !== def) {
        refusals.push(f.name + ': target ' + pyHex(tgt) + ' does not contain the defective mask ' + pyHex(def) + ' and would enable a unit marked defective.');
      }
      var enabling = andNot(cur, tgt);
      if (enabling & def) {
        refusals.push(f.name + ': the plan would clear bits ' + bitsOf(enabling & def, f.width).join(', ') + ', which are marked defective.');
      }
      var disabling = andNot(tgt, cur);
      if (disabling) {
        warnings.push(f.name + ': the target sets bits ' + bitsOf(disabling, f.width).join(', ') + ' that are clear now, so the plan turns off units that are on now (they are marked defective).');
      }
    });
    if (groups.memory && targets.fbp_disable !== undefined) {
      var fbpDef = w.fbp_defective & 0xfff;
      ['fbio_disable', 'fbpa_disable', 'rop_l2_disable'].forEach(function (key) {
        var f = BY_KEY[key];
        if (targets[key] === undefined) { return; }
        var en = andNot(current[key], targets[key]);
        bitsOf(en, 24).forEach(function (k) {
          var n = Math.floor(k / 2);
          if ((fbpDef >>> n) & 1) {
            refusals.push(f.name + ': the plan would enable bit ' + k + ', which belongs to FBP ' + n + ', and FBP ' + n + ' is marked defective.');
          }
        });
      });
      var fbpEn = andNot(current.fbp_disable, targets.fbp_disable) & 0xfff;
      bitsOf(fbpEn, 12).forEach(function (n) {
        ['fbio_defective', 'fbpa_defective', 'rop_l2_defective'].forEach(function (dk) {
          var d = w[dk];
          if (d === undefined) { return; }
          if (((d >>> (2 * n)) & 1) || ((d >>> (2 * n + 1)) & 1)) {
            refusals.push('OPT_FBP_DISABLE: the plan would enable FBP ' + n + ', but ' + dk + ' marks its bits ' + (2 * n) + '/' + (2 * n + 1) + ' defective.');
          }
        });
      });
    }
    if (groups.compute && targets.gpc_disable !== undefined) {
      var gdef = w.gpc_defective;
      for (var g = 0; g < TOTAL_GPC; g++) {
        var tk = 'tpc_gpc' + g + '_disable';
        if ((gdef >>> g) & 1) {
          var tEn = targets[tk] !== undefined ? andNot(current[tk], targets[tk]) & 0xff : 0;
          var pEn = targets.pes_disable !== undefined ? (andNot(current.pes_disable, targets.pes_disable) >>> (PES_PER_GPC * g)) & 7 : 0;
          if (tEn || pEn) {
            warnings.push('GPC ' + g + ' is marked defective and stays disabled. The plan still sets its TPC and PES fields to their defective words, as ffcalc does; that has no effect while the GPC is off.');
          }
        } else if (targets[tk] !== undefined && (targets[tk] & 0xff) === 0xff && !((targets.gpc_disable >>> g) & 1)) {
          warnings.push('GPC ' + g + ' stays enabled but all 8 of its TPCs are marked defective.');
        }
      }
    }
  }

  function checkGreenComplete(card, groups, current, refusals) {
    var anyExt = EXTENDED_GROUPS.some(function (g) { return groups[g]; });
    if (!anyExt) { return; }
    var coreSelected = CORE_GROUPS.filter(function (g) { return groups[g]; });
    if (coreSelected.length) {
      refusals.push('extended groups must be planned in a separate pass after Green is verified cold (uncheck core groups compute/memory/pcie)');
    }
    var w = card.words || {};
    FIELDS.forEach(function (f) {
      if (CORE_GROUPS.indexOf(f.group) < 0) { return; }
      var greenTarget;
      if (f.group === 'pcie') {
        greenTarget = 0;
      } else {
        var def = wordOr(w, f.defectKey);
        if (def === undefined) {
          refusals.push('extended groups need a completed Green burn verified cold: snapshot lacks ' + f.defectKey + ' for ' + f.key);
          return;
        }
        if (def > fieldMask(f.width)) {
          refusals.push(f.defectKey + ' reads ' + pyHex(def) + ', wider than the ' + f.width + '-bit ' + f.name + ' field.');
          return;
        }
        greenTarget = (def & fieldMask(f.width)) >>> 0;
      }
      if (current[f.key] !== greenTarget) {
        refusals.push('extended groups need a completed Green burn verified cold: ' +
          f.key + ' is ' + pyHex(current[f.key]) + ', Green target ' + pyHex(greenTarget));
      }
    });
  }

  function checkWatched(card, label, reqRegs, refusals) {
    if (card.format !== 'vfi_snap') { return; }
    if (!Array.isArray(card.watched)) {
      refusals.push(label + ': snapshot lacks row_read_watch, so stability of ' + reqRegs.join(', ') +
        ' during the row read is not proved. Re-capture with current vfi_snap.py --rows --ext.');
      return;
    }
    var unwatched = reqRegs.filter(function (r) { return card.watched.indexOf(r) < 0; });
    if (unwatched.length) {
      refusals.push(label + ': row_read_watch does not include ' + unwatched.join(', ') +
        '. Re-capture with current vfi_snap.py --rows --ext.');
    }
  }

  function checkExtended(card, groups, targets, current, refusals, warnings, info, mediaKeepOff) {
    var mko = mediaKeepOff || {};
    if (card.format !== 'vfi_snap') { return; }
    var ml = card.mediaLive || {};
    if (groups.sys_pipe) {
      checkWatched(card, 'SYS_PIPE', ['OPT_SYS_PIPE_DISABLE', 'OPT_SYS_PIPE_DEFECTIVE', 'OPT_SYS_PIPE_STATUS'], refusals);
      var sp = ml.sys_pipe;
      if (sp && sp.fused !== undefined && sp.defective !== undefined && sp.status !== undefined) {
        if (sp.status > 0xff) {
          refusals.push('OPT_SYS_PIPE_STATUS reads ' + pyHex(sp.status) + ', outside the 8-bit SYS_PIPE field.');
        } else if (sp.fused <= 0xff && sp.status !== sp.fused) {
          refusals.push('OPT_SYS_PIPE_STATUS (' + pyHex(sp.status) + ') differs from OPT_SYS_PIPE_DISABLE (' +
            pyHex(sp.fused) + '): live status and disable disagree.');
        }
        if (sp.defective <= 0xff && sp.fused <= 0xff && andNot(sp.defective, sp.fused) !== 0) {
          refusals.push('OPT_SYS_PIPE_DEFECTIVE (' + pyHex(sp.defective) + ') marks pipes defective that OPT_SYS_PIPE_DISABLE (' +
            pyHex(sp.fused) + ') leaves enabled.');
        }
      }
    }
    if (groups.nvdec) {
      checkWatched(card, 'NVDEC', ['OPT_NVDEC_DISABLE', 'OPT_NVDEC_STATUS'], refusals);
      var nv = ml.nvdec;
      if (nv && nv.fused !== undefined && nv.status !== undefined) {
        if (nv.status > 0x1f) {
          refusals.push('OPT_NVDEC_STATUS reads ' + pyHex(nv.status) + ', outside the 5-bit NVDEC field.');
        } else if (nv.fused <= 0x1f && nv.status !== nv.fused) {
          refusals.push('OPT_NVDEC_STATUS (' + pyHex(nv.status) + ') differs from OPT_NVDEC_DISABLE (' +
            pyHex(nv.fused) + '): live status and disable disagree.');
        }
        if (nv.fused === 0x1f) {
          warnings.push('NVDEC: OPT_NVDEC_DISABLE is 0x1f (all 5 engines disabled), so OPT_NVDEC_STATUS == OPT_NVDEC_DISABLE is a consistency check only and cannot read hardware defects before burning; media_keep_off.nvdec (' +
            (mko.nvdec !== undefined ? 'set; value not shown' : 'unset') + ') must come from a volatile functional sweep.');
        }
      }
    }
    if (groups.nvjpg_ofa) {
      checkWatched(card, 'NVJPG / OFA',
        ['OPT_NVJPG_DISABLE', 'OPT_NVJPG_STATUS', 'OPT_OFA_DISABLE', 'OPT_OFA_STATUS'], refusals);
      var jo = ml.nvjpg_ofa;
      if (jo && jo.nvjpg_fused !== undefined && jo.nvjpg_status !== undefined &&
          jo.ofa_fused !== undefined && jo.ofa_status !== undefined) {
        var badRange = false;
        if (jo.nvjpg_fused > 1) { refusals.push('OPT_NVJPG_DISABLE reads ' + pyHex(jo.nvjpg_fused) + ', outside the 1-bit field.'); badRange = true; }
        if (jo.nvjpg_status > 1) { refusals.push('OPT_NVJPG_STATUS reads ' + pyHex(jo.nvjpg_status) + ', outside the 1-bit field.'); badRange = true; }
        if (jo.ofa_fused > 1) { refusals.push('OPT_OFA_DISABLE reads ' + pyHex(jo.ofa_fused) + ', outside the 1-bit field.'); badRange = true; }
        if (jo.ofa_status > 1) { refusals.push('OPT_OFA_STATUS reads ' + pyHex(jo.ofa_status) + ', outside the 1-bit field.'); badRange = true; }
        if (!badRange) {
          if (jo.nvjpg_status !== jo.nvjpg_fused) {
            refusals.push('OPT_NVJPG_STATUS (' + pyHex(jo.nvjpg_status) + ') differs from OPT_NVJPG_DISABLE (' +
              pyHex(jo.nvjpg_fused) + '): live status and disable disagree.');
          }
          if (jo.ofa_status !== jo.ofa_fused) {
            refusals.push('OPT_OFA_STATUS (' + pyHex(jo.ofa_status) + ') differs from OPT_OFA_DISABLE (' +
              pyHex(jo.ofa_fused) + '): live status and disable disagree.');
          }
          info.checked.push('nvjpg_ofa_bit146', 'nvjpg_ofa_bit371');
          var repPair = [current.nvjpg_ofa_bit146, current.nvjpg_ofa_bit371].sort().join(',');
          var livePair = [jo.nvjpg_fused, jo.ofa_fused].sort().join(',');
          if (repPair !== livePair) {
            refusals.push('NVJPG / OFA: live disable pair [' + jo.nvjpg_fused + ', ' + jo.ofa_fused +
              '] does not match replayed FF bits [bit146=' + current.nvjpg_ofa_bit146 +
              ', bit371=' + current.nvjpg_ofa_bit371 + '].');
          }
          if (jo.nvjpg_fused === 1 || jo.ofa_fused === 1) {
            warnings.push('NVJPG / OFA: OPT_NVJPG_DISABLE or OPT_OFA_DISABLE is 1, so OPT_*_STATUS == OPT_*_DISABLE is a consistency check only and cannot read hardware defects before burning; media_keep_off.nvjpg_ofa (' +
              (mko.nvjpg_ofa !== undefined ? 'set; value not shown' : 'unset') + ') must come from a volatile functional sweep.');
          }
        }
      }
    }
    if (groups.sys_pipe || groups.nvjpg_ofa) {
      var nvlinkRegs = ['OPT_NVLINK_DISABLE', 'OPT_NVLINK_DEFECTIVE', 'OPT_NVLINK_STATUS'];
      var nl = ml.nvlink || {};
      var missNl = [];
      if (nl.fused === undefined) { missNl.push('OPT_NVLINK_DISABLE'); }
      if (nl.defective === undefined) { missNl.push('OPT_NVLINK_DEFECTIVE'); }
      if (nl.status === undefined) { missNl.push('OPT_NVLINK_STATUS'); }
      if (missNl.length) {
        refusals.push('Block 23 (NVLink keep bits): snapshot lacks ' + missNl.join(', ') +
          '. Re-capture with current vfi_snap.py --rows --ext.');
      }
      checkWatched(card, 'Block 23 (NVLink keep bits)', nvlinkRegs, refusals);
      if (!missNl.length) {
        var badNl = false;
        if (nl.fused > 0x7) { refusals.push('OPT_NVLINK_DISABLE reads ' + pyHex(nl.fused) + ', outside the 3-bit NVLink field.'); badNl = true; }
        if (nl.defective > 0x7) { refusals.push('OPT_NVLINK_DEFECTIVE reads ' + pyHex(nl.defective) + ', outside the 3-bit NVLink field.'); badNl = true; }
        if (nl.status > 0x7) { refusals.push('OPT_NVLINK_STATUS reads ' + pyHex(nl.status) + ', outside the 3-bit NVLink field.'); badNl = true; }
        if (!badNl) {
          info.checked.push('nvlink_disable');
          if (nl.fused !== current.nvlink_disable) {
            refusals.push('OPT_NVLINK_DISABLE: the card reports ' + pyHex(nl.fused) +
              ' but the FF rows replay bits 368 to 370 to ' + pyHex(current.nvlink_disable) +
              '. Block 23 cannot be rewritten safely.');
          }
        }
      }
    }
    if (groups.nvlink && !(groups.sys_pipe || groups.nvjpg_ofa)) {
      var nvlinkRegs2 = ['OPT_NVLINK_DISABLE', 'OPT_NVLINK_DEFECTIVE', 'OPT_NVLINK_STATUS'];
      var nl2 = ml.nvlink || {};
      var missNl2 = [];
      if (nl2.fused === undefined) { missNl2.push('OPT_NVLINK_DISABLE'); }
      if (nl2.defective === undefined) { missNl2.push('OPT_NVLINK_DEFECTIVE'); }
      if (nl2.status === undefined) { missNl2.push('OPT_NVLINK_STATUS'); }
      if (missNl2.length) {
        refusals.push('NVLink: snapshot lacks ' + missNl2.join(', ') +
          '. Re-capture with current vfi_snap.py --rows --ext.');
      }
      checkWatched(card, 'NVLink', nvlinkRegs2, refusals);
      if (!missNl2.length) {
        if (nl2.fused > 0x7) { refusals.push('OPT_NVLINK_DISABLE reads ' + pyHex(nl2.fused) + ', outside the 3-bit NVLink field.'); }
        else if (nl2.defective > 0x7) { refusals.push('OPT_NVLINK_DEFECTIVE reads ' + pyHex(nl2.defective) + ', outside the 3-bit NVLink field.'); }
        else if (nl2.status > 0x7) { refusals.push('OPT_NVLINK_STATUS reads ' + pyHex(nl2.status) + ', outside the 3-bit NVLink field.'); }
        else if (nl2.fused !== current.nvlink_disable) {
          refusals.push('OPT_NVLINK_DISABLE: the card reports ' + pyHex(nl2.fused) +
            ' but the FF rows replay bits 368 to 370 to ' + pyHex(current.nvlink_disable) + '.');
        }
      }
    }
  }

  function resolveAndCheckRed(card, groups, redSelected, base, current, devidOpts, targets, refusals, warnings) {
    if (!redSelected.length) { return { columnWrites: [], redCurrent: {} }; }
    var coreSelected = CORE_GROUPS.filter(function (g) { return groups[g]; });
    if (coreSelected.length) {
      refusals.push('Red groups must be planned in a separate pass after Green is verified cold (uncheck core groups compute/memory/pcie).');
    }
    var w = card.words || {};
    FIELDS.forEach(function (f) {
      if (CORE_GROUPS.indexOf(f.group) < 0) { return; }
      var greenTarget;
      if (f.group === 'pcie') {
        greenTarget = 0;
      } else {
        var def = wordOr(w, f.defectKey);
        if (def === undefined) {
          refusals.push('Red groups require a completed Green burn verified cold: snapshot lacks ' + f.defectKey + '.');
          return;
        }
        greenTarget = (def & fieldMask(f.width)) >>> 0;
      }
      if (current[f.key] !== greenTarget) {
        refusals.push('Red groups require a completed Green burn verified cold: ' +
          f.key + ' is ' + pyHex(current[f.key]) + ', Green target ' + pyHex(greenTarget) + '.');
      }
    });

    var redCurrent = decodeAll(base, RED_FIELDS);
    if (groups.nvlink) {
      warnings.push('NVLink: CMP 170HX boards lack physical NVLink fingers; clearing OPT_NVLINK_DISABLE is opt-in for full A100 parity or testing.');
    }

    var o78Has = hasBlock(base, 2, 78);
    var o79Has = hasBlock(base, 2, 79);
    var oldO78 = getBlock(base, 2, 78);
    var oldO79 = getBlock(base, 2, 79);
    var speedAlreadyCleared = o78Has && o79Has && oldO78 === 0x0000 && (oldO79 & 0xff) === 0x00;

    if (groups.speed_select) {
      if (!o78Has || !o79Has) {
        refusals.push('speed_select: snapshot FF replay lacks C2/O78 or C2/O79; cannot safely clear speed selects.');
      } else if (speedAlreadyCleared) {
        targets.speed_select_o78 = 0x0000;
        targets.speed_select_o79 = 0x00;
      } else if (oldO78 !== 0xdb6d || (oldO79 & 0xff) !== 0xb6) {
        refusals.push('speed_select: expected C2/O78=0xdb6d and C2/O79[7:0]=0xb6 (or already cleared 0x0000/0x00); got C2/O78=' +
          hex(oldO78, 4) + ', C2/O79=' + hex(oldO79, 4) + '.');
      } else {
        targets.speed_select_o78 = 0x0000;
        targets.speed_select_o79 = 0x00;
      }
    }

    var reconfigAllZero = true;
    for (var rg = 0; rg < TOTAL_GPC; rg++) {
      var rkey = 'reconfig_gpc' + rg;
      if (redCurrent[rkey] !== 0) { reconfigAllZero = false; }
      if (groups.reconfig) {
        if (card.tpcReconfig) {
          var liveRc = card.tpcReconfig[rg];
          if (liveRc > 0xff) {
            refusals.push('OPT_TPC_GPC' + rg + '_RECONFIG reads ' + pyHex(liveRc) + ', outside the 8-bit field.');
          } else if (liveRc !== redCurrent[rkey]) {
            refusals.push('OPT_TPC_GPC' + rg + '_RECONFIG: card reports ' + pyHex(liveRc) +
              ' but FF rows replay to ' + pyHex(redCurrent[rkey]) + '.');
          }
        }
        targets[rkey] = 0x00;
      }
    }

    if (groups.a100_devid) {
      if (!hasBlock(base, 2, 37) || !hasBlock(base, 2, 38)) {
        refusals.push('a100_devid: snapshot FF replay lacks C2/O37 or C2/O38.');
      }
      if (card.devidaReg !== undefined && (card.devidaReg & 0xffff) !== redCurrent.pcie_devida) {
        refusals.push('OPT_PCIE_DEVIDA: card reports ' + pyHex(card.devidaReg & 0xffff) +
          ' but FF rows replay to ' + pyHex(redCurrent.pcie_devida) + '.');
      }
      if (devidOpts.devidTarget === 0x20b5) {
        if (!speedAlreadyCleared && !groups.speed_select) {
          refusals.push('a100_devid (0x20b5): speed_select (C2/O78-79) must already be cleared on the card or selected in the same plan.');
        }
        if (!reconfigAllZero && !groups.reconfig) {
          refusals.push('a100_devid (0x20b5): reconfig (C1/O24..O28) must already be cleared on the card or selected in the same plan.');
        }
        targets.pcie_devida = 0x20b5;
        targets.pcie_devidb = devidOpts.includeDevidb ? 0x20f5 : redCurrent.pcie_devidb;
      } else if (devidOpts.devidTarget === 0x20c2) {
        if (redCurrent.pcie_devida !== 0x20b5 && card.pciDid !== 0x20b5) {
          refusals.push('a100_devid rollback (0x20c2): card DEVIDA is ' + pyHex(redCurrent.pcie_devida) + ', not 0x20b5.');
        }
        targets.pcie_devida = 0x20c2;
        targets.pcie_devidb = devidOpts.includeDevidb ? 0x20c2 : redCurrent.pcie_devidb;
      }
    }

    var columnWrites = [];
    var colSelected = COLUMN_ORDER.filter(function (g) { return groups[g]; });
    if (colSelected.length) {
      var needRows = [6, 7, 48, 49];
      var missRows = needRows.filter(function (r) { return !card.rows || !card.rows.has(r); });
      if (missRows.length) {
        refusals.push('column fuses require full 512-row cold snapshot (missing rows ' + missRows.join(', ') + ').');
      } else {
        var r6 = card.rows.get(6) >>> 0;
        var r7 = card.rows.get(7) >>> 0;
        var r48 = card.rows.get(48) >>> 0;
        var r49 = card.rows.get(49) >>> 0;
        var rrmAlreadyBoth = (((r48 & r49) >>> 5) & 1) !== 0;
        if (groups.col_ecc && (((r6 | r7) >>> 29) & 1) !== 0) {
          refusals.push('col_ecc refused: OPT_ECC_EN_CONTROL (r6/r7 bit 29) is already set; hardware ECC is permanently locked out on this die.');
        }
        if (groups.col_row_remap && !rrmAlreadyBoth) {
          if ((((r6 | r7) >>> 29) & 1) !== 0) {
            refusals.push('col_row_remap refused: OPT_ECC_EN_CONTROL (r6/r7 bit 29) is already set; hardware ECC is permanently locked out and fusing row remapper irreversibly breaks runtime ECC (booter 0x57).');
          } else if ((((r6 & r7) >>> 28) & 1) === 0 && !groups.col_ecc) {
            refusals.push('col_row_remap refused: OPT_ECC_EN (r6/r7 bit 28) is not set on both rows and col_ecc is not selected; fuse hardware ECC before or alongside the irreversible row remapper.');
          }
        }
        if (groups.col_fp64) {
          if ((((r6 & r7) >>> 26) & 1) === 0) {
            refusals.push('col_fp64 refused: OPT_SM_SPEED_SELECT_DP (r6/r7 bit 26) is not set on both rows.');
          }
          if ((((r6 ^ r7) >>> 27) & 1) !== 0) {
            refusals.push('col_fp64 refused: OPT_SM_SPEED_SELECT_DP_CONTROL (r6/r7 bit 27) is asymmetric across rows 6 and 7.');
          }
        }
        if (groups.col_opengl && (((r6 | r7) >>> 19) & 1) !== 0) {
          refusals.push('col_opengl refused: OPT_OPENGL_EN_CONTROL (r6/r7 bit 19) is already set.');
        }
        var simRow = {};
        needRows.forEach(function (r) { simRow[r] = card.rows.get(r) >>> 0; });
        colSelected.forEach(function (g) {
          var spec = COLUMN_ALLOWLIST[g];
          spec.rows.forEach(function (r) {
            if (isDeniedColumnWrite(r, spec.bit, spec.deltaMask)) {
              refusals.push('column fuse write on row ' + r + ' bit ' + spec.bit + ' is denied by static safety rules.');
              return;
            }
            var beforeV = simRow[r] >>> 0;
            if (((beforeV >>> spec.bit) & 1) === 1) { return; }
            var afterV = (beforeV | spec.deltaMask) >>> 0;
            columnWrites.push({
              group: g,
              name: spec.name,
              row: r,
              bit: spec.bit,
              delta_mask: hex(spec.deltaMask, 8),
              before: hex(beforeV, 8),
              after: hex(afterV, 8)
            });
            simRow[r] = afterV;
          });
        });
      }
    }
    return { columnWrites: columnWrites, redCurrent: redCurrent };
  }

  /* The plan's own simulation: replay existing rows plus the plan and check every rule. */
  function simulatePlan(rows, records, targets, selectedKeys, includeRed, sysPipeDefective) {
    var errors = [];
    var warnings = [];
    var checks = 0;
    function fail(msg) { errors.push(msg); }
    var cov = coverageOf(rows);
    checks++;
    if (cov.state !== 'complete') {
      fail('FF rows ' + FF_ROW_MIN + ' to ' + FF_ROW_MAX + ' are not all present (' + cov.missing + ' missing).');
      return { ok: false, errors: errors, warnings: warnings, checks: checks };
    }
    var base;
    try { base = replayRows(rows); } catch (e) { fail('Replay failed: ' + e.message); return { ok: false, errors: errors, warnings: warnings, checks: checks }; }
    checks++;
    if (base.bit5) { fail('Row ' + base.bit5.row + ' has bit 5 set.'); return { ok: false, errors: errors, warnings: warnings, checks: checks }; }
    var used = [];
    rows.forEach(function (v, r) { if (r >= FF_ROW_MIN && r <= FF_ROW_MAX && v !== 0) { used.push(r); } });
    var maxUsed = used.length ? Math.max.apply(null, used) : FF_ROW_MIN - 1;
    var after = cloneBlocks(base.blocks);
    var seenRows = {};
    var seenBlocks = {};
    var merged = new Map(rows);
    records.forEach(function (rec) {
      var row = rec.row;
      var tag = 'row ' + row + ': ';
      checks += 10;
      if (!isInt(row) || row < FF_ROW_MIN || row > FF_ROW_MAX) { fail(tag + 'outside the FF rows ' + FF_ROW_MIN + ' to ' + FF_ROW_MAX + '.'); }
      if (!rows.has(row) || rows.get(row) !== 0) { fail(tag + 'is not blank in the read (' + (rows.has(row) ? hex(rows.get(row), 8) : 'missing') + ').'); }
      if (isInt(row) && row <= maxUsed) { fail(tag + 'is not after the last used row ' + maxUsed + '.'); }
      if (seenRows[row]) { fail(tag + 'used by two records.'); }
      seenRows[row] = true;
      var w = rec.word;
      if (!isInt(w) || w < 0 || w > 0xffffffff) { fail(tag + 'word is not a 32-bit value.'); return; }
      if (hasBit5(w)) { fail(tag + 'word ' + hex(w, 8) + ' has bit 5 set: inside the FF rows that ends the FF pool.'); }
      var enc;
      try { enc = encode(rec.chain, rec.block, rec.newValue); } catch (e) { fail(tag + e.message); return; }
      if (enc !== w) { fail(tag + 'word ' + hex(w, 8) + ' does not encode chain ' + rec.chain + ' block ' + rec.block + ' data ' + hex(rec.newValue, 4) + ' (' + hex(enc, 8) + ').'); }
      if (!hasBit5(w)) {
        var d = decode(w);
        if (d.chain !== rec.chain || d.block !== rec.block || d.data !== rec.newValue) { fail(tag + 'decode of the word does not give back chain, block and data.'); }
        if (encode(d.chain, d.block, d.data) !== w) { fail(tag + 'encode of the decoded word does not give the word back.'); }
      }
      var k = blockKey(rec.chain, rec.block);
      if (seenBlocks[k]) { fail(tag + 'second record for chain ' + rec.chain + ' block ' + rec.block + '.'); }
      seenBlocks[k] = true;
      var oldReplayed = getBlock(base.blocks, rec.chain, rec.block);
      if (rec.oldValue !== oldReplayed) { fail(tag + 'planned old value ' + hex(rec.oldValue, 4) + ' is not the replayed ' + hex(oldReplayed, 4) + '.'); }
      if (rec.newValue === rec.oldValue) { fail(tag + 'record changes nothing.'); }
      setBlock(after, rec.chain, rec.block, rec.newValue);
      merged.set(row, w);
    });
    var rep;
    checks++;
    try { rep = replayRows(merged); } catch (e) { fail('Replay of the read plus the plan failed: ' + e.message); }
    if (rep) {
      if (rep.bit5) { fail('Replay of the read plus the plan stops at row ' + rep.bit5.row + ' (bit 5).'); }
      var allKeys = {};
      [rep.blocks, after].forEach(function (bl) { bl.forEach(function (cb, c) { cb.forEach(function (_v, b) { allKeys[blockKey(c, b)] = [c, b]; }); }); });
      Object.keys(allKeys).forEach(function (k) {
        var cb = allKeys[k];
        if (getBlock(rep.blocks, cb[0], cb[1]) !== getBlock(after, cb[0], cb[1])) { fail('Chain ' + cb[0] + ' block ' + cb[1] + ': replaying the rows gives a different value than applying the plan.'); }
      });
      var simKeep = KEEP_FIELDS.filter(function (f) {
        if (!includeRed) { return true; }
        if (f.key === 'keep_c2_593_16' && selectedKeys.indexOf('pcie_devida') >= 0) { return false; }
        if (f.key === 'keep_c2_609_16' && selectedKeys.indexOf('pcie_devidb') >= 0) { return false; }
        return true;
      });
      var simFields = (includeRed ? FIELDS.concat(RED_FIELDS) : FIELDS).concat(simKeep);
      var before = decodeAll(base.blocks, simFields);
      var now = decodeAll(rep.blocks, simFields);
      simFields.forEach(function (f) {
        checks++;
        if (selectedKeys.indexOf(f.key) >= 0) {
          if (now[f.key] !== targets[f.key]) { fail(f.name + ': after the plan it decodes to ' + pyHex(now[f.key]) + ', target ' + pyHex(targets[f.key]) + '.'); }
        } else if (now[f.key] !== before[f.key]) {
          fail(f.name + ': changed from ' + pyHex(before[f.key]) + ' to ' + pyHex(now[f.key]) + ' but it is not a planned field.');
        }
      });
      if (selectedKeys.indexOf('sys_pipe_disable') >= 0) {
        checks++;
        var spDefVal = (sysPipeDefective !== undefined) ? (sysPipeDefective & 0xff) : (targets.sys_pipe_disable || 0);
        if ((now.sys_pipe_disable & 1) && !(spDefVal & 1)) {
          fail('OPT_SYS_PIPE_DISABLE: replayed value ' + pyHex(now.sys_pipe_disable) +
            ' disables primary SYS_PIPE 0 (bit 0) when not defective (target ' + pyHex(spDefVal) + ').');
        }
      }
      checks++;
      var magicDelta = (magicFromBlocks(base.blocks) ^ magicFromBlocks(rep.blocks)) >>> 0;
      var allowed = selectedKeys.indexOf('pcie_magic_gen4_dis') >= 0 ? (1 << 25) : 0;
      if (andNot(magicDelta, allowed)) { fail('PCIE_MAGIC_BITS_D would change outside bit 25.'); }
      records.forEach(function (rec) {
        describeChanges(rec.chain, rec.block, rec.oldValue, rec.newValue, includeRed).forEach(function (c) {
          checks++;
          if (!c.field || selectedKeys.indexOf(c.field) < 0) { fail('row ' + rec.row + ': bit ' + c.bit + ' of chain ' + rec.chain + ' block ' + rec.block + ' changes but belongs to no planned field.'); }
        });
      });
    }
    var lastRow = records.length ? records[records.length - 1].row : maxUsed;
    var remaining = FF_ROW_MAX - Math.max(lastRow, maxUsed);
    if (records.length && remaining < RESERVE_ROWS) {
      warnings.push('Only ' + remaining + ' blank FF rows would remain after row ' + lastRow + '. The lab keeps 16 in reserve for corrections.');
    }
    return { ok: errors.length === 0, errors: errors, warnings: warnings, checks: checks, remaining: remaining, maxUsed: maxUsed };
  }

  function run(text, opts) {
    opts = opts || {};
    var hasRedOpt = !!(opts.allow_red_groups || opts.allowRedGroups ||
      (opts.groups && RED_GROUPS.some(function (g) { return g !== 'nvlink' && !!opts.groups[g]; })));
    var report = { ok: true, errors: [], refusals: [], warnings: [], notes: [], card: null, sku: null, groups: normGroups(opts.groups, hasRedOpt) };
    var card;
    try {
      card = parseInput(text);
    } catch (e) {
      if (!e.fp) { throw e; }
      report.ok = false;
      report.errors.push(e.message);
      report.errorCode = e.code;
      return report;
    }
    report.card = card;
    report.notes = card.notes.slice();
    var skuChoice = opts.sku || 'auto';
    var sku = card.sku;
    if (skuChoice !== 'auto') {
      if (!SKUS[skuChoice]) { report.ok = false; report.errors.push('Unknown SKU ' + skuChoice); return report; }
      if (card.skuFromInput && card.sku !== skuChoice) {
        report.ok = false;
        report.errors.push('The input says ' + SKUS[card.sku].label + ' but the SKU selector says ' + SKUS[skuChoice].label + '. Set the selector to match your card.');
        return report;
      }
      sku = skuChoice;
    }
    if (!sku) { sku = '8gb'; }
    report.sku = sku;
    var groups = report.groups;
    report.selectedGroups = (hasRedOpt ? ALL_GROUP_ORDER.concat(COLUMN_ORDER) : GROUP_ORDER).filter(function (g) { return groups[g]; });

    report.coverage = coverageOf(card.rows);
    var rep = null;
    if (card.rows) {
      rep = replayRows(card.rows);
      report.decoded = rep.records;
      if (rep.bit5) {
        report.bit5 = rep.bit5;
        report.refusals.push('Row ' + rep.bit5.row + ' holds ' + hex(rep.bit5.word, 8) + ', which has bit 5 set. Inside the FF rows that word ends the FF pool for the boot parser, so later rows are ignored; ffcalc\'s replay refuses it too. The FF state cannot be read past it.');
        rep = null;
      }
    }
    var used = [];
    if (card.rows) { card.rows.forEach(function (v, r) { if (r >= FF_ROW_MIN && r <= FF_ROW_MAX && v !== 0) { used.push(r); } }); }
    used.sort(sortNum);
    report.used = used.length;
    report.lastUsed = used.length ? used[used.length - 1] : null;
    if (card.rows && report.coverage.state === 'complete') {
      report.blank = N_FF_ROWS - used.length;
      report.appendable = FF_ROW_MAX - (report.lastUsed === null ? FF_ROW_MIN - 1 : report.lastUsed);
      var gap = [];
      for (var r = FF_ROW_MIN; r < (report.lastUsed || FF_ROW_MIN); r++) { if (card.rows.get(r) === 0) { gap.push(r); } }
      if (gap.length) {
        var run8 = 0;
        var best = 0;
        for (var g = FF_ROW_MIN; g < report.lastUsed; g++) { if (card.rows.get(g) === 0) { run8++; best = Math.max(best, run8); } else { run8 = 0; } }
        report.warnings.push(gap.length + ' blank row(s) sit before the last used row ' + report.lastUsed + ' (first: ' + fmtRows(gap, 4) + ', longest run ' + best + '). New records go after row ' + report.lastUsed + ' as ffcalc does. Where the boot parser stops on blank rows has not been settled, so check that the records after the gap are applied on your card.');
      }
    }
    report.current = rep ? decodeAll(rep.blocks) : null;
    report.pcie = pcieState(card, rep ? rep.blocks : null);
    if (rep) { report.magicFromRows = magicFromBlocks(rep.blocks); }
    if (card.pcieLive && card.pcieLive.pcie_magic_gen4_dis) { report.magicLive = card.pcieLive.pcie_magic_gen4_dis.raw; }
    report.analysis = computeAnalysis(card, sku);

    if (card.snapCheck && report.analysis.sm) {
      var sm = report.analysis.sm;
      if ((sm.now && sm.now.total !== card.snapCheck.smNow) || (sm.ceiling && sm.ceiling.total !== card.snapCheck.smCeiling)) {
        report.refusals.push('The snapshot\'s own SM counts (now ' + card.snapCheck.smNow + ', ceiling ' + card.snapCheck.smCeiling + ') differ from what this page computes from the same registers (now ' +
          (sm.now ? sm.now.total : '?') + ', ceiling ' + (sm.ceiling ? sm.ceiling.total : '?') + '). The file may have been edited.');
      }
    }

    /* Planning */
    report.plan = null;
    card.inputRefusals.forEach(function (m) { report.refusals.push(m); });
    if (!card.words) {
      report.planState = 'none';
      return finish(report);
    }
    var mediaKeepOff = parseMediaKeepOff(opts, groups, report.refusals);
    report.mediaKeepOff = mediaKeepOff;
    var mediaSweep = parseMediaSweep(opts, groups, mediaKeepOff, card.rows, report.refusals, card.snapUtcMs);
    report.mediaSweep = mediaSweep;
    var tg = resolveTargets(card, groups, report.current, mediaKeepOff);
    report.targets = tg.targets;
    if (tg.missing.length) {
      var byGroup = {};
      tg.missing.forEach(function (k) {
        var f = BY_KEY[k] || FIELDS.filter(function (x) { return x.defectKey === k; })[0];
        var gname = f ? f.group : (REG_GROUP[k] || '?');
        (byGroup[gname] = byGroup[gname] || []).push(k);
      });
      Object.keys(byGroup).forEach(function (gname) {
        report.refusals.push((GROUPS[gname] ? GROUPS[gname].label : gname) + ' is ticked but the input lacks ' + byGroup[gname].join(', ') + '. Untick ' + (GROUPS[gname] ? GROUPS[gname].label : gname) + ' to plan the rest.');
      });
    }
    var redAuth = parseAllowRedGroups(opts, groups, card, report.refusals);
    var redSelected = redAuth.redSelected;
    var anyRed = redSelected.length > 0;
    var devidOpts = parseDevidOptions(opts, groups, report.refusals);
    report.devidTarget = devidOpts.devidTarget;
    report.includeDevidb = devidOpts.includeDevidb;
    var anyGroup = (hasRedOpt ? ALL_GROUP_ORDER.concat(COLUMN_ORDER) : GROUP_ORDER).some(function (id) { return groups[id]; });
    var anyExt = EXTENDED_GROUPS.some(function (g) { return groups[g]; });
    if (!anyGroup) { report.refusals.push('No group is ticked.'); }
    if (report.coverage.state !== 'complete') {
      report.refusals.push(report.coverage.state === 'missing'
        ? 'No FF rows in the input: the current FF records of this card were never read. No records without a complete read of rows ' + FF_ROW_MIN + ' to ' + FF_ROW_MAX + '.'
        : 'The read covers only ' + (N_FF_ROWS - report.coverage.missing) + ' of ' + N_FF_ROWS + ' FF rows (missing ' + fmtRows(report.coverage.missingRows) + '). Unburnt rows must be listed as 0. No records without a complete read.');
    }
    if (!rep || (!anyRed && (!anyExt && report.refusals.length)) || !anyGroup || report.coverage.state !== 'complete' || card.inputRefusals.length || tg.missing.length) {
      report.planState = 'refused';
      return finish(report);
    }

    var info = { checked: [] };
    checkLive(card, groups, report.current, rep.blocks, report.refusals, report.warnings, info);
    report.liveChecked = info.checked;
    checkGreenComplete(card, groups, report.current, report.refusals);
    checkDefective(card, groups, tg.targets, report.current, report.refusals, report.warnings);
    checkExtended(card, groups, tg.targets, report.current, report.refusals, report.warnings, info, mediaKeepOff);
    var redRes = resolveAndCheckRed(card, groups, redSelected, rep.blocks, report.current, devidOpts, tg.targets, report.refusals, report.warnings);
    var columnWrites = redRes.columnWrites;
    if (report.analysis.layout && groups.memory && ['pairs', 'other'].indexOf(report.analysis.layout.verdict) >= 0) {
      report.warnings.push(report.analysis.layout.text);
    }
    if (sku === '10gb' && groups.pcie) {
      report.warnings.push('The PCIe fuse facts on this page were measured on 8 GB cards.');
    }

    var base = rep.blocks;
    var pending = cloneBlocks(base);
    var activeFields = anyRed ? FIELDS.concat(RED_FIELDS) : FIELDS;
    var activeOrder = anyRed ? ALL_GROUP_ORDER : GROUP_ORDER;
    var selected = [];
    activeFields.forEach(function (f) {
      if (!groups[f.group] || tg.targets[f.key] === undefined) { return; }
      var cur = getBits(pending, f.chain, f.bit, f.width);
      if (cur === tg.targets[f.key]) { return; }
      setBits(pending, f.chain, f.bit, f.width, tg.targets[f.key]);
      selected.push(f);
    });
    var changed = [];
    pending.forEach(function (cb, chain) {
      cb.forEach(function (nv, block) {
        var ov = getBlock(base, chain, block);
        if (ov === nv) { return; }
        var ch = describeChanges(chain, block, ov, nv, anyRed);
        var gs = [];
        ch.forEach(function (c) { if (c.group && gs.indexOf(c.group) < 0) { gs.push(c.group); } });
        gs.sort(function (a, b) { return activeOrder.indexOf(a) - activeOrder.indexOf(b); });
        if (!hasBlock(base, chain, block)) {
          report.refusals.push('Chain ' + chain + ' block ' + block + ' needs a change, but no FF row holds a record for it, so its other bits are unknown (ffcalc would assume 0). Not planning it.');
        }
        changed.push({ chain: chain, block: block, oldValue: ov, newValue: nv, changes: ch, groups: gs,
          fields: selected.filter(function (f) { return f.chain === chain && blocksTouched(f).indexOf(block) >= 0; }).map(function (f) { return f.key; }) });
      });
    });
    var seq = orderBlocks(changed, activeOrder);
    var next = report.lastUsed === null ? FF_ROW_MIN : report.lastUsed + 1;
    seq.forEach(function (c) {
      c.row = next;
      next += 1;
      c.word = encode(c.chain, c.block, c.newValue);
    });
    if (seq.length && seq[seq.length - 1].row > FF_ROW_MAX) {
      report.refusals.push('The plan needs ' + seq.length + ' rows starting at row ' + seq[0].row + ', past the last FF row ' + FF_ROW_MAX + '. Ran out of free FF rows.');
    }
    var plannedLastRow = seq.length ? seq[seq.length - 1].row : (report.lastUsed === null ? FF_ROW_MIN - 1 : report.lastUsed);
    var plannedRemaining = FF_ROW_MAX - Math.max(plannedLastRow, report.lastUsed === null ? FF_ROW_MIN - 1 : report.lastUsed);
    if (groups.a100_devid && plannedRemaining < DEVID_MIN_BLANK_ROWS) {
      report.refusals.push('a100_devid refused: only ' + plannedRemaining + ' blank FF row(s) would remain before row 488 after planning (minimum ' + DEVID_MIN_BLANK_ROWS + ' required for rollback runway).');
    }
    seq.forEach(function (c) { if (c.groups.length > 1) { report.warnings.push(sharedBlockWarning(c)); } });
    var selectedKeys = activeFields.filter(function (f) { return groups[f.group] && tg.targets[f.key] !== undefined; }).map(function (f) { return f.key; });
    report.selectedKeys = selectedKeys;
    report.redSelected = redSelected.slice();
    if (report.refusals.length) {
      report.planState = 'refused';
      return finish(report);
    }
    var spDefForSim = (card.sys_pipe && card.sys_pipe.defective !== undefined) ? card.sys_pipe.defective : (card.words && card.words.sys_pipe_defective !== undefined ? card.words.sys_pipe_defective : undefined);
    var sim = simulatePlan(card.rows, seq, tg.targets, selectedKeys, anyRed, spDefForSim);
    report.simulation = sim;
    sim.warnings.forEach(function (m) { report.warnings.push(m); });
    if (!sim.ok) {
      report.planState = 'sim-failed';
      return finish(report);
    }
    report.planState = (seq.length || columnWrites.length) ? 'ok' : 'noop';
    report.plan = { records: seq, columnWrites: columnWrites, start: seq.length ? seq[0].row : null, lastRow: seq.length ? seq[seq.length - 1].row : null, remaining: sim.remaining };
    return finish(report);
  }

  function finish(report) {
    report.ok = report.errors.length === 0;
    return report;
  }

  /* Plan JSON in ffcalc's format, so `ffcalc sim card.json plan.json` can check it. */
  function exportPlan(report, opts) {
    if (!report || !report.plan) { return null; }
    opts = opts || {};
    var card = report.card;
    var a = report.analysis || {};
    var targets = {};
    report.selectedKeys.forEach(function (k) { targets[k] = pyHex(report.targets[k]); });
    var selGroups = report.selectedGroups
      ? report.selectedGroups.slice()
      : GROUP_ORDER.filter(function (g) { return report.groups[g]; });
    var extGroups = selGroups.filter(function (g) { return EXTENDED_GROUPS.indexOf(g) >= 0; }).sort();
    var redGroups = (report.redSelected || []).slice().sort();
    var obj = {
      sku: report.sku,
      source: 'fuseplan.html (' + card.formatLabel + ')',
      uuid: card.ids.uuid || null,
      fingerprint: card.ids.fingerprint || null,
      order: redGroups.length
        ? 'compute (chain 1 block 8 last), memory (chain 1 block 19 last), PCIe, NVDEC, NVJPG/OFA, SYS_PIPE, speed_select, reconfig, NVLink, a100_devid (+ one-shot column_writes)'
        : (extGroups.length
          ? 'compute (chain 1 block 8 last), memory (chain 1 block 19 last), PCIe, NVDEC, NVJPG/OFA, SYS_PIPE, NVLink'
          : 'compute (chain 1 block 8 last), memory (chain 1 block 19 last), PCIe, NVLink, SYS_PIPE'),
      groups: selGroups,
      burn: report.plan.records.map(function (r) {
        return { row: r.row, chain: r.chain, block: r.block, old: hex(r.oldValue, 4), 'new': hex(r.newValue, 4), record: hex(r.word, 8), fields: r.fields.slice() };
      }),
      targets: targets,
      analysis: {
        usable_fbp: a.fbp && a.fbp.ceilActive !== undefined ? a.fbp.ceilActive : null,
        fb_gib: a.fbp && a.fbp.ceilGib !== undefined ? a.fbp.ceilGib : null,
        sm_count: a.sm && a.sm.ceiling ? a.sm.ceiling.total : null,
        sm_per_gpc: a.sm && a.sm.ceiling ? a.sm.ceiling.perGpc.slice() : []
      },
      warnings: report.warnings.slice()
    };
    var mediaGroups = selGroups.filter(function (g) { return g === 'nvdec' || g === 'nvjpg_ofa'; }).sort();
    if (extGroups.length) { obj.allow_extended_groups = extGroups; }
    if (redGroups.length) { obj.allow_red_groups = redGroups; }
    if (selGroups.indexOf('a100_devid') >= 0) {
      obj.devid_target = hex(report.devidTarget || 0x20b5, 4);
      if (report.includeDevidb === false) { obj.include_devidb = false; }
    }
    if (report.plan.columnWrites && report.plan.columnWrites.length) {
      obj.column_writes = report.plan.columnWrites.map(function (cw) { return Object.assign({}, cw); });
    }
    var mkoSrc = report.mediaKeepOff || opts.media_keep_off || opts.mediaKeepOff || null;
    if (mediaGroups.length && mkoSrc) {
      var mko = {};
      mediaGroups.forEach(function (g) {
        if (mkoSrc[g] !== undefined) { mko[g] = mkoSrc[g]; }
      });
      obj.media_keep_off = mko;
    }
    var msSrc = report.mediaSweep || opts.media_sweep || opts.mediaSweep || null;
    if (mediaGroups.length && msSrc) {
      var ms = {};
      if (msSrc.mode === 'owner_attestation' && typeof msSrc.attested_card === 'string') { ms.attested_card = msSrc.attested_card; }
      if (typeof msSrc.die_id === 'string') { ms.die_id = msSrc.die_id; }
      if (msSrc.mode === 'log' && typeof msSrc.log_sha256 === 'string') { ms.log_sha256 = msSrc.log_sha256; }
      if (typeof msSrc.mode === 'string') { ms.mode = msSrc.mode; }
      if (mediaGroups.indexOf('nvdec') >= 0 && msSrc.nvdec_mask !== undefined) { ms.nvdec_mask = msSrc.nvdec_mask; }
      if (mediaGroups.indexOf('nvjpg_ofa') >= 0 && msSrc.nvjpg_ofa !== undefined) { ms.nvjpg_ofa = msSrc.nvjpg_ofa; }
      if (typeof msSrc.sha256 === 'string') { ms.sha256 = msSrc.sha256; }
      if (typeof msSrc.snapshot_sha256 === 'string') { ms.snapshot_sha256 = msSrc.snapshot_sha256; }
      if (typeof msSrc.tool === 'string') { ms.tool = msSrc.tool; }
      if (typeof msSrc.utc === 'string') { ms.utc = msSrc.utc; }
      obj.media_sweep = ms;
    }
    return JSON.stringify(obj, null, 2);
  }

  root.FusePlan = {
    FF_ROW_MIN: FF_ROW_MIN, FF_ROW_MAX: FF_ROW_MAX, N_FF_ROWS: N_FF_ROWS, RESERVE_ROWS: RESERVE_ROWS,
    SKUS: SKUS, GROUPS: GROUPS, GROUP_ORDER: GROUP_ORDER, EXTENDED_GROUPS: EXTENDED_GROUPS,
    RED_FF_GROUPS: RED_FF_GROUPS, RED_COL_GROUPS: RED_COL_GROUPS, RED_GROUPS: RED_GROUPS,
    ALL_GROUP_ORDER: ALL_GROUP_ORDER, COLUMN_ALLOWLIST: COLUMN_ALLOWLIST, RED_FIELDS: RED_FIELDS,
    FIELDS: FIELDS, KEEP_FIELDS: KEEP_FIELDS, BY_KEY: BY_KEY,
    encode: encode, decode: decode, hasBit5: hasBit5, replayRows: replayRows, parseRowsText: parseRowsText,
    parseInput: parseInput, pairExpand: pairExpand, decodeField: decodeField, getBits: getBits, setBits: setBits,
    simulatePlan: simulatePlan, run: run, exportPlan: exportPlan, hex: hex, hexU: hexU, pyHex: pyHex, popcount: popcount,
    describeChanges: describeChanges, magicFromBlocks: magicFromBlocks, getBlock: getBlock
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
