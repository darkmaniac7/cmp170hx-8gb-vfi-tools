/* fuseplan UI: renders FusePlan reports. No network, no storage. */
(function () {
  'use strict';
  var FP = window.FusePlan;
  var $ = function (id) { return document.getElementById(id); };
  var lastReport = null;
  var loadedSweepFile = null;

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function sha256Fallback(bytes) {
    var len = bytes.length;
    var bitHi = Math.floor(len / 0x20000000);
    var bitLo = (len << 3) >>> 0;
    var padLen = ((len + 9 + 63) >> 6) << 6;
    var msg = new Uint8Array(padLen);
    msg.set(bytes);
    msg[len] = 0x80;
    var dv = new DataView(msg.buffer);
    dv.setUint32(padLen - 8, bitHi, false);
    dv.setUint32(padLen - 4, bitLo, false);
    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);
    for (var off = 0; off < padLen; off += 64) {
      var i;
      for (i = 0; i < 16; i++) { w[i] = dv.getUint32(off + i * 4, false); }
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, hh = h7;
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + hh) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7].map(function (v) {
      return v.toString(16).padStart(8, '0');
    }).join('');
  }
  function bytesToHex(buf) {
    var arr = new Uint8Array(buf);
    var out = '';
    for (var i = 0; i < arr.length; i++) { out += arr[i].toString(16).padStart(2, '0'); }
    return out;
  }
  function sha256Hex(arrayBuffer) {
    if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function') {
      return window.crypto.subtle.digest('SHA-256', arrayBuffer).then(bytesToHex, function () {
        return sha256Fallback(new Uint8Array(arrayBuffer));
      });
    }
    return Promise.resolve(sha256Fallback(new Uint8Array(arrayBuffer)));
  }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function h(v, w) { return '<code>' + esc(FP.hex(v, w)) + '</code>'; }
  function hp(v) { return v === undefined || v === null ? '<span class="muted">not in the read</span>' : '<code>' + esc(FP.pyHex(v)) + '</code>'; }
  function list(items, cls) {
    if (!items || !items.length) { return ''; }
    return '<ul class="' + (cls || '') + '">' + items.map(function (m) { return '<li>' + esc(m) + '</li>'; }).join('') + '</ul>';
  }
  function section(title, body, id) {
    return '<section class="card"' + (id ? ' id="' + id + '"' : '') + '><h2>' + esc(title) + '</h2>' + body + '</section>';
  }
  function yesno(v) {
    if (v === null || v === undefined) { return '<span class="muted">unknown</span>'; }
    return v ? '<span class="ok">yes</span>' : '<span class="bad">no</span>';
  }

  function buildGroups() {
    var fs = $('groups');
    var html = '<legend>What to plan</legend>';
    FP.GROUP_ORDER.forEach(function (id) {
      var g = FP.GROUPS[id];
      html += '<label class="grp"><input type="checkbox" id="g-' + id + '"' + (g.def ? ' checked' : '') + '> <span><strong>' +
        esc(g.label) + '</strong>' + (g.def ? '' : ' <span class="tag">off by default</span>') + '<br><span class="muted">' + esc(g.detail) + '</span></span></label>';
    });
    html += '<div id="ext-sep-pass-note" class="banner warn small" style="display:none;margin-top:8px;"><strong>Separate pass required for extended groups:</strong> SYS_PIPE, NVDEC and NVJPG / OFA must be planned in a separate pass after Green (Compute, Memory, PCIe) is burned and verified cold. Uncheck Compute, Memory and PCIe before planning an extended group.</div>';
    html += '<div id="media-keep-off-box" style="display:none;margin-top:8px;">' +
      '<div class="banner warn small"><strong>Functional sweep required for media engines:</strong> there is no pre-burn hardware defect register for NVDEC, NVJPG or OFA (on stock cards STATUS equals the all-ones DISABLE). Enter the keep-off mask measured by a volatile functional sweep (bit k = 1 keeps engine k disabled) and load or paste the matching <code>media_sweep</code> JSON artifact.</div>' +
      '<div id="mko-nvdec-row" class="row" style="display:none;"><label for="mko-nvdec"><strong>NVDEC keep-off mask</strong> (<code>media_keep_off.nvdec</code>, 5-bit int or hex <code>0x0</code> to <code>0x1f</code>): <input type="text" id="mko-nvdec" class="mono" placeholder="e.g. 0x0 or 0x2" autocomplete="off" spellcheck="false" style="width:10em;padding:4px 6px;"></label></div>' +
      '<div id="mko-nvjpg-ofa-row" class="row" style="display:none;"><label for="mko-nvjpg-ofa"><strong>NVJPG / OFA keep-off value</strong> (<code>media_keep_off.nvjpg_ofa</code>): <select id="mko-nvjpg-ofa"><option value="">Select from functional sweep</option><option value="0">0 (enable NVJPG and OFA pair)</option><option value="1">1 (keep NVJPG and OFA pair disabled)</option></select></label></div>' +
      '<div id="ms-box" style="margin-top:8px;">' +
        '<div class="row"><label class="file">Load sweep JSON <input type="file" id="ms-file" accept=".json,application/json"></label><button type="button" id="ms-clear">Clear sweep</button><span id="ms-status" class="muted"></span></div>' +
        '<label for="ms-json" style="display:block;margin-top:6px;"><strong>Functional sweep record</strong> (<code>media_sweep</code> JSON from <code>tools/burn/media_sweep.py</code> with <code>die_id</code>, <code>snapshot_sha256</code>, <code>sha256</code>, <code>utc</code>, <code>tool</code>, <code>mode</code>, and matching <code>nvdec_mask</code> / <code>nvjpg_ofa</code>):<textarea id="ms-json" class="mono" rows="5" spellcheck="false" autocomplete="off" autocapitalize="off" style="width:100%;margin-top:4px;" placeholder="{ &quot;die_id&quot;: &quot;64-char lowercase hex&quot;, &quot;log_sha256&quot;: &quot;64-char lowercase hex&quot;, &quot;mode&quot;: &quot;log&quot;, &quot;nvdec_mask&quot;: 0, &quot;sha256&quot;: &quot;64-char lowercase hex&quot;, &quot;snapshot_sha256&quot;: &quot;64-char lowercase hex&quot;, &quot;tool&quot;: &quot;tools/burn/media_sweep.py&quot;, &quot;utc&quot;: &quot;2000-01-01T00:00:00Z&quot; }"></textarea></label>' +
      '</div>' +
      '</div>';
    fs.innerHTML = html;
    FP.GROUP_ORDER.forEach(function (id) {
      $('g-' + id).addEventListener('change', function () { syncMediaKeepOffUI(); rerun(); });
    });
    $('mko-nvdec').addEventListener('input', rerun);
    $('mko-nvdec').addEventListener('change', rerun);
    $('mko-nvjpg-ofa').addEventListener('change', rerun);
    $('ms-file').addEventListener('change', function (e) { loadSweepFile(e.target.files && e.target.files[0]); });
    $('ms-clear').addEventListener('click', function () { clearSweepUI(); rerun(); });
    $('ms-json').addEventListener('input', function () { loadedSweepFile = null; if ($('ms-status')) { $('ms-status').textContent = ''; } rerun(); });
    $('ms-json').addEventListener('change', function () { loadedSweepFile = null; rerun(); });
    syncMediaKeepOffUI();
  }
  function groupsFromUI() {
    var g = {};
    FP.GROUP_ORDER.forEach(function (id) { g[id] = $('g-' + id).checked; });
    return g;
  }
  var UI_HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
  var UI_UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
  var UI_SWEEP_UTC_FUTURE_SKEW_MS = 300 * 1000;
  var UI_SWEEP_COMMON_KEYS = ['schema', 'tool', 'utc', 'die_id', 'snapshot_sha256', 'mode', 'nvdec_mask', 'nvjpg_ofa', 'note', 'journal_path'];
  var UI_SWEEP_LOG_KEYS = UI_SWEEP_COMMON_KEYS.concat(['log_sha256', 'log_bytes', 'log_path']);
  var UI_SWEEP_ATTEST_KEYS = UI_SWEEP_COMMON_KEYS.concat(['attested_card', 'attestation_phrase']);

  function uiParseUtcIsoMs(s) {
    if (typeof s !== 'string' || !UI_UTC_ISO_RE.test(s)) { return null; }
    var ms = Date.parse(s);
    if (isNaN(ms)) { return null; }
    if (new Date(ms).toISOString().slice(0, 19) + 'Z' !== s) { return null; }
    return ms;
  }
  function uiValidUtcIso(s) {
    return uiParseUtcIsoMs(s) !== null;
  }
  function uiCleanSingleLine(s) {
    return typeof s === 'string' && s.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(s);
  }
  function uiValidDieId(s) {
    if (typeof s !== 'string' || !UI_HEX64_LOWER_RE.test(s)) { return false; }
    if (s === '0000000000000000000000000000000000000000000000000000000000000000') { return false; }
    for (var i = 0; i < 64; i += 8) { if (s.slice(i, i + 8) === 'ffffffff') { return false; } }
    return true;
  }
  function parseMaskInput(raw) {
    var s = String(raw || '').trim();
    if (!s) { return undefined; }
    if (/^0[xX][0-9a-fA-F]{1,8}$/.test(s)) { return parseInt(s.slice(2), 16); }
    if (/^(0|[1-9][0-9]{0,9})$/.test(s)) { return parseInt(s, 10); }
    return NaN;
  }
  function mediaKeepOffFromUI(groups) {
    var mko = {};
    if (groups.nvdec) {
      var elN = $('mko-nvdec');
      if (elN) { mko.nvdec = parseMaskInput(elN.value); }
    }
    if (groups.nvjpg_ofa) {
      var elJ = $('mko-nvjpg-ofa');
      if (elJ && elJ.value !== '') { mko.nvjpg_ofa = parseInt(elJ.value, 10); }
    }
    return mko;
  }
  function formatLoadedSweepForGroups(rec, g) {
    if (!rec) { return ''; }
    var out = {};
    if (rec.mode === 'owner_attestation' && typeof rec.attested_card === 'string') { out.attested_card = rec.attested_card; }
    if (typeof rec.die_id === 'string') { out.die_id = rec.die_id; }
    if (rec.mode === 'log' && typeof rec.log_sha256 === 'string') { out.log_sha256 = rec.log_sha256; }
    if (typeof rec.mode === 'string') { out.mode = rec.mode; }
    if (g.nvdec && rec.nvdec_mask !== undefined) { out.nvdec_mask = rec.nvdec_mask; }
    if (g.nvjpg_ofa && rec.nvjpg_ofa !== undefined) { out.nvjpg_ofa = rec.nvjpg_ofa; }
    if (typeof rec.sha256 === 'string') { out.sha256 = rec.sha256; }
    if (typeof rec.snapshot_sha256 === 'string') { out.snapshot_sha256 = rec.snapshot_sha256; }
    if (typeof rec.tool === 'string') { out.tool = rec.tool; }
    if (typeof rec.utc === 'string') { out.utc = rec.utc; }
    return JSON.stringify(out, null, 2);
  }
  function clearSweepUI() {
    loadedSweepFile = null;
    if ($('ms-file')) { $('ms-file').value = ''; }
    if ($('ms-json')) { $('ms-json').value = ''; }
    if ($('ms-status')) { $('ms-status').textContent = ''; }
  }
  /* Raw-text strictness shared by every sweep loader so JS agrees with the Python json loader (parse_json):
     no UTF-8 BOM, no duplicate keys at any depth, and no non-integer number tokens (2.0, 1e0). */
  function uiStrictSweepJsonProblem(text) {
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
  function mediaSweepFromUI() {
    var el = $('ms-json');
    if (!el) { return undefined; }
    var untrimmed = String(el.value || '');
    /* String.trim() drops U+FEFF too, so look for a BOM before trimming (the Python gates refuse one). */
    if (/^[\s\uFEFF]*\uFEFF/.test(untrimmed)) {
      if ($('ms-status')) { $('ms-status').textContent = 'Sweep JSON starts with a UTF-8 BOM (the Python gates refuse it).'; }
      return null;
    }
    var raw = untrimmed.trim();
    if (!raw) { return undefined; }
    var parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      if ($('ms-status')) { $('ms-status').textContent = 'Sweep JSON parse error: ' + e.message; }
      return null;
    }
    var strictProblem = uiStrictSweepJsonProblem(raw);
    if (strictProblem) {
      if ($('ms-status')) { $('ms-status').textContent = 'Sweep JSON ' + strictProblem + ' (the Python gates refuse it).'; }
      return null;
    }
    return parsed;
  }
  function loadSweepFile(file) {
    if (!file) { return; }
    var statusEl = $('ms-status');
    if (file.size > 4 * 1024 * 1024) {
      if (statusEl) { statusEl.textContent = 'Sweep file is over 4 MB; not loaded.'; }
      return;
    }
    var fr = new FileReader();
    fr.onload = function () {
      var buf = fr.result;
      var text;
      try {
        text = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8').decode(new Uint8Array(buf)) : String.fromCharCode.apply(null, new Uint8Array(buf));
      } catch (e) {
        if (statusEl) { statusEl.textContent = 'Could not decode sweep file as UTF-8.'; }
        return;
      }
      var obj;
      try {
        obj = JSON.parse(text);
      } catch (e) {
        if (statusEl) { statusEl.textContent = 'Sweep file is not valid JSON: ' + e.message; }
        return;
      }
      var strictProblem = uiStrictSweepJsonProblem(text);
      if (strictProblem) {
        if (statusEl) { statusEl.textContent = 'Sweep file ' + strictProblem + ' (the Python gates refuse it).'; }
        return;
      }
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        if (statusEl) { statusEl.textContent = 'Sweep file must contain a JSON object.'; }
        return;
      }
      var errs = [];
      if (obj.schema !== 'ga100-media-sweep-v1') { errs.push('schema must be ga100-media-sweep-v1'); }
      if (!uiValidDieId(obj.die_id)) { errs.push('die_id must be 64 lowercase hex (non-zero, no 0xffffffff word)'); }
      if (typeof obj.snapshot_sha256 !== 'string' || !UI_HEX64_LOWER_RE.test(obj.snapshot_sha256)) { errs.push('snapshot_sha256 must be 64 lowercase hex'); }
      var sweepUtcMs = uiParseUtcIsoMs(obj.utc);
      if (sweepUtcMs === null) {
        errs.push('utc must be YYYY-MM-DDTHH:MM:SSZ');
      } else {
        if (sweepUtcMs > Date.now() + UI_SWEEP_UTC_FUTURE_SKEW_MS) {
          errs.push('utc is in the future (more than 300s ahead of current UTC time)');
        }
        var snapUtcMs = (lastReport && lastReport.card && typeof lastReport.card.snapUtcMs === 'number') ? lastReport.card.snapUtcMs : null;
        if (snapUtcMs !== null && sweepUtcMs < snapUtcMs) {
          errs.push('utc is earlier than the snapshot UTC timestamp');
        }
      }
      if (!uiCleanSingleLine(obj.tool)) { errs.push('tool must be a non-empty single-line string'); }
      if (obj.mode === 'log') {
        if (typeof obj.log_sha256 !== 'string' || !UI_HEX64_LOWER_RE.test(obj.log_sha256)) { errs.push('log_sha256 must be 64 lowercase hex for mode "log"'); }
        if ((Object.prototype.hasOwnProperty.call(obj, 'attested_card') && obj.attested_card !== undefined) ||
            (Object.prototype.hasOwnProperty.call(obj, 'attestation_phrase') && obj.attestation_phrase !== undefined)) {
          errs.push('attested_card/attestation_phrase is forbidden for mode "log"');
        }
        if (Object.prototype.hasOwnProperty.call(obj, 'log_bytes') && (typeof obj.log_bytes !== 'number' || !Number.isInteger(obj.log_bytes) || obj.log_bytes < 0)) {
          errs.push('log_bytes must be a non-negative integer');
        }
        if (Object.prototype.hasOwnProperty.call(obj, 'log_path') && (!uiCleanSingleLine(obj.log_path) || obj.log_path !== obj.log_path.trim())) {
          errs.push('log_path must be a non-empty single-line path without surrounding whitespace');
        }
        var extraLog = Object.keys(obj).filter(function (k) { return UI_SWEEP_LOG_KEYS.indexOf(k) < 0 && k !== 'attested_card' && k !== 'attestation_phrase'; }).sort();
        if (extraLog.length) { errs.push('unknown key(s): ' + extraLog.join(', ')); }
      } else if (obj.mode === 'owner_attestation') {
        if (!uiCleanSingleLine(obj.attested_card) || obj.attested_card !== obj.attested_card.trim()) {
          errs.push('attested_card must be a non-empty single-line string without surrounding whitespace for mode "owner_attestation"');
        } else if (obj.attestation_phrase !== 'ACCEPT UNTESTED ' + obj.attested_card && obj.attestation_phrase !== 'I RAN THE SWEEP ' + obj.attested_card) {
          errs.push('attestation_phrase is required and must equal "ACCEPT UNTESTED " + attested_card (or the older "I RAN THE SWEEP " + attested_card) for mode "owner_attestation"');
        }
        if ((Object.prototype.hasOwnProperty.call(obj, 'log_sha256') && obj.log_sha256 !== undefined) ||
            (Object.prototype.hasOwnProperty.call(obj, 'log_bytes') && obj.log_bytes !== undefined) ||
            (Object.prototype.hasOwnProperty.call(obj, 'log_path') && obj.log_path !== undefined)) {
          errs.push('log_sha256/log_bytes/log_path is forbidden for mode "owner_attestation"');
        }
        var extraAtt = Object.keys(obj).filter(function (k) { return UI_SWEEP_ATTEST_KEYS.indexOf(k) < 0 && k !== 'log_sha256' && k !== 'log_bytes' && k !== 'log_path'; }).sort();
        if (extraAtt.length) { errs.push('unknown key(s): ' + extraAtt.join(', ')); }
      } else {
        errs.push('mode must be "log" or "owner_attestation"');
      }
      if (Object.prototype.hasOwnProperty.call(obj, 'note') && !uiCleanSingleLine(obj.note)) {
        errs.push('note must be a non-empty single-line string');
      }
      if (Object.prototype.hasOwnProperty.call(obj, 'journal_path') && (!uiCleanSingleLine(obj.journal_path) || obj.journal_path !== obj.journal_path.trim())) {
        errs.push('journal_path must be a non-empty single-line path without surrounding whitespace');
      }
      if (Object.prototype.hasOwnProperty.call(obj, 'nvdec_mask') &&
          (typeof obj.nvdec_mask !== 'number' || !Number.isInteger(obj.nvdec_mask) || obj.nvdec_mask < 0 || obj.nvdec_mask > 31)) {
        errs.push('nvdec_mask must be an integer 0..31');
      }
      if (Object.prototype.hasOwnProperty.call(obj, 'nvjpg_ofa') &&
          (typeof obj.nvjpg_ofa !== 'number' || !Number.isInteger(obj.nvjpg_ofa) || (obj.nvjpg_ofa !== 0 && obj.nvjpg_ofa !== 1))) {
        errs.push('nvjpg_ofa must be 0 or 1');
      }
      if (!Object.prototype.hasOwnProperty.call(obj, 'nvdec_mask') && !Object.prototype.hasOwnProperty.call(obj, 'nvjpg_ofa')) {
        errs.push('must provide at least one of nvdec_mask or nvjpg_ofa');
      }
      if (errs.length) {
        loadedSweepFile = null;
        if ($('ms-json')) { $('ms-json').value = ''; }
        if (statusEl) { statusEl.textContent = 'Invalid sweep file (generate with tools/burn/media_sweep.py): ' + errs.join('; '); }
        rerun();
        return;
      }
      sha256Hex(buf).then(function (digest) {
        var rec = {
          die_id: obj.die_id,
          mode: obj.mode,
          sha256: digest,
          snapshot_sha256: obj.snapshot_sha256,
          tool: obj.tool.trim(),
          utc: obj.utc
        };
        if (obj.mode === 'log') { rec.log_sha256 = obj.log_sha256; }
        else if (obj.mode === 'owner_attestation') { rec.attested_card = obj.attested_card; }
        if (typeof obj.nvdec_mask === 'number' && Number.isInteger(obj.nvdec_mask)) { rec.nvdec_mask = obj.nvdec_mask; }
        if (typeof obj.nvjpg_ofa === 'number' && Number.isInteger(obj.nvjpg_ofa)) { rec.nvjpg_ofa = obj.nvjpg_ofa; }
        loadedSweepFile = rec;
        var g = groupsFromUI();
        if (g.nvdec && rec.nvdec_mask !== undefined && $('mko-nvdec')) { $('mko-nvdec').value = '0x' + rec.nvdec_mask.toString(16); }
        if (g.nvjpg_ofa && (rec.nvjpg_ofa === 0 || rec.nvjpg_ofa === 1) && $('mko-nvjpg-ofa')) { $('mko-nvjpg-ofa').value = String(rec.nvjpg_ofa); }
        if ($('ms-json')) { $('ms-json').value = formatLoadedSweepForGroups(rec, g); }
        if (statusEl) { statusEl.textContent = 'Loaded ' + file.name + ' (sha256 ' + digest.slice(0, 12) + '...)'; }
        rerun();
      });
    };
    fr.onerror = function () { if (statusEl) { statusEl.textContent = 'The sweep file could not be read.'; } };
    fr.readAsArrayBuffer(file);
  }
  function syncMediaKeepOffUI() {
    var g = groupsFromUI();
    var anyExt = !!(g.sys_pipe || g.nvdec || g.nvjpg_ofa);
    var anyCore = !!(g.compute || g.memory || g.pcie);
    var sepNote = $('ext-sep-pass-note');
    var box = $('media-keep-off-box');
    var rowN = $('mko-nvdec-row');
    var rowJ = $('mko-nvjpg-ofa-row');
    if (sepNote) { sepNote.style.display = (anyExt && anyCore) ? '' : 'none'; }
    if (box) { box.style.display = (g.nvdec || g.nvjpg_ofa) ? '' : 'none'; }
    if (rowN) { rowN.style.display = g.nvdec ? '' : 'none'; }
    if (rowJ) { rowJ.style.display = g.nvjpg_ofa ? '' : 'none'; }
    if (loadedSweepFile && (g.nvdec || g.nvjpg_ofa) && $('ms-json')) {
      $('ms-json').value = formatLoadedSweepForGroups(loadedSweepFile, g);
    }
  }

  function banner(rep) {
    if (!rep.ok) {
      return '<div class="banner bad" role="alert"><strong>The read was not accepted.</strong>' + list(rep.errors) + '</div>';
    }
    var s = rep.planState;
    if (s === 'ok') {
      return '<div class="banner good"><strong>Plan ready: ' + rep.plan.records.length + ' record' + (rep.plan.records.length === 1 ? '' : 's') +
        ', rows ' + rep.plan.start + ' to ' + rep.plan.lastRow + '.</strong> The simulation passed. The words are under Records below. Check them with ffcalc and a second person before any burn.</div>';
    }
    if (s === 'noop') {
      return '<div class="banner good"><strong>Nothing to burn.</strong> Every ticked field already equals its target on this read.</div>';
    }
    if (s === 'none') {
      return '<div class="banner info"><strong>Decoded view only.</strong> A rows file has no defective masks, so there are no targets and no records.</div>';
    }
    if (s === 'sim-failed') {
      return '<div class="banner bad" role="alert"><strong>No records: the simulation failed.</strong>' + list(rep.simulation.errors) + '</div>';
    }
    return '<div class="banner bad" role="alert"><strong>No records.</strong> The page refuses to plan from this read:' + list(rep.refusals) + '</div>';
  }

  function readSection(rep) {
    var c = rep.card;
    var cov = rep.coverage;
    var rows = [];
    rows.push(['Format', esc(c.formatLabel)]);
    rows.push(['SKU', esc(FP.SKUS[rep.sku].label) + ' (' + esc(FP.SKUS[rep.sku].pci) + ', ' + FP.SKUS[rep.sku].gibPerFbp + ' GiB per FBP)' +
      (c.skuFromInput ? '' : ' <span class="muted">from the selector</span>')]);
    var covText = cov.state === 'complete' ? '<span class="ok">complete</span>: all ' + FP.N_FF_ROWS + ' FF rows (' + FP.FF_ROW_MIN + ' to ' + FP.FF_ROW_MAX + ') present'
      : cov.state === 'partial' ? '<span class="bad">partial</span>: ' + cov.missing + ' of ' + FP.N_FF_ROWS + ' FF rows missing'
        : '<span class="bad">not read</span>';
    rows.push(['FF rows', covText]);
    if (c.rows) {
      rows.push(['Used FF rows', String(rep.used) + (rep.lastUsed !== null ? ', last used row ' + rep.lastUsed : '')]);
      if (rep.appendable !== undefined) {
        rows.push(['Blank rows after the last used row', String(rep.appendable) + (rep.blank !== rep.appendable ? ' <span class="muted">(' + rep.blank + ' blank in all, the way ffcalc counts)</span>' : '')]);
      }
    }
    if (rep.liveChecked && rep.liveChecked.length) {
      rows.push(['Live masks against the FF rows', '<span class="ok">' + rep.liveChecked.length + ' fields match</span>']);
    }
    var body = '<dl class="kv">' + rows.map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('') + '</dl>';
    if (rep.notes.length) { body += list(rep.notes, 'notes'); }
    return section('The read', body, 'sec-read');
  }

  function computeSection(rep) {
    var a = rep.analysis;
    if (!a || !a.sm) { return ''; }
    var sm = a.sm;
    if (!sm.now && !sm.ceiling) {
      return section('Compute', '<p class="muted">The GPC and TPC masks are not in this read.</p>');
    }
    var head = '<tr><th>GPC</th><th>SM now</th><th>SM ceiling</th><th>State</th></tr>';
    var body = '';
    for (var i = 0; i < 8; i++) {
      var st = [];
      if (sm.gpcDefective && sm.gpcDefective[i]) { st.push('<span class="bad">marked defective, stays off</span>'); }
      else if (sm.gpcDisabledNow && sm.gpcDisabledNow[i]) { st.push('off now, can come back'); }
      body += '<tr><td>' + i + '</td><td>' + (sm.now ? sm.now.perGpc[i] : '?') + '</td><td>' + (sm.ceiling ? sm.ceiling.perGpc[i] : '?') + '</td><td>' + (st.join(', ') || '<span class="muted">on</span>') + '</td></tr>';
    }
    body += '<tr class="total"><td>All</td><td>' + (sm.now ? sm.now.total : '?') + '</td><td>' + (sm.ceiling ? sm.ceiling.total : '?') + '</td><td></td></tr>';
    var html = '<p class="lede">SM now <strong>' + (sm.now ? sm.now.total : '?') + '</strong>, ceiling <strong>' + (sm.ceiling ? sm.ceiling.total : '?') +
      '</strong>. 8 GPCs of 8 TPCs of 2 SMs; a disabled GPC gives 0. The ceiling keeps every GPC and TPC marked defective off.</p>';
    html += '<div class="scroll"><table class="num">' + head + body + '</table></div>';
    if (sm.fused) {
      html += '<p class="muted">SM now uses the status registers, as ffcalc does. The fused masks alone give ' + sm.fused.total + ' SMs (the difference is usually the RECONFIG override).</p>';
    }
    return section('Compute', html, 'sec-compute');
  }

  function memorySection(rep) {
    var a = rep.analysis;
    if (!a || !a.fbp) { return ''; }
    var f = a.fbp;
    var html = '<dl class="kv">';
    html += '<dt>FBPs active now</dt><dd>' + (f.nowActive !== undefined ? f.nowActive + ' of 12, ' + f.nowGib + ' GiB (FBP disable ' + hp(f.nowMask) + ')' : '<span class="muted">unknown</span>') + '</dd>';
    html += '<dt>FBPs active after (target)</dt><dd>' + (f.ceilActive !== undefined ? f.ceilActive + ' of 12, ' + f.ceilGib + ' GiB (FBP defective ' + hp(f.defMask) + ')' : '<span class="muted">unknown</span>') + '</dd>';
    html += '</dl>';
    var cls = { '80gb': 'good', dud64: 'info', na: 'info', pairs: 'warn', other: 'warn', unknown: 'info' }[a.layout.verdict] || 'info';
    html += '<div class="banner ' + cls + ' small">' + esc(a.layout.text) + '</div>';
    html += '<p class="muted">FBP n owns bits 2n and 2n+1 of the FBIO, FBPA and ROP_L2 masks. The pair expansion of the FBP mask is what each of them should equal.</p>';
    html += '<div class="scroll"><table><tr><th>Mask</th><th>Now</th><th>FBP now, paired</th><th>Match</th><th>Target</th><th>FBP target, paired</th><th>Match</th></tr>';
    a.masks.now.forEach(function (m, i) {
      var t = a.masks.target[i];
      html += '<tr><td>' + esc(m.name) + '</td><td>' + hp(m.value) + '</td><td>' + hp(m.expected) + '</td><td>' + yesno(m.equal) + '</td><td>' + hp(t.value) + '</td><td>' + hp(t.expected) + '</td><td>' + yesno(t.equal) + '</td></tr>';
    });
    html += '</table></div>';
    return section('Memory', html, 'sec-memory');
  }

  function pcieSection(rep) {
    if (!rep.pcie) { return ''; }
    var html = '<p class="muted">The lab\'s measured fuse locations. A cleared field reads 0. The planner clears bit 9 of chain 2 block 39 and leaves bit 1 as it is (bit 1 does nothing for the Gen3 speed disable).</p>';
    html += '<div class="scroll"><table><tr><th>Field</th><th>Fuse location</th><th>FF rows say</th><th>Live register</th><th>Target</th></tr>';
    rep.pcie.forEach(function (p) {
      var tgt = rep.targets && rep.targets[p.key] !== undefined ? String(rep.targets[p.key]) : '<span class="muted">not planned</span>';
      var live = p.live === null ? '<span class="muted">not in the read</span>' : String(p.live) + ' <span class="muted">(' + esc(p.reg) + ' = ' + esc(FP.hex(p.liveRaw, 8)) + ')</span>';
      var ff = p.ff === null ? '<span class="muted">unknown</span>' : (p.ff ? '1 (set)' : '0 (cleared)');
      html += '<tr><td>' + esc(p.name) + '</td><td>' + esc(p.loc) + '</td><td>' + ff + '</td><td>' + live + '</td><td>' + tgt + '</td></tr>';
    });
    html += '</table></div>';
    if (rep.magicFromRows !== undefined || rep.magicLive !== undefined) {
      html += '<p>PCIE_MAGIC_BITS_D, the whole register: from the FF rows (block47 &lt;&lt; 22) | (block46 &lt;&lt; 6) = ' +
        (rep.magicFromRows !== undefined ? h(rep.magicFromRows, 8) : '<span class="muted">unknown</span>') +
        (rep.magicLive !== undefined ? ', live ' + h(rep.magicLive, 8) : '') + '. Stock reads <code>0x16680000</code>; with bit 25 cleared <code>0x14680000</code>. This page never rewrites the whole word.</p>';
    }
    return section('PCIe link speed', html, 'sec-pcie');
  }

  function recordsSection(rep) {
    if (rep.planState !== 'ok') { return ''; }
    var p = rep.plan;
    var html = '<p class="lede">Rows ' + p.start + ' to ' + p.lastRow + ', in this order: compute with the GPC block (chain 1 block 8) last, memory with the FBP block (chain 1 block 19) last, then PCIe. ' +
      p.remaining + ' blank FF rows remain after the plan. Each word replaces a whole 16-bit block; every other bit of the block keeps its current value.</p>';
    var lastGroup = null;
    p.records.forEach(function (r, i) {
      if (r.placedIn !== lastGroup) {
        html += '<h3>' + esc(FP.GROUPS[r.placedIn].label) + '</h3>';
        lastGroup = r.placedIn;
      }
      var ch = bitRuns(r.changes).map(function (g) {
        var a = g[0];
        var z = g[g.length - 1];
        var blockBits = g.length > 1 ? 'bits ' + a.bit + ' to ' + z.bit : 'bit ' + a.bit;
        var wide = FP.BY_KEY[a.field].width > 1;
        var fieldBits = !wide ? '' : (g.length > 1 ? ' bits ' + a.fieldBit + ' to ' + z.fieldBit : ' bit ' + a.fieldBit);
        return '<li>' + blockBits + ': ' + a.from + ' to ' + a.to + ', ' + esc(a.fieldName) + fieldBits + '</li>';
      }).join('');
      html += '<div class="rec"><div class="rec-head"><span class="rec-n">' + (i + 1) + '</span><span>Row <strong>' + r.row + '</strong></span>' +
        '<span class="word"><code>' + esc(FP.hexU(r.word, 8)) + '</code></span></div>' +
        '<div class="rec-body">Chain ' + r.chain + ' block ' + r.block + ': ' + h(r.oldValue, 4) + ' to ' + h(r.newValue, 4) +
        '<ul class="bits">' + ch + '</ul></div></div>';
    });
    html += '<div class="export"><button id="copy" class="primary">Copy plan as JSON</button> <span id="copied" class="muted" aria-live="polite"></span>' +
      '<p class="muted">ffcalc\'s plan format (<code>burn</code> list with row, chain, block, old, new, record, fields). Save it as plan.json and check it against the same read: <code>python3 -m ffcalc sim card.json plan.json</code>.</p>' +
      '<textarea id="planjson" readonly spellcheck="false"></textarea></div>';
    return section('Records', html, 'sec-records');
  }

  function decodedSection(rep) {
    if (!rep.decoded || !rep.decoded.length) { return ''; }
    var html = '<details><summary>' + rep.decoded.length + ' FF record' + (rep.decoded.length === 1 ? '' : 's') + ' on the card</summary>';
    html += '<div class="scroll"><table class="num"><tr><th>Row</th><th>Word</th><th>Chain</th><th>Block</th><th>Data</th><th>State</th></tr>';
    rep.decoded.forEach(function (r) {
      html += '<tr><td>' + r.row + '</td><td>' + h(r.word, 8) + '</td><td>' + r.chain + '</td><td>' + r.block + '</td><td>' + h(r.data, 4) + '</td><td>' +
        (r.supersededBy ? '<span class="muted">replaced by row ' + r.supersededBy + '</span>' : 'in force') + '</td></tr>';
    });
    if (rep.bit5) {
      html += '<tr class="badrow"><td>' + rep.bit5.row + '</td><td>' + h(rep.bit5.word, 8) + '</td><td colspan="4">bit 5 set: not an FF record</td></tr>';
    }
    html += '</table></div>';
    if (rep.current) {
      html += '<h3>Fields decoded from the FF rows</h3><p class="muted">A block with no record decodes as 0 here; on a card its value then comes from the regular fuse rows.</p>';
      html += '<div class="scroll"><table><tr><th>Field</th><th>Location</th><th>Value</th></tr>';
      FP.FIELDS.forEach(function (f) {
        html += '<tr><td>' + esc(f.name) + '</td><td>chain ' + f.chain + ' bits ' + f.bit + ' to ' + (f.bit + f.width - 1) + '</td><td>' + hp(rep.current[f.key]) + '</td></tr>';
      });
      html += '</table></div>';
    }
    html += '</details>';
    return section('FF records on the card', html, 'sec-decoded');
  }

  /* Consecutive changed bits of one field, same direction, become one line. */
  function bitRuns(changes) {
    var runs = [];
    changes.forEach(function (c) {
      var cur = runs[runs.length - 1];
      var prev = cur && cur[cur.length - 1];
      if (prev && prev.field === c.field && prev.bit + 1 === c.bit && prev.fieldBit + 1 === c.fieldBit && prev.from === c.from) {
        cur.push(c);
      } else {
        runs.push([c]);
      }
    });
    return runs;
  }

  function render(rep) {
    lastReport = rep;
    var out = banner(rep);
    if (rep.ok) {
      if (rep.warnings.length) {
        out += '<div class="banner warn"><strong>Warnings</strong>' + list(rep.warnings) + '</div>';
      }
      out += readSection(rep) + computeSection(rep) + memorySection(rep) + pcieSection(rep) + recordsSection(rep) + decodedSection(rep);
    }
    $('out').innerHTML = out;
    if (rep.planState === 'ok') {
      var json = FP.exportPlan(rep);
      $('planjson').value = json;
      $('copy').addEventListener('click', function () { copyText(json); });
    }
  }

  function copyText(text) {
    var done = function (ok) { $('copied').textContent = ok ? 'Copied.' : 'Copy failed: select the text below and copy it.'; };
    try {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallbackCopy()); });
        return;
      }
    } catch (e) { /* fall through */ }
    done(fallbackCopy());
  }
  function fallbackCopy() {
    var ta = $('planjson');
    ta.focus();
    ta.select();
    try { return document.execCommand('copy'); } catch (e) { return false; }
  }

  function analyze() {
    var text = $('input').value;
    if (!text.trim()) { $('out').innerHTML = ''; lastReport = null; return; }
    var rep;
    try {
      var g = groupsFromUI();
      var runOpts = { sku: $('sku').value, groups: g };
      if (g.nvdec || g.nvjpg_ofa) {
        runOpts.media_keep_off = mediaKeepOffFromUI(g);
        var ms = mediaSweepFromUI();
        if (ms !== undefined) { runOpts.media_sweep = ms; }
      }
      rep = FP.run(text, runOpts);
    } catch (e) {
      rep = { ok: false, errors: ['Unexpected error while reading the input: ' + (e && e.message ? e.message : e)], refusals: [], warnings: [], notes: [] };
    }
    render(rep);
  }
  function rerun() { if ($('input').value.trim()) { analyze(); } }

  function loadFile(file) {
    if (!file) { return; }
    if (file.size > 4 * 1024 * 1024) { $('out').innerHTML = '<div class="banner bad">That file is over 4 MB, which is far larger than any card read. Not loaded.</div>'; return; }
    var fr = new FileReader();
    fr.onload = function () { $('input').value = String(fr.result); analyze(); };
    fr.onerror = function () { $('out').innerHTML = '<div class="banner bad">The file could not be read.</div>'; };
    fr.readAsText(file);
  }

  function init() {
    buildGroups();
    $('go').addEventListener('click', analyze);
    $('sku').addEventListener('change', rerun);
    $('clear').addEventListener('click', function () { $('input').value = ''; $('file').value = ''; if ($('mko-nvdec')) { $('mko-nvdec').value = ''; } if ($('mko-nvjpg-ofa')) { $('mko-nvjpg-ofa').value = ''; } clearSweepUI(); $('out').innerHTML = ''; lastReport = null; });
    $('file').addEventListener('change', function (e) { loadFile(e.target.files && e.target.files[0]); });
    $('input').addEventListener('paste', function () { setTimeout(analyze, 0); });
    var drop = $('drop');
    ['dragenter', 'dragover'].forEach(function (ev) {
      drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); });
    });
    ['dragleave', 'drop'].forEach(function (ev) {
      drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); });
    });
    drop.addEventListener('drop', function (e) {
      var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) { loadFile(f); } else if (e.dataTransfer) { $('input').value = e.dataTransfer.getData('text'); analyze(); }
    });
  }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
