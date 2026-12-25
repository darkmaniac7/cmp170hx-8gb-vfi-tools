import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "cimp"))
import cimp_observer as obs


class TestBootEvidence(unittest.TestCase):
    def test_power_on_time_belongs_to_one_open_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "boot-01.out").write_text(
                "cycle (ipmi): clean shutdown 10:00:00\nPOWER STILL ON: stop\npower on 10:00:15\n"
                "cycle (ipmi): clean shutdown 10:01:00\ncycle clock: request 500 cause=cycle_command\n"
                "power on 10:00:59\ncycle clock: power_on 520\n"
                "cycle (ipmi): clean shutdown 10:02:00\npower on 10:01:59\n"
                "cycle (ipmi): clean shutdown 10:03:00\ncycle clock: request 700 cause=cycle_command\n"
                "power on 10:03:04\ncycle clock: power_on 699\n"
                "cycle (ipmi): clean shutdown 23:59:58\npower on 00:00:01\n"
                "cycle (ipmi): clean shutdown 10:00:00\ncycle clock: request ? cause=cycle_command\n"
                "power on 10:00:30\n"
            )
            snap = obs.scan(root)
            self.assertEqual(snap["power_seconds"], [20, 3])
            self.assertEqual(snap["startup_seconds"], [20, 3])
            cycles = snap["attempts"][0]["cycles"]
            self.assertEqual([c["request_to_on_s"] for c in cycles], [None, 20, None, None, 3, None])
            self.assertEqual(cycles[1]["power_clock"], "monotonic")
            self.assertEqual(cycles[4]["power_clock"], "wall")

    def test_controller_clock_and_cause_are_attached_to_the_same_request(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "boot-01.out").write_text(
                "cycle (wol): clean shutdown 23:59:50\n"
                "cycle clock: request 750 cause=force_option\n"
                "power on (Wake-on-LAN) 00:00:05\ncycle clock: power_on 765\n"
                "bench up 7s\ncycle clock: ssh_ready 799\n"
                "bench up 9s boot_id aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
                "cycle (manual): clean shutdown 00:01:00\n"
                "cycle clock: request 820 cause=cycle_command\n"
                "bench up 5s\ncycle clock: ssh_ready 910\n"
            )
            snap = obs.scan(root)
            self.assertIn("cycles", snap["attempts"][0])
            first, second = snap["attempts"][0]["cycles"]
            self.assertEqual((first["cause"], first["cause_line"], first["ready_line"]), ("force_option", 2, 5))
            self.assertEqual((first["request_to_ssh_s"], first["power_on_to_ssh_s"]), (49, 34))
            self.assertEqual((second["request_to_ssh_s"], second["power_on_to_ssh_s"]), (90, None))
            self.assertEqual(snap["ssh_ready_seconds"], [49, 90])
            self.assertIn("139 seconds", obs.statements(snap)["readiness"])

    def test_history_distinguishes_readiness_from_timing_and_cause(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "boot-02.out").write_text(
                "NOCYCLE=auto: bench needs fresh power cycle (CYCLE:LINKDOWN)\n"
                "cycle (ipmi): clean shutdown 10:00:00\npower on 10:00:30\nbench up 13s\n"
                "cycle (ipmi): clean shutdown 10:01:00\n"
                "cycle clock: request 500 cause=followup_policy\n"
                "bench up 4s\ncycle clock: ssh_ready 499\n"
                "cycle (ipmi): clean shutdown 10:02:00\n"
                "bench never came up: stop\n"
                "bench up 1s boot_id aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
            )
            snap = obs.scan(root)
            self.assertIn("cycles", snap["attempts"][0])
            a, b, c = snap["attempts"][0]["cycles"]
            self.assertEqual((a["cause"], a["cause_line"], a["ready_line"]), ("preflight_link", 1, 4))
            self.assertEqual((b["cause"], b["ready_line"]), ("followup_policy", 7))
            self.assertEqual((c["cause"], c["ready_line"]), ("unknown", None))
            self.assertEqual(snap["ssh_ready_seconds"], [])
            self.assertEqual(snap["counts"]["ssh_observed"], 2)

    def test_december_preflight_reason_survives_new_controller_stamp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i, (condition, cause) in enumerate([
                ("NODECODE", "preflight_decode"), ("GFW=0x00000001", "preflight_firmware"),
                ("LINKDOWN", "preflight_link"), ("UNRECOGNIZED", "preflight"),
            ], 1):
                with self.subTest(condition=condition):
                    p = root / f"boot-{i:02d}.out"
                    p.write_text(f"boot reuse: bench GPU not clean ({condition}); running power cycle\n"
                                 "cycle (ipmi): clean shutdown 01:02:03\ncycle clock: request 88 cause=preflight\n")
                    a = next(a for a in obs.scan(root)["attempts"] if a["source"] == p.name)
                    self.assertEqual((a["cycles"][0]["cause"], a["cycles"][0]["cause_line"]), (cause, 1))

    def test_one_source_per_attempt_and_contiguous_boot_ids(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run = root / "run-one"
            run.mkdir()
            a, b = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
            first = "cycle (ipmi): clean shutdown 23:59:50\npower off confirmed by BMC; waiting 15s\npower on 00:00:10\nbench up 20s boot_id " + a + "\n"
            (run / "boot-01.log").write_text(first)
            (run / "boot-01.out").write_text(first)
            (run / "boot-02.out").write_text("cycle (ipmi): clean shutdown 00:01:10\nbench up 8s boot_id " + a + "\n")
            (run / "boot-03.out").write_text("bench up 9s boot_id " + b + "\n")
            (run / "boot-05.log").write_text("SHOT n=0 kind=lost | lost\nSTOP: operator stop\n")
            result = obs.scan(root)
            s = result["counts"]
            self.assertEqual((s["attempts"], s["requests"], s["starts"], s["off"], s["changed"], s["same_after_request"]), (4, 2, 1, 1, 1, 1))
            self.assertEqual((s["drops"], s["stops"], s["missing_id"]), (1, 1, 1))
            self.assertNotIn(a, json.dumps(result))
            self.assertEqual(result["power_seconds"], [20])

    def test_incomplete_lines_and_separate_runs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for run in ("a", "b"):
                p = root / run
                p.mkdir()
                (p / "boot-01.log").write_text("STOP: half a line")
            self.assertEqual(obs.scan(root)["counts"]["stops"], 0)

    def test_model_stream_accepts_complete_known_selections_only(self):
        def chunk(content):
            return "data: " + json.dumps({"choices": [{"delta": {"content": content}}]}) + "\n\n"
        wire = (chunk('{"sections":["vol') + chunk('ume","volume",') + chunk('"missing"]}') + "data: [DONE]\n\n").encode()
        self.assertEqual(list(obs.selections(io.BytesIO(wire), {"volume", "missing"})), ["volume", "missing"])
        with self.assertRaises(ValueError):
            list(obs.selections(io.BytesIO(chunk('{"sections":["volume"]}').encode()), {"volume"}))
        with self.assertRaises(ValueError):
            list(obs.selections(io.BytesIO((chunk('{"sections":["unknown"]}') + "data: [DONE]\n").encode()), {"volume"}))

    def test_startup_cost_and_reuse_refusal_do_not_count_as_second_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("campaign-run", "unrelated"):
                folder = root / name
                folder.mkdir()
                (folder / "boot-01.out").write_text(
                    "cycle (ipmi): clean shutdown 10:00:00\npower on 10:00:20\n"
                    "NOCYCLE=auto: unsafe/ambiguous bench state; refusing power cycle: stop\n"
                )
            data = obs.scan(root, "campaign-")
            self.assertEqual(data["startup_seconds"], [20])
            self.assertEqual(data["counts"]["requests"], 1)
            self.assertEqual(data["counts"]["stops"], 1)
            self.assertIn("20 seconds", obs.statements(data)["startup"])

    def test_failed_model_edit_preserves_previous_revision(self):
        from unittest.mock import patch

        class Reply(io.BytesIO):
            status = 200

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "boot-01.log").write_text("STOP: private diagnostic text\n")
            app = obs.Observer(root, root / "reports", "http://localhost:8002/v1", "local")
            with patch.object(obs.http.client, "HTTPConnection") as transport:
                connection = transport.return_value
                delta = json.dumps({"choices": [{"delta": {"content": '{"sections":["volume","stops","missing"]}'}}]})
                message = ("data: " + delta + "\n").encode()
                connection.getresponse.return_value = Reply(message + b"data: [DONE]\n")
                app.review(obs.scan(root))
                self.assertEqual(app.state, "Saved")
                self.assertNotIn("private diagnostic", connection.request.call_args.kwargs["body"])
                revision = app.report
                connection.getresponse.return_value = Reply(message)
                app.review(obs.scan(root))
                self.assertEqual(app.state, "Review failed")
                self.assertEqual(app.report, revision)
            saved, = (root / "reports").glob("*.json")
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(saved.read_text()), revision)

    def test_saved_report_keeps_cycle_cause_and_readiness_when_model_selects_other_facts(self):
        from unittest.mock import patch

        class Reply(io.BytesIO):
            status = 200

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "boot-01.out").write_text("cycle (ipmi): clean shutdown 01:10:00\nbench up 12s\n")
            snap = obs.scan(root)
            facts = obs.statements(snap)
            app = obs.Observer(root, root / "reports", "http://localhost:8002/v1", "local")
            delta = json.dumps({"choices": [{"delta": {"content": '{"sections":["volume","power","identity"]}'}}]})
            with patch.object(obs.http.client, "HTTPConnection") as transport:
                transport.return_value.getresponse.return_value = Reply(f"data: {delta}\ndata: [DONE]\n".encode())
                app.review(snap)
            self.assertEqual(app.state, "Saved")
            self.assertEqual(app.report["paragraphs"], [facts[k] for k in ("reasons", "readiness", "volume", "power", "identity")])


class ObserverHiddenTabPollingTests(unittest.TestCase):
    def test_observer_html_pauses_polling_while_hidden_and_refreshes_on_return(self):
        import re as _re
        import shutil as _shutil
        import subprocess as _sub

        node = _shutil.which("node")
        self.assertIsNotNone(node, "node required to execute observer.html polling script")
        html_path = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "observer.html"
        html = html_path.read_text(encoding="utf-8")
        m = _re.search(r"<script>(.*)</script>", html, _re.S)
        self.assertIsNotNone(m, "missing <script> in observer.html")
        js_body = m.group(1)

        harness_head = """
const assert = require("assert");
const listeners = {};
const elements = new Proxy({}, {
  get(t, k) {
    if (!(k in t)) {
      t[k] = { textContent: "", value: "all", disabled: false, replaceChildren() {}, onchange: null, onclick: null };
    }
    return t[k];
  }
});
global.document = {
  hidden: false,
  getElementById(id) { return elements[id]; },
  createElement(tag) { return { tag, textContent: "", className: "", append(..._a) {} }; },
  addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
};
let nextTid = 1;
const timers = new Map();
global.setTimeout = (fn, ms) => { const id = nextTid++; timers.set(id, { fn, ms }); return id; };
global.clearTimeout = (id) => { timers.delete(id); };

let fetchCount = 0;
let currentState = "Reviewing";
let holdResolve = null;
global.fetch = (url) => {
  assert.strictEqual(url, "/api/state");
  fetchCount += 1;
  const makeResp = () => ({
    ok: true,
    async json() {
      return {
        model: "test", state: currentState, draft: [], report: null, activity: [],
        run: { name: "r1" }, attempts: [],
        counts: { attempts: 1, held: 0, partial: 0, clean: 0, poisoned: 0, lost: 0, power_cycles: 0 },
      };
    },
  });
  if (holdResolve === "PENDING") {
    return new Promise((res) => { holdResolve = () => res(makeResp()); });
  }
  return Promise.resolve(makeResp());
};
"""
        harness_tail = """
(async () => {
  await new Promise((r) => setImmediate(r));
  // 1. Initial visible load fetched once and scheduled 250ms poll for Reviewing
  assert.strictEqual(fetchCount, 1);
  assert.strictEqual(timers.size, 1);
  assert.strictEqual([...timers.values()][0].ms, 250);

  // 2. Hide tab: pending timer MUST be cleared and zero fetches occur while hidden
  document.hidden = true;
  for (const fn of (listeners.visibilitychange || [])) fn();
  assert.strictEqual(timers.size, 0, "timer must be cleared when hidden");
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(fetchCount, 1, "no fetch while hidden");

  // 3. Server finishes review in background while tab is hidden, then user returns:
  //    visibilitychange MUST trigger an immediate /api/state refresh and resume polling.
  currentState = "Watching";
  document.hidden = false;
  for (const fn of (listeners.visibilitychange || [])) fn();
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(fetchCount, 2, "must refresh immediately when visible again");
  assert.strictEqual(timers.size, 1);
  assert.strictEqual([...timers.values()][0].ms, 2500);

  // 4. In-flight fetch completes while hidden -> must NOT schedule next timer
  holdResolve = "PENDING";
  const pendingFn = [...timers.values()][0].fn;
  timers.clear();
  const p = pendingFn();
  assert.strictEqual(fetchCount, 3);
  document.hidden = true;
  for (const fn of (listeners.visibilitychange || [])) fn();
  holdResolve();
  holdResolve = null;
  await p;
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(timers.size, 0, "completing fetch while hidden must not schedule timer");

  // 5. Return to visible while another fetch is in-flight -> queued immediate refresh runs once done
  holdResolve = "PENDING";
  document.hidden = false;
  for (const fn of (listeners.visibilitychange || [])) fn();
  assert.strictEqual(fetchCount, 4);
  document.hidden = true;
  for (const fn of (listeners.visibilitychange || [])) fn();
  document.hidden = false;
  for (const fn of (listeners.visibilitychange || [])) fn();
  holdResolve();
  holdResolve = null;
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(fetchCount, 5, "pendingVisibleRefresh must fire once in-flight completes");
  console.log("OBSERVER_VISIBILITY_JS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        script = "\n".join([harness_head, js_body, harness_tail])
        p = _sub.run([node, "-e", script], capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OBSERVER_VISIBILITY_JS_OK", p.stdout)



class TestObserverSinglePaneTelemetry(unittest.TestCase):
    def test_hunt_shots_jsonl_and_adaptive_state_ingestion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run = root / "aio-adaptive-20261206T081200"
            run.mkdir()
            (run / "hunt-plan-adaptive.json").write_text(json.dumps({
                "phase": "adaptive", "fast_shot": True,
                "adaptive": {"mode": "turbo", "min_v": 338, "max_v": 410, "die_id_sha256": "a1b2c3d4e5f60708"},
            }), encoding="utf-8")
            (run / "adaptive-state.json").write_text(json.dumps({
                "mode": "turbo", "phase": "seed_1d", "min_v": 338, "max_v": 410,
                "d_card_mv": -51.5, "fast_shot": True, "die_id_sha256": "a1b2c3d4e5f60708",
                "boot_id": "12345678-1234-1234-1234-123456789abc",
            }), encoding="utf-8")
            (run / "shots.jsonl").write_text("\n".join([
                json.dumps({"shot_n": 1, "ts": "2026-12-06T08:12:04Z", "phase": "calibrate", "v_mv": 405, "pw_us": 198, "delay_us": 117, "trough_mv": 388, "temp_raw": 352, "fast_shot": True, "outcome": "under"}),
                json.dumps({"shot_n": 2, "ts": "2026-12-06T08:12:06Z", "phase": "seed_1d", "v_mv": 364, "pw_us": 198, "delay_us": 117, "trough_mv": 304, "temp_raw": 355, "fast_shot": True, "outcome": "lost", "notes": "linkdrop"}),
                json.dumps({"shot_n": 3, "ts": "2026-12-06T08:12:09Z", "phase": "seed_1d", "v_mv": 366, "pw_us": 198, "delay_us": 117, "trough_mv": 314, "temp_raw": 358, "fast_shot": True, "outcome": "poisoned", "notes": "FUSECTRL BADF"}),
                json.dumps({"shot_n": 4, "ts": "2026-12-06T08:12:12Z", "phase": "seed_1d", "v_mv": 369, "pw_us": 198, "delay_us": 117, "trough_mv": 312, "temp_raw": 360, "fast_shot": True, "outcome": "goldilocks", "shots_per_sec": 1.5}),
            ]) + "\n", encoding="utf-8")
            (run / "adaptive-win.json").write_text(json.dumps({
                "base_mv": 746, "trough_mv": 312, "boot_temp_raw": 360,
                "die_id_sha256": "a1b2c3d4e5f60708", "die_verified": True, "tag": "card c1",
                "timestamp": "2026-12-06T08:12:12Z", "shots_this_boot": 4, "total_shots": 4,
                "shot": {"v_dip_mv": 369, "pw_us": 198, "delay_us": 117, "regime": "fast_single", "phase": "seed_1d", "fast": 1},
                "regs": {"DSOV": "0x00000000", "CRC": "0x00000055", "GFW": "0x000003ff"},
            }), encoding="utf-8")
            (run / "run.log").write_text(
                "######## RUN adaptive: adaptive turbo, card c1 2026-12-06T08:12:00Z\n"
                "HOLD SEEN 08:12:12: card c1 is held in the goldilocks state\n"
                "######## RUN stopped: GOLDILOCKS HELD after 1 boots 08:12:12\n",
                encoding="utf-8",
            )

            snap = obs.scan(root)
            h = snap["hunt"]
            self.assertEqual(h["mode"], "turbo")
            self.assertTrue(h["fast_shot"])
            self.assertEqual(h["mode_badge"], "fast-shot")
            self.assertEqual(h["kpis"]["total_shots"], 4)
            self.assertEqual(h["kpis"]["holds"], 1)
            self.assertEqual(h["kpis"]["poisons"], 1)
            self.assertEqual(h["kpis"]["reboots"], 1)
            self.assertEqual(h["kpis"]["no_effect"], 1)
            self.assertEqual(h["kpis"]["best_trough_mv"], 304)
            self.assertEqual(h["kpis"]["latest_temp_raw"], 360)
            self.assertEqual(h["kpis"]["shots_per_sec"], 1.5)
            self.assertEqual(snap["bench"]["card"], "c1")
            self.assertEqual(snap["bench"]["active_run"]["elapsed_s"], 12)
            self.assertEqual(snap["pipeline"]["current_stage"], 5)
            codes = {p["code"] for p in snap["bench"]["safety_pills"]}
            self.assertIn("HOLD", codes)
            # Raw boot_id UUID from adaptive-state.json must not leak
            self.assertNotIn("12345678-1234-1234-1234-123456789abc", json.dumps(snap))

    def test_boot_log_shot_and_trace_extraction_without_shots_jsonl(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run = root / "a9-trough-maiden-20261205T165014"
            run.mkdir()
            (run / "boot-01.log").write_text(
                "card 0000:01:00.0 gfw=0xff pico=/dev/serial/by-id/usb-Raspberry_Pi_Pico_AABBCCDDEEFF-if00\n"
                "0000:01:00.0 driver=pci-stub verdict: under/stock (DSOV=1)\n"
                "  SM now=70 ceiling=108 aliases_zero=4/17\n"
                "IDENTITY OK: card c2\n"
                "START temp_raw=351 16:52:33\n"
                "ADAPTIVE START tag=card c2 mode=trough floor=338 min_v=338 max_v=450 fast_shot=0\n"
                "trace step 0 v=412 td=62 pw=198 vr=750 f=0: {'n': 7128, 'base_mv': 747, 'trough_mv': 361}\n"
                "SHOT n=0 step=0 v=412 td=62 np=1 pw=198 vr=750 fast=0 delay=117 kind=under DSOV=0x00000001 | under\n"
                "ADAPT n=1 regime=slow_edge phase=calibrate arm=117/198 v=412 outcome=under trough=361 base=747 boot_temp=351 reason=calibrated_d=-51.0\n"
                "trace step 1 v=388 td=62 pw=198 vr=750 f=0: {'n': 7115, 'base_mv': 746, 'trough_mv': 334}\n"
                "SHOT n=1 step=1 v=388 td=62 np=1 pw=198 vr=750 fast=0 delay=117 kind=goldilocks DSOV=0x00000000 | GOLDILOCKS\n"
                "ADAPT n=2 regime=slow_edge phase=slow_cliff arm=117/198 v=388 outcome=goldilocks trough=334 base=746 boot_temp=355 reason=goldilocks_held\n"
                ">>> GOLDILOCKS HELD on card c2 at adaptive shot 2\n",
                encoding="utf-8",
            )

            snap = obs.scan(root)
            h = snap["hunt"]
            self.assertEqual(h["mode"], "trough")
            self.assertEqual(h["mode_badge"], "standard")
            self.assertEqual(h["kpis"]["total_shots"], 2)
            self.assertEqual(h["kpis"]["holds"], 1)
            self.assertEqual(h["kpis"]["best_trough_mv"], 334)
            self.assertEqual(h["kpis"]["latest_temp_raw"], 355)
            self.assertEqual(h["shots"][0]["phase"], "calibrate")
            self.assertEqual(h["shots"][1]["outcome"], "HOLD")
            self.assertEqual(snap["bench"]["bdf"], "0000:01:00.0")
            self.assertEqual(snap["bench"]["sm_active"], 70)
            self.assertEqual(snap["bench"]["sm_ceiling"], 108)
            self.assertNotIn("AABBCCDDEEFF", json.dumps(snap))

    def test_burnstate_plan_burn_journal_and_snapshot_geometry(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "logs"
            prof = Path(td) / "profile"
            plans = prof / "plans"
            root.mkdir()
            plans.mkdir(parents=True)

            (prof / "bench-burnstate.json").write_text(json.dumps({
                "armed_boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "verify_required": {"card": "c3"},
                "burnstate_format": 2,
                "card": "c3",
                "die_id_sha256": "deadbeef01020304",
                "reason": "burn-armed",
                "ts": "2026-12-06T09:00:00Z",
            }), encoding="utf-8")
            (prof / "burnstate.media-owed.json").write_text(json.dumps({
                "media_functional_owed": {"card": "c3", "ts": "2026-12-06T09:05:00Z"},
            }), encoding="utf-8")
            (prof / "burnstate-journal.jsonl").write_text(
                json.dumps({"event": "ack_suspect", "card": "c3", "die_id_sha256": "deadbeef01020304", "source": "cli", "ts": "2026-12-06T09:01:00Z"}) + "\n",
                encoding="utf-8",
            )
            (plans / "c3-plan.json").write_text(json.dumps({
                "sku": "8gb", "devid_target": "0x20b5",
                "groups": ["compute", "nvdec", "a100_devid"],
                "allow_extended_groups": ["nvdec"],
                "allow_red_groups": ["a100_devid"],
                "analysis": {"usable_fbp": 10, "fb_gib": 80, "sm_count": 108},
                "column_writes": [{"group": "col_ecc", "name": "OPT_ECC_EN", "row": 48, "bit": 3}],
                "burn": [{"row": 312, "fields": ["nvdec_disable"]}, {"row": 320, "fields": ["pcie_devida"]}],
            }), encoding="utf-8")
            (plans / "20261206T090010Z-burn-77.jsonl").write_text("\n".join([
                json.dumps({"event": "start", "utc": "2026-12-06T09:00:10Z", "mode": "burn", "records": 2, "groups": ["nvdec", "a100_devid"]}),
                json.dumps({"event": "programmed-column", "utc": "2026-12-06T09:00:12Z", "row": 48, "bit": 3, "result": "OK"}),
                json.dumps({"event": "programmed", "utc": "2026-12-06T09:00:15Z", "row": 312, "result": "OK"}),
            ]) + "\n", encoding="utf-8")
            (plans / "c3-cold-ext-20261206T085000.json").write_text(json.dumps({
                "bdf": "0000:01:00.0", "pci_did": "0x20b5", "label": "cold-ext", "utc": "2026-12-06T08:50:00Z",
                "identity": {"vendor": "0x10de", "device": "0x20b5", "driver": "pci-stub"},
                "regs": {
                    "DSOV": "0x00000001", "EN_SW_OVERRIDE": "0x00000000", "GFW_BOOT_118234": "0x000003ff",
                    "GPC_DISABLE": "0x00000001", "FBP_DISABLE": "0x00000840", "FB_LMR_100ce0": "0x0000028b",
                    "OPT_SYS_PIPE_DISABLE": "0x00000081",
                },
            }), encoding="utf-8")

            snap = obs.scan(root, profile_dir=prof, profile_name="p3")
            pills = {p["code"] for p in snap["bench"]["safety_pills"]}
            self.assertTrue({"ARMED", "VERIFY_OWED", "MEDIA_OWED"}.issubset(pills))
            self.assertNotIn("CLEAN", pills)
            self.assertEqual(snap["burn"]["plan"]["total_ops"], 3)
            self.assertEqual(snap["burn"]["plan"]["burned_ops"], 2)
            self.assertEqual(snap["burn"]["snapshot"]["gpc_active"], 7)
            self.assertEqual(snap["burn"]["snapshot"]["fbp_active"], 10)
            self.assertEqual(snap["burn"]["snapshot"]["vram_gib_est"], 80)
            self.assertEqual(snap["pipeline"]["current_stage"], 7)
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "attention")
            self.assertNotIn("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", json.dumps(snap))

    def test_media_and_hbm_receipt_and_memtest_log_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plans = root / "plans"
            plans.mkdir()
            (root / "media-test-c4-20261206T092055Z.json").write_text(json.dumps({
                "schema": "cimp-media-test-v1", "card": "c4", "die_id_sha256": "1122334455667788",
                "pass": True, "live_die_verified": True, "temp_driver_used": True,
                "groups": ["nvdec", "nvjpg_ofa", "ecc"], "errors": [], "ts": "2026-12-06T09:20:55Z",
                "report": {
                    "ok": True, "driver_restored": True, "nvidia_still_loaded": False,
                    "new_xid_count": 0, "new_xids": [],
                    "gpu": {"bdf": "0000:01:00.0", "name": "NVIDIA A100 80GB PCIe", "pci_device_id": "0x20b5", "memory_mib": 81920},
                    "nvdec": {"ok": True, "bar0": {"active_engines": 5}, "concurrent": {"frames_decoded": 1200}},
                    "nvjpg": {"ok": True, "cases": [{"ok": True}, {"ok": True}]},
                    "ofa": {"ok": True, "api_version": "2.0", "cases": [{"ok": True}]},
                    "ecc": {
                        "ok": True, "ecc_post_current": "Enabled",
                        "sweep": {"bandwidth_gibs": 1602.6, "total_gib": 300, "verify_mismatches": 0},
                        "post": {"corr_dram": "0", "uncorr_dram": "0", "corr_sram": "0", "uncorr_sram": "0"},
                    },
                },
            }), encoding="utf-8")
            (plans / "c4-mem.receipt.json").write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1", "ts": "2026-12-06T09:25:00Z",
                "verdict": "CLEAN", "pass_evidence": True, "operation_ok": True,
                "vram_gib_inferred": 80.0, "iterations_seen": 2455, "max_iteration": 2455,
                "event_count": 0, "unique_addresses": 0,
                "card_identity": {"card_label": "c4", "die_id_sha256": "1122334455667788", "bdf": "0000:01:00.0"},
                "runtime_context": {
                    "ecc_mode": "Enabled", "driver_retired_pages_64k": 0,
                    "hw_remapped_rows": {"correctable": 1, "uncorrectable": 0, "pending": True, "failure_occurred": False},
                },
                "device_health": {"status": "WARNING", "cleared_for_production": False},
                "ifttt": {"code": "ROW_REMAP_PENDING_REBOOT", "severity": "yellow", "headline": "Reboot to activate row remap", "steps": ["Cold reboot"]},
            }), encoding="utf-8")

            snap = obs.scan(root)
            med = snap["verification"]["media"]
            hbm = snap["verification"]["hbm"]
            self.assertTrue(med["present"])
            self.assertTrue(med["pass"])
            self.assertEqual(med["ecc"]["bandwidth_gibs"], 1602.6)
            self.assertTrue(med["driver_restored"])
            self.assertTrue(hbm["present"])
            self.assertEqual(hbm["verdict"], "CLEAN")
            self.assertEqual(hbm["vram_gib"], 80.0)
            self.assertTrue(hbm["hw_remapped_rows"]["pending"])
            self.assertEqual(hbm["ifttt"]["code"], "ROW_REMAP_PENDING_REBOOT")
            self.assertEqual(hbm["ifttt"]["severity"], "yellow")
            self.assertEqual(hbm["retired_pages_64k"], 0)
            self.assertIsNone(hbm["candidate_pages_64k"])
            self.assertEqual(snap["pipeline"]["current_stage"], 7)
            # Without bench state or cold-verify evidence, Stage 7 MUST NOT be marked done or CLEAN
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "active")
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            pill_codes = {p["code"] for p in snap["bench"]["safety_pills"]}
            self.assertIn("NO_BENCH_STATE", pill_codes)
            self.assertNotIn("CLEAN", pill_codes)

            # Fallback memtest_vulkan.log parsing when JSON receipt is absent
            (plans / "c4-mem.receipt.json").unlink()
            mdir = root / "c4-memtest-20261206"
            mdir.mkdir()
            (mdir / "memtest_vulkan.log").write_text(
                "   2455 iteration. Passed 30.1064 seconds written: 16425.0GB\n"
                "Standard 5-minute test PASSed! Just press Ctrl+C\n",
                encoding="utf-8",
            )
            snap2 = obs.scan(root)
            hbm2 = snap2["verification"]["hbm"]
            self.assertEqual(hbm2["verdict"], "CLEAN")
            self.assertTrue(hbm2["pass_evidence"])
            self.assertEqual(hbm2["max_iteration"], 2455)
            self.assertEqual(hbm2["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")
            self.assertEqual(hbm2["ifttt"]["severity"], "yellow")
            self.assertIsNone(hbm2["retired_pages_64k"])
            self.assertEqual(hbm2["candidate_pages_64k"], 0)

    def test_stage_inference_progression_1_through_6(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plans = root / "plans"
            plans.mkdir()
            # Stage 1: empty
            self.assertEqual(obs.scan(root)["pipeline"]["current_stage"], 1)
            # Stage 2: cold snapshot only
            (plans / "c5-cold-20261206T010000.json").write_text(json.dumps({
                "bdf": "0000:01:00.0", "pci_did": "0x20c2", "label": "cold", "utc": "2026-12-06T01:00:00Z",
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0", "FBP_DISABLE": "0x0"},
            }), encoding="utf-8")
            self.assertEqual(obs.scan(root)["pipeline"]["current_stage"], 2)
            # Stage 3: fuse plan added
            (plans / "c5-plan.json").write_text(json.dumps({
                "sku": "8gb", "groups": ["compute"], "burn": [{"row": 300, "fields": ["gpc"]}], "column_writes": [],
            }), encoding="utf-8")
            self.assertEqual(obs.scan(root)["pipeline"]["current_stage"], 3)
            # Stage 4: active shots without hold
            run = root / "run-hunt"
            run.mkdir()
            (run / "shots.jsonl").write_text(
                json.dumps({"shot_n": 1, "ts": "2026-12-06T02:00:00Z", "v_mv": 390, "trough_mv": 360, "outcome": "under"}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(obs.scan(root)["pipeline"]["current_stage"], 4)
            # Stage 5: goldilocks hold reached
            (run / "adaptive-win.json").write_text(json.dumps({
                "trough_mv": 312, "timestamp": "2026-12-06T02:01:00Z", "shot": {"v_dip_mv": 369},
            }), encoding="utf-8")
            self.assertEqual(obs.scan(root)["pipeline"]["current_stage"], 5)
            # Stage 6: armed burnstate
            (root / "bench-burnstate.json").write_text(json.dumps({
                "armed_boot_id": "12345678-aaaa-bbbb-cccc-1234567890ab", "ts": "2026-12-06T02:05:00Z",
            }), encoding="utf-8")
            self.assertEqual(obs.scan(root)["pipeline"]["current_stage"], 6)

    def test_redaction_and_readonly_no_model_http_mode(self):
        import http.client
        import threading
        from http.server import ThreadingHTTPServer

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "logs"
            run = root / "run-sec"
            run.mkdir(parents=True)
            secret_tokens = [
                "SuperSecretPass99",
                "198.51.100.42",
                "00:00:5e:00:53:ff",
                "SN9876543210",
                "9988776655443",
                "11112222-3333-4444-5555-666677778888",
                "CAFEBABE1234",
            ]
            (run / "shots.jsonl").write_text(json.dumps({
                "shot_n": 1, "ts": "2026-12-06T08:00:00Z", "v_mv": 370, "trough_mv": 318, "outcome": "poisoned",
                "notes": (
                    "SSHPASS=SuperSecretPass99 host=198.51.100.42 mac=00:00:5e:00:53:ff "
                    "board_serial=SN9876543210 bare=9988776655443 boot=11112222-3333-4444-5555-666677778888 "
                    "pico=usb-Raspberry_Pi_Pico_CAFEBABE1234-if00 /home/alice/private.key"
                ),
            }) + "\n", encoding="utf-8")

            reports_dir = Path(td) / "reports_should_not_exist"
            server = ThreadingHTTPServer(("127.0.0.1", 0), obs.Handler)
            server.bind_host = "127.0.0.1"
            server.observer = obs.Observer(root, reports_dir, "http://localhost:8002/v1", "")
            port = server.server_port
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/health")
                r_h = conn.getresponse()
                self.assertEqual(r_h.status, 200)
                self.assertTrue(json.loads(r_h.read())["readonly"])

                conn.request("GET", "/api/state")
                r_s = conn.getresponse()
                self.assertEqual(r_s.status, 200)
                raw_json = r_s.read().decode("utf-8")
                for secret in secret_tokens:
                    self.assertNotIn(secret, raw_json, f"secret leaked: {secret}")
                self.assertNotIn("/home/alice", raw_json)

                conn.request("GET", "/")
                r_html = conn.getresponse()
                self.assertEqual(r_html.status, 200)
                html_body = r_html.read().decode("utf-8")
                self.assertIn("CiMP Mission Control Observer", html_body)

                # POST /api/review without --model returns 422 cleanly
                conn.request(
                    "POST", "/api/review",
                    headers={"Origin": f"http://127.0.0.1:{port}", "X-Observer-Action": "review"},
                )
                r_p = conn.getresponse()
                self.assertEqual(r_p.status, 422)
                r_p.read()
                conn.close()
                # Strictly read-only: reports dir was never created during viewing
                self.assertFalse(reports_dir.exists())
            finally:
                server.shutdown()
                server.server_close()

    def test_observer_assets_have_zero_external_cdns_and_zero_em_en_dashes(self):
        import re as _re
        cimp_dir = Path(__file__).resolve().parents[1] / "tools" / "cimp"
        html = (cimp_dir / "observer.html").read_text(encoding="utf-8")
        py_src = (cimp_dir / "cimp_observer.py").read_text(encoding="utf-8")
        self.assertNotIn("\u2014", html)
        self.assertNotIn("\u2013", html)
        self.assertIsNone(_re.search(r"https?://", html), "observer.html must not fetch external CDN URLs")
        # Ignore the explicit redaction escape literals inside redact_text
        py_clean = py_src.replace(r'"\u2014"', "").replace(r'"\u2013"', "")
        self.assertNotIn("\u2014", py_clean)
        self.assertNotIn("\u2013", py_clean)

    def test_observer_html_sparkline_and_timeline_filters_in_node(self):
        import re as _re
        import shutil as _shutil
        import subprocess as _sub

        node = _shutil.which("node")
        self.assertIsNotNone(node)
        html_path = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "observer.html"
        m = _re.search(r"<script>(.*)</script>", html_path.read_text(encoding="utf-8"), _re.S)
        self.assertIsNotNone(m)
        js_body = m.group(1)

        script = r"""
const assert = require("assert");
const listeners = {};
const elements = new Proxy({}, {
  get(t, k) {
    if (!(k in t)) {
      t[k] = {
        textContent: "", innerHTML: "", value: "all", disabled: false, className: "",
        style: {}, children: [],
        replaceChildren(...args) { this.children = args; },
        setAttribute() {}, onchange: null, onclick: null,
      };
    }
    return t[k];
  }
});
global.document = {
  hidden: false,
  getElementById(id) { return elements[id]; },
  createElement(tag) {
    const n = { tag, textContent: "", className: "", children: [], style: {}, setAttribute() {}, append(...a) { this.children.push(...a); } };
    return n;
  },
  addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
};
global.setTimeout = () => 1;
global.clearTimeout = () => {};
global.fetch = () => Promise.resolve({
  ok: true,
  async json() {
    return {
      model: "", state: "Disabled", draft: [], report: null, activity: [], attempts: [],
      counts: { attempts: 0, requests: 0, starts: 0, off: 0, changed: 0, reuse: 0, drops: 0, missing_id: 0, ssh_observed: 0 },
      power_seconds: [], startup_seconds: [], cycle_causes: {}, cause_labels: {}, ssh_ready_seconds: [],
      bench: { card: "c1", die_id_short: "a1b2c3d4e5f6", bdf: "0000:01:00.0", product: "NVIDIA A100 80GB PCIe", sm_active: 108, vram_gib: 80, safety_pills: [{ code: "CLEAN", label: "CLEAN", tone: "ok" }] },
      pipeline: { current_stage: 7, summary: "All 7 stages verified complete", stages: [{ stage: 1, label: "Setup", status: "done", detail: "ok" }] },
      hunt: {
        active_run: "r1", mode: "turbo", fast_shot: true, mode_badge: "fast-shot",
        kpis: { total_shots: 4, holds: 1, poisons: 1, reboots: 1, no_effect: 1, best_trough_mv: 304, latest_temp_raw: 360 },
        shots: [
          { n: 1, v_mv: 400, trough_mv: 380, temp_raw: 350, outcome: "NO_EFFECT", raw_outcome: "under" },
          { n: 2, v_mv: 362, trough_mv: 304, temp_raw: 354, outcome: "REBOOT", raw_outcome: "lost" },
          { n: 3, v_mv: 366, trough_mv: 314, temp_raw: 357, outcome: "POISON", raw_outcome: "poisoned" },
          { n: 4, v_mv: 369, trough_mv: 312, temp_raw: 360, outcome: "HOLD", raw_outcome: "goldilocks" },
        ],
      },
      burn: {}, verification: { media: { present: false }, hbm: { present: false } },
      timeline: [
        { ts: "09:20:00", category: "verify", badge: "MEDIA PASS", tone: "ok", title: "Media passed", detail: "", source: "m.json" },
        { ts: "08:15:00", category: "burn", badge: "BURN", tone: "warn", title: "Burned row 312", detail: "", source: "b.jsonl" },
        { ts: "08:12:00", category: "shots", badge: "HOLD", tone: "ok", title: "Shot #4 hold", detail: "", source: "r1" },
      ],
    };
  },
});
""" + "\n" + js_body + r"""
(async () => {
  await new Promise((r) => setImmediate(r));
  const svg = elements["sparkline"].innerHTML;
  assert(svg.includes("<svg"), "sparkline SVG rendered");
  assert(svg.includes("#34d399"), "HOLD green dot rendered");
  assert(svg.includes("#f43f5e"), "POISON coral dot rendered");
  assert(svg.includes("#f59e0b"), "REBOOT amber dot rendered");
  assert(svg.includes("#64748b"), "NO_EFFECT slate dot rendered");
  assert.strictEqual(elements["timeline-list"].children.length, 3);
  elements["tf-shots"].onclick();
  assert.strictEqual(elements["timeline-list"].children.length, 1);
  elements["tf-verify"].onclick();
  assert.strictEqual(elements["timeline-list"].children.length, 1);
  elements["tf-all"].onclick();
  assert.strictEqual(elements["timeline-list"].children.length, 3);
  console.log("OBSERVER_V2_UI_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        p = _sub.run([node, "-e", script], capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OBSERVER_V2_UI_OK", p.stdout)


class TestObserverV22ReleaseReviewRegressions(unittest.TestCase):
    def _write_media_receipt(self, path: Path, *, card: str, die: str = "", passed: bool = True,
                             gpu_uuid: str = "", bdf: str = "0000:01:00.0", ts: str = "2026-12-06T09:20:55Z"):
        payload = {
            "schema": "cimp-media-test-v1",
            "card": card,
            "die_id_sha256": die,
            "pass": passed,
            "live_die_verified": bool(die),
            "temp_driver_used": True,
            "groups": ["nvdec", "nvjpg_ofa", "ecc"],
            "errors": [] if passed else ["ecc failure"],
            "ts": ts,
            "report": {
                "ok": passed,
                "driver_restored": True,
                "nvidia_still_loaded": False,
                "new_xid_count": 0,
                "new_xids": [],
                "gpu": {
                    "bdf": bdf,
                    "name": "NVIDIA A100 80GB PCIe",
                    "pci_device_id": "0x20b5",
                    "memory_mib": 81920,
                    **({"uuid": gpu_uuid} if gpu_uuid else {}),
                },
                "nvdec": {"ok": passed, "bar0": {"active_engines": 5}, "concurrent": {"frames_decoded": 1200}},
                "nvjpg": {"ok": passed, "cases": [{"ok": passed}]},
                "ofa": {"ok": passed, "api_version": "2.0", "cases": [{"ok": passed}]},
                "ecc": {
                    "ok": passed,
                    "ecc_post_current": "Enabled",
                    "sweep": {"bandwidth_gibs": 1602.6, "total_gib": 300, "verify_mismatches": 0},
                    "post": {"corr_dram": "0", "uncorr_dram": "0", "corr_sram": "0", "uncorr_sram": "0"},
                },
            },
        }
        path.write_text(json.dumps(payload), encoding="utf-8")

    def test_p1_cross_card_media_and_hbm_receipts_do_not_complete_active_card(self):
        # Case A: cardA in burnstate (with verify owed) + sole media & HBM receipts belong to cardB (different die)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "card": "cardA",
                "die_id_sha256": "aaaa1111bbbb2222",
                "verify_required": [{"card": "cardA", "die_id_sha256": "aaaa1111bbbb2222"}],
                "ts": "2026-12-06T09:00:00Z",
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardB-20261206T092055Z.json",
                card="cardB", die="9999888877776666", passed=True,
            )
            (root / "cardB-mem.receipt.json").write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1",
                "ts": "2026-12-06T09:22:00Z",
                "verdict": "CLEAN",
                "pass_evidence": True,
                "operation_ok": True,
                "vram_gib_inferred": 80.0,
                "iterations_seen": 2455,
                "max_iteration": 2455,
                "event_count": 0,
                "unique_addresses": 0,
                "card_identity": {"card_label": "cardB", "die_id_sha256": "9999888877776666", "bdf": "0000:01:00.0"},
                "runtime_context": {"ecc_mode": "Enabled", "driver_retired_pages_64k": 0},
                "ifttt": {"code": "CLEAR_FOR_PRODUCTION", "severity": "green", "headline": "Clean"},
            }), encoding="utf-8")

            snap = obs.scan(root)
            self.assertEqual(snap["bench"]["card"], "cardA")
            self.assertEqual(snap["bench"]["die_id_short"], "aaaa1111bbbb2222")
            self.assertFalse(snap["verification"]["media"]["present"])
            self.assertEqual(snap["verification"]["media"]["active_card"], "cardA")
            self.assertEqual(snap["verification"]["media"]["other_card_receipts"], 1)
            self.assertFalse(snap["verification"]["hbm"]["present"])
            self.assertEqual(snap["verification"]["hbm"]["other_card_receipts"], 1)
            self.assertFalse(snap["pipeline"]["verify_complete"])
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertNotIn("All 7 stages verified complete", snap["pipeline"]["summary"])
            pill_codes = {p["code"] for p in snap["bench"]["safety_pills"]}
            self.assertIn("VERIFY_OWED", pill_codes)
            self.assertNotIn("CLEAN", pill_codes)

            # Both cross-card receipts remain in chronological timeline tagged clearly as other card
            other_entries = [e for e in snap["timeline"] if e.get("other_card")]
            self.assertEqual(len(other_entries), 2)
            self.assertTrue(all(e["tone"] == "muted" for e in other_entries))
            self.assertTrue(any("cardB" in e["title"] and "MEDIA" in e["badge"] for e in other_entries))
            self.assertTrue(any("cardB" in e["title"] and "HBM" in e["badge"] for e in other_entries))

        # Case B: cardA in hunt/snapshot (no burnstate) + cardB media receipt MUST NOT advance stage to 7 or show CLEAN
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plans = root / "plans"
            plans.mkdir()
            (plans / "cardA-cold-20261206T080000.json").write_text(json.dumps({
                "bdf": "0000:01:00.0", "pci_did": "0x20c2", "label": "cold", "utc": "2026-12-06T08:00:00Z",
                "die_id_sha256": "aaaa1111bbbb2222",
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0", "FBP_DISABLE": "0x0"},
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardB-20261206T092055Z.json",
                card="cardB", die="9999888877776666", passed=True,
            )
            snap = obs.scan(root)
            self.assertEqual(snap["bench"]["card"], "cardA")
            self.assertFalse(snap["verification"]["media"]["present"])
            self.assertEqual(snap["pipeline"]["current_stage"], 2)
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "pending")
            pill_codes = {p["code"] for p in snap["bench"]["safety_pills"]}
            self.assertIn("NO_BENCH_STATE", pill_codes)
            self.assertNotIn("CLEAN", pill_codes)

        # Case C: same card label cardA, DIFFERENT die -> REJECTED
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222",
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092055Z.json",
                card="cardA", die="9999888877776666", passed=True,
            )
            snap = obs.scan(root)
            self.assertFalse(snap["verification"]["media"]["present"])
            self.assertEqual(snap["verification"]["media"]["other_card_receipts"], 1)

        # Case D: die absent on receipt, DIFFERENT card_label -> REJECTED
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222",
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardB-20261206T092055Z.json",
                card="cardB", die="", passed=True,
            )
            snap = obs.scan(root)
            self.assertFalse(snap["verification"]["media"]["present"])

        # Case E: 64-hex die_id_sha256 in burnstate matches canonical 16-hex prefix on media & HBM receipts
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            full_die = "a1b2c3d4e5f60708" + "deadbeef" * 6
            (root / "bench-burnstate.json").write_text(json.dumps({
                "card": "cardA", "die_id_sha256": full_die,
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092055Z.json",
                card="cardA", die="a1b2c3d4e5f60708", passed=True,
            )
            snap = obs.scan(root)
            self.assertTrue(snap["verification"]["media"]["present"])
            self.assertEqual(snap["bench"]["die_id_short"], "a1b2c3d4e5f60708")
            # Raw 64-hex digest is never leaked verbatim
            self.assertNotIn(full_die, json.dumps(snap))

        # Case F: gpu_uuid mismatch when die is absent -> REJECTED (and raw UUID never leaked)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            uuid_a = "GPU-11111111-2222-3333-4444-555555555555"
            uuid_b = "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            (root / "bench-burnstate.json").write_text(json.dumps({
                "card": "cardA", "gpu_uuid": uuid_a,
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092055Z.json",
                card="cardA", die="", gpu_uuid=uuid_b, passed=True,
            )
            snap = obs.scan(root)
            self.assertFalse(snap["verification"]["media"]["present"])
            dumped = json.dumps(snap)
            self.assertNotIn(uuid_a, dumped)
            self.assertNotIn(uuid_b, dumped)

    def test_p1_media_pass_alone_is_not_cold_verified_or_clean(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_media_receipt(
                root / "media-test-c9-20261206T092055Z.json",
                card="c9", die="1122334455667788", passed=True,
            )
            snap = obs.scan(root)
            # Media/ECC result displayed independently
            self.assertTrue(snap["verification"]["media"]["present"])
            self.assertTrue(snap["verification"]["media"]["pass"])
            # Missing bench state is neutral NO BENCH STATE, NEVER green CLEAN
            self.assertFalse(snap["bench"]["burnstate"]["present"])
            pills = snap["bench"]["safety_pills"]
            self.assertTrue(any(p["code"] == "NO_BENCH_STATE" and p["label"] == "NO BENCH STATE" and p["tone"] == "muted" for p in pills))
            self.assertFalse(any(p["code"] == "CLEAN" for p in pills))
            # Neither Stages 1..6 nor Stage 7 cold verification are marked done
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertTrue(snap["pipeline"]["media_passed"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            for idx in range(6):
                self.assertEqual(snap["pipeline"]["stages"][idx]["status"], "pending", f"stage {idx + 1} must stay pending")
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "active")
            self.assertEqual(
                snap["pipeline"]["summary"],
                "Media/ECC passed (no cold-verify record or bench state found)",
            )

        # Clear burnstate present WITHOUT any cold-verify record: CLEAN pill allowed for bench state,
        # but cold_verified/verify_complete stay False and Stage 7 is NOT done
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2, "card": "c9", "die_id_sha256": "1122334455667788",
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-c9-20261206T092055Z.json",
                card="c9", die="1122334455667788", passed=True,
            )
            snap = obs.scan(root)
            self.assertTrue(any(p["code"] == "CLEAN" for p in snap["bench"]["safety_pills"]))
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "active")
            self.assertIn("no cold-verify record", snap["pipeline"]["summary"])

    def test_p1_same_card_cold_verified_and_media_pass_positive_and_negative_controls(self):
        # Positive control 1: all 7 stages with affirmative burnstate cold verify + matching media pass
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plans = root / "plans"
            run = root / "c9-hunt-20261206T080000"
            plans.mkdir()
            run.mkdir()
            (plans / "c9-cold-20261206T075000.json").write_text(json.dumps({
                "bdf": "0000:01:00.0", "pci_did": "0x20c2", "label": "cold", "utc": "2026-12-06T07:50:00Z",
                "die_id_sha256": "1122334455667788",
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0", "FBP_DISABLE": "0x0"},
            }), encoding="utf-8")
            (plans / "c9-plan.json").write_text(json.dumps({
                "sku": "8gb", "card": "c9", "groups": ["compute", "nvdec"],
                "analysis": {"usable_fbp": 10, "fb_gib": 80, "sm_count": 108},
                "burn": [{"row": 300, "fields": ["gpc"]}], "column_writes": [],
            }), encoding="utf-8")
            (run / "shots.jsonl").write_text(
                json.dumps({"shot_n": 1, "ts": "2026-12-06T08:01:00Z", "v_mv": 369, "trough_mv": 312, "outcome": "goldilocks"}) + "\n",
                encoding="utf-8",
            )
            (run / "adaptive-win.json").write_text(json.dumps({
                "trough_mv": 312, "timestamp": "2026-12-06T08:01:00Z", "tag": "card c9",
                "die_id_sha256": "1122334455667788", "shot": {"v_dip_mv": 369},
            }), encoding="utf-8")
            (plans / "20261206T081000Z-burn-1.jsonl").write_text(
                json.dumps({"event": "start", "utc": "2026-12-06T08:10:00Z", "mode": "burn", "records": 1, "groups": ["compute"]}) + "\n"
                + json.dumps({"event": "end", "utc": "2026-12-06T08:10:05Z", "rc": 0, "writes": 1}) + "\n",
                encoding="utf-8",
            )
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "card": "c9",
                "die_id_sha256": "1122334455667788",
                "cycled_boot_id": "11112222-3333-4444-5555-666677778888",
                "last_verified_at": "2026-12-06T08:15:00Z",
                "last_verified_rc": 0,
                "last_verify_dsov": 1,
                "ts": "2026-12-06T08:15:00Z",
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-c9-20261206T092055Z.json",
                card="c9", die="1122334455667788", passed=True,
            )

            snap = obs.scan(root)
            self.assertTrue(snap["pipeline"]["cold_verified"])
            self.assertTrue(snap["pipeline"]["media_passed"])
            self.assertTrue(snap["pipeline"]["verify_complete"])
            self.assertEqual([s["status"] for s in snap["pipeline"]["stages"]], ["done"] * 7)
            self.assertEqual(
                snap["pipeline"]["summary"],
                "All 7 stages verified complete (cold boot and Media/ECC passed)",
            )
            pill_codes = {p["code"] for p in snap["bench"]["safety_pills"]}
            self.assertIn("CLEAN", pill_codes)
            self.assertNotIn("NO_BENCH_STATE", pill_codes)

        # Positive control 2: journal cold_verified event + clear burnstate + matching media pass
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2, "card": "c9", "die_id_sha256": "1122334455667788",
            }), encoding="utf-8")
            (root / "burnstate-journal.jsonl").write_text(
                json.dumps({"event": "cold_verified", "card": "c9", "die_id_sha256": "1122334455667788", "rc": 0, "dsov": 1, "ts": "2026-12-06T09:10:00Z"}) + "\n",
                encoding="utf-8",
            )
            self._write_media_receipt(
                root / "media-test-c9-20261206T092055Z.json",
                card="c9", die="1122334455667788", passed=True,
            )
            snap = obs.scan(root)
            self.assertTrue(snap["pipeline"]["cold_verified"])
            self.assertTrue(snap["pipeline"]["verify_complete"])
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "done")

        # Negative control: failed verify attempt (last_verify_rc=1) MUST NOT pass cold_verified
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "card": "c9",
                "die_id_sha256": "1122334455667788",
                "last_verify_ts": "2026-12-06T09:10:00Z",
                "last_verify_rc": 1,
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-c9-20261206T092055Z.json",
                card="c9", die="1122334455667788", passed=True,
            )
            snap = obs.scan(root)
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            self.assertEqual(snap["pipeline"]["stages"][6]["status"], "active")

    def test_p1_unfinished_memtest_vulkan_log_returns_insufficient_evidence(self):
        # First 6 lines of real memtest_vulkan output ending at 1 iteration. Passed 0.1413 seconds
        six_line_unfinished = (
            "https://github.com/GpuZelenograd/memtest_vulkan v0.5.0 by GpuZelenograd\n"
            "To finish testing use Ctrl+C\n"
            "\n"
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "      1 iteration. Passed  0.1413 seconds  written:   75.0GB1146.1GB/sec        checked:   78.8GB1038.5GB/sec\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "memtest_stdout.log").write_text(six_line_unfinished, encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertTrue(hbm["present"])
            self.assertEqual(hbm["verdict"], "INSUFFICIENT_EVIDENCE")
            self.assertFalse(hbm["pass_evidence"])
            self.assertEqual(hbm["iterations_seen"], 1)
            self.assertEqual(hbm["max_iteration"], 1)
            self.assertEqual(hbm["vram_gib"], 80.0)
            self.assertIsNone(hbm["retired_pages_64k"])
            self.assertEqual(hbm["candidate_pages_64k"], 0)
            self.assertEqual(hbm["ifttt"]["code"], "INSUFFICIENT_EVIDENCE")
            self.assertNotEqual(hbm["ifttt"]["code"], "LOG_ONLY_PASS")
            self.assertIn(hbm["ifttt"]["severity"], ("cyan", "yellow", "amber", "info"))
            self.assertNotEqual(hbm["ifttt"]["severity"], "green")

        # Positive control: completed log with actual pass banner returns CLEAN + HEALTH_EVIDENCE_INCOMPLETE
        for banner in (
            "Standard 5-minute test PASSed! Just press Ctrl+C\n",
            "memtest passed with 0 errors\n",
        ):
            with self.subTest(banner=banner.strip()):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    (root / "memtest_stdout.log").write_text(six_line_unfinished + banner, encoding="utf-8")
                    snap = obs.scan(root)
                    hbm = snap["verification"]["hbm"]
                    self.assertEqual(hbm["verdict"], "CLEAN")
                    self.assertTrue(hbm["pass_evidence"])
                    self.assertEqual(hbm["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")
                    self.assertEqual(hbm["ifttt"]["severity"], "yellow")
                    self.assertIsNone(hbm["retired_pages_64k"])

    def test_p2_candidate_64k_pages_not_counted_as_driver_retired_pages(self):
        # Case 1: 2 candidate 64K pages, driver_retired_pages_64k absent -> retired_pages_64k MUST be None
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "c7-mem.receipt.json").write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1",
                "ts": "2026-12-06T10:00:00Z",
                "verdict": "FIXED_SINGLE_BIT",
                "pass_evidence": False,
                "operation_ok": True,
                "vram_gib_inferred": 80.0,
                "iterations_seen": 12,
                "max_iteration": 12,
                "event_count": 4,
                "unique_addresses": 2,
                "granularities": {"64k": {"unique_pages": 2, "total_mib": 0.125}},
                "card_identity": {"card_label": "c7", "die_id_sha256": "1122334455667788", "bdf": "0000:01:00.0"},
                "runtime_context": {"ecc_mode": "Disabled"},
                "ifttt": {"code": "RETIRE_64K_PAGES", "severity": "yellow", "headline": "2 candidate pages"},
            }), encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertTrue(hbm["present"])
            self.assertEqual(hbm["candidate_pages_64k"], 2)
            self.assertIsNone(hbm["retired_pages_64k"])

        # Case 2: 2 candidate 64K pages, driver_retired_pages_64k explicitly 0 -> preserve observed 0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "c7-mem.receipt.json").write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1",
                "ts": "2026-12-06T10:05:00Z",
                "verdict": "FIXED_SINGLE_BIT",
                "pass_evidence": False,
                "operation_ok": True,
                "vram_gib_inferred": 80.0,
                "iterations_seen": 12,
                "max_iteration": 12,
                "event_count": 4,
                "unique_addresses": 2,
                "granularities": {"64k": {"unique_pages": 2, "total_mib": 0.125}},
                "card_identity": {"card_label": "c7", "die_id_sha256": "1122334455667788", "bdf": "0000:01:00.0"},
                "runtime_context": {"ecc_mode": "Disabled", "driver_retired_pages_64k": 0},
                "ifttt": {"code": "RETIRE_64K_PAGES", "severity": "yellow", "headline": "2 candidate pages"},
            }), encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertEqual(hbm["candidate_pages_64k"], 2)
            self.assertEqual(hbm["retired_pages_64k"], 0)

        # Case 3: 2 candidate 64K pages, driver_retired_pages_64k explicitly 1 -> preserve observed 1
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "c7-mem.receipt.json").write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1",
                "ts": "2026-12-06T10:10:00Z",
                "verdict": "FIXED_SINGLE_BIT",
                "pass_evidence": False,
                "operation_ok": True,
                "vram_gib_inferred": 80.0,
                "iterations_seen": 12,
                "max_iteration": 12,
                "event_count": 4,
                "unique_addresses": 2,
                "granularities": {"64k": {"unique_pages": 2, "total_mib": 0.125}},
                "card_identity": {"card_label": "c7", "die_id_sha256": "1122334455667788", "bdf": "0000:01:00.0"},
                "runtime_context": {"ecc_mode": "Disabled", "driver_retired_pages_64k": 1},
                "ifttt": {"code": "RETIRE_64K_PAGES", "severity": "yellow", "headline": "2 candidate pages"},
            }), encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertEqual(hbm["candidate_pages_64k"], 2)
            self.assertEqual(hbm["retired_pages_64k"], 1)

    def test_observer_html_renders_cand_retired_no_bench_state_and_insufficient_evidence_in_node(self):
        import re as _re
        import shutil as _shutil
        import subprocess as _sub

        node = _shutil.which("node")
        self.assertIsNotNone(node)
        html_path = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "observer.html"
        m = _re.search(r"<script>(.*)</script>", html_path.read_text(encoding="utf-8"), _re.S)
        self.assertIsNotNone(m)
        js_body = m.group(1)

        script = r"""
const assert = require("assert");
const elements = new Proxy({}, {
  get(t, k) {
    if (!(k in t)) {
      t[k] = {
        textContent: "", innerHTML: "", value: "all", disabled: false, className: "",
        style: {}, children: [],
        replaceChildren(...args) { this.children = args; },
        setAttribute() {}, onchange: null, onclick: null,
      };
    }
    return t[k];
  }
});
global.document = {
  hidden: false,
  getElementById(id) { return elements[id]; },
  createElement(tag) {
    return { tag, textContent: "", className: "", children: [], style: {}, setAttribute() {}, append(...a) { this.children.push(...a); } };
  },
  addEventListener() {},
};
global.setTimeout = () => 1;
global.clearTimeout = () => {};
function collectText(node) {
  if (!node) return "";
  return (node.textContent || "") + " " + (node.children || []).map(collectText).join(" ");
}
let payload = {
  model: "", state: "Disabled", draft: [], report: null, activity: [], attempts: [],
  counts: { attempts: 0, requests: 0, starts: 0, off: 0, changed: 0, reuse: 0, drops: 0, missing_id: 0, ssh_observed: 0 },
  power_seconds: [], startup_seconds: [], cycle_causes: {}, cause_labels: {}, ssh_ready_seconds: [],
  bench: {
    card: "cardA", die_id_short: "aaaa1111bbbb2222", bdf: "0000:01:00.0",
    safety_pills: [{ code: "NO_BENCH_STATE", label: "NO BENCH STATE", tone: "muted" }],
    burnstate: { present: false },
  },
  pipeline: { current_stage: 2, cold_verified: false, verify_complete: false, summary: "Stage 2 (Inspect & HBM): HBM INSUFFICIENT_EVIDENCE", stages: [] },
  hunt: { kpis: {}, shots: [] },
  burn: {},
  verification: {
    media: { present: false, active_card: "cardA", other_card_receipts: 1 },
    hbm: {
      present: true, ts: "2026-12-06T09:00:00Z", verdict: "INSUFFICIENT_EVIDENCE",
      vram_gib: 80.0, ecc_mode: "", iterations_seen: 1, max_iteration: 1,
      event_count: 2, candidate_pages_64k: 2, retired_pages_64k: null,
      hw_remapped_rows: { correctable: null, uncorrectable: null, pending: null, failure_occurred: null },
      ifttt: { code: "INSUFFICIENT_EVIDENCE", severity: "cyan", headline: "Incomplete log", steps: [] },
    },
  },
  timeline: [],
};
global.fetch = () => Promise.resolve({ ok: true, async json() { return payload; } });
""" + "\n" + js_body + r"""
(async () => {
  await new Promise((r) => setImmediate(r));
  // 1. Neutral muted NO BENCH STATE pill
  assert.strictEqual(elements["safety-pills"].children[0].className, "pill muted");
  assert.strictEqual(elements["safety-pills"].children[0].textContent, "NO BENCH STATE");
  // 2. Empty active-card media message notes other-card receipts
  assert(collectText(elements["media-grid"]).includes("No receipt for active card cardA (1 other-card receipt(s) in timeline)"));
  // 3. INSUFFICIENT_EVIDENCE styled neutrally (info, never ok)
  assert.strictEqual(elements["hbm-verdict"].className, "tag info");
  assert.strictEqual(elements["hbm-ifttt"].className, "ifttt-box info");
  // 4. Candidate=2, retired=null renders cand: 2 | retired: --
  assert(collectText(elements["hbm-grid"]).includes("cand: 2 | retired: --"));
  // 5. Observed retired=0 renders cand: 2 | retired: 0 (not -- and not 2)
  payload.verification.hbm.retired_pages_64k = 0;
  paint(payload);
  assert(collectText(elements["hbm-grid"]).includes("cand: 2 | retired: 0"));
  // 6. Unknown PCI domain/func renders [bus 02:00] without inventing 0000:02:00.0
  payload.verification.hbm.bdf = null;
  payload.verification.hbm.bus_dev = "02:00";
  paint(payload);
  assert(elements["hbm-ts"].textContent.includes("[bus 02:00]"));
  assert(!elements["hbm-ts"].textContent.includes("0000:02:00.0"));
  console.log("OBSERVER_V22_REGRESSION_UI_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        p = _sub.run([node, "-e", script], capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OBSERVER_V22_REGRESSION_UI_OK", p.stdout)

    def test_p1_newer_cold_verify_failure_beats_older_pass_and_postburn_snapshot(self):
        # Case A: 08:00 same-card journal pass, 09:10 verification failure (rc=1), 09:20 passing media receipt
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "card": "cardA",
                "die_id_sha256": "aaaa1111bbbb2222",
                "last_verify_card": "cardA",
                "last_verify_ts": "2026-12-06T09:10:00Z",
                "last_verify_rc": 1,
                "last_verify_dsov": 1,
                "ts": "2026-12-06T09:10:00Z",
            }), encoding="utf-8")
            (root / "burnstate-journal.jsonl").write_text(
                json.dumps({
                    "event": "cold_verified",
                    "card": "cardA",
                    "die_id_sha256": "aaaa1111bbbb2222",
                    "rc": 0,
                    "dsov": 1,
                    "ts": "2026-12-06T08:00:00Z",
                }) + "\n",
                encoding="utf-8",
            )
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092000Z.json",
                card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
            )
            snap = obs.scan(root)
            self.assertEqual(snap["bench"]["burnstate"]["last_verify_rc"], 1)
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            self.assertNotEqual(snap["pipeline"]["stages"][6]["status"], "done")
            self.assertIn("cold verify failed", snap["pipeline"]["stages"][6]["detail"].lower())
            self.assertTrue(snap["verification"]["media"]["present"])
            self.assertTrue(snap["verification"]["media"]["pass"])

            # Positive control: subsequent 09:30 passing verification of same card completes Stage 7
            with (root / "burnstate-journal.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "event": "cold_verified",
                    "card": "cardA",
                    "die_id_sha256": "aaaa1111bbbb2222",
                    "rc": 0,
                    "dsov": 1,
                    "ts": "2026-12-06T09:30:00Z",
                }) + "\n")
            snap_ok = obs.scan(root)
            self.assertTrue(snap_ok["pipeline"]["cold_verified"])
            self.assertTrue(snap_ok["pipeline"]["verify_complete"])
            self.assertEqual(snap_ok["pipeline"]["stages"][6]["status"], "done")

        # Case B: 08:00 post-burn snapshot (DSOV=1) + 09:10 verification failure (rc=1) + 09:20 media pass
        # (and even a newer 09:25 post-burn snapshot alone cannot overturn a recorded verification failure)
        for snap_utc, snap_name in (
            ("2026-12-06T08:00:00Z", "cardA-postburn-20261206T080000.json"),
            ("2026-12-06T09:25:00Z", "cardA-postburn-20261206T092500.json"),
        ):
            with self.subTest(postburn=snap_name):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    plans = root / "plans"
                    plans.mkdir()
                    (plans / snap_name).write_text(json.dumps({
                        "bdf": "0000:01:00.0", "pci_did": "0x20b5", "label": "postburn", "utc": snap_utc,
                        "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222",
                        "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0", "FBP_DISABLE": "0x0"},
                    }), encoding="utf-8")
                    (root / "bench-burnstate.json").write_text(json.dumps({
                        "burnstate_format": 2,
                        "card": "cardA",
                        "die_id_sha256": "aaaa1111bbbb2222",
                        "last_verify_ts": "2026-12-06T09:10:00Z",
                        "last_verify_rc": 1,
                        "last_verify_dsov": 1,
                    }), encoding="utf-8")
                    self._write_media_receipt(
                        root / "media-test-cardA-20261206T092000Z.json",
                        card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
                    )
                    snap = obs.scan(root)
                    self.assertFalse(snap["pipeline"]["cold_verified"])
                    self.assertFalse(snap["pipeline"]["verify_complete"])
                    self.assertNotEqual(snap["pipeline"]["stages"][6]["status"], "done")
                    self.assertTrue(snap["verification"]["media"]["present"])
                    self.assertTrue(snap["verification"]["media"]["pass"])

        # Case C: older 08:00 last_verified_at=0 overturned by newer 09:10 last_verify_rc=1,
        # and then overturned again by newer 09:30 last_verified_at=0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "card": "cardA",
                "die_id_sha256": "aaaa1111bbbb2222",
                "last_verified_at": "2026-12-06T08:00:00Z",
                "last_verified_rc": 0,
                "last_verify_ts": "2026-12-06T09:10:00Z",
                "last_verify_rc": 1,
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092000Z.json",
                card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
            )
            snap_fail = obs.scan(root)
            self.assertFalse(snap_fail["pipeline"]["cold_verified"])
            self.assertFalse(snap_fail["pipeline"]["verify_complete"])

            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "card": "cardA",
                "die_id_sha256": "aaaa1111bbbb2222",
                "last_verified_at": "2026-12-06T09:30:00Z",
                "last_verified_rc": 0,
                "last_verify_ts": "2026-12-06T09:10:00Z",
                "last_verify_rc": 1,
            }), encoding="utf-8")
            snap_pass = obs.scan(root)
            self.assertTrue(snap_pass["pipeline"]["cold_verified"])
            self.assertTrue(snap_pass["pipeline"]["verify_complete"])
            self.assertEqual(snap_pass["pipeline"]["stages"][6]["status"], "done")

        # Case D: newer journal verify_failed / abandon_verify beats older 08:00 journal pass
        for fail_rec in (
            {"event": "verify_failed", "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222", "rc": 1, "ts": "2026-12-06T09:10:00Z"},
            {"event": "abandon_verify", "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222", "ts": "2026-12-06T09:10:00Z"},
        ):
            with self.subTest(event=fail_rec["event"]):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    (root / "bench-burnstate.json").write_text(json.dumps({
                        "burnstate_format": 2, "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222",
                    }), encoding="utf-8")
                    (root / "burnstate-journal.jsonl").write_text(
                        json.dumps({"event": "cold_verified", "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222", "rc": 0, "dsov": 1, "ts": "2026-12-06T08:00:00Z"}) + "\n"
                        + json.dumps(fail_rec) + "\n",
                        encoding="utf-8",
                    )
                    self._write_media_receipt(
                        root / "media-test-cardA-20261206T092000Z.json",
                        card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
                    )
                    snap = obs.scan(root)
                    self.assertFalse(snap["pipeline"]["cold_verified"])
                    self.assertFalse(snap["pipeline"]["verify_complete"])

    def test_p1_card_b_cold_verification_never_credited_to_card_a(self):
        # Case A: bench state has fresh capture for cardA + earlier last_verify_card=cardB (rc=0, no last_verify_die)
        # plus cardA passing media receipt -> cardA MUST NOT be cold_verified, while media PASS stays visible
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2,
                "fresh_cold_captures": [
                    {
                        "card": "cardA",
                        "die_id_sha256": "aaaa1111bbbb2222",
                        "dsov": 1,
                        "ts": "2026-12-06T09:00:00Z",
                    }
                ],
                "last_verify_card": "cardB",
                "last_verify_rc": 0,
                "last_verify_ts": "2026-12-06T08:00:00Z",
                "last_verify_dsov": 1,
            }), encoding="utf-8")
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092000Z.json",
                card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
            )
            snap = obs.scan(root)
            self.assertEqual(snap["bench"]["card"], "cardA")
            self.assertEqual(snap["bench"]["die_id_short"], "aaaa1111bbbb2222")
            self.assertTrue(snap["verification"]["media"]["present"])
            self.assertTrue(snap["verification"]["media"]["pass"])
            self.assertEqual(snap["verification"]["media"]["card"], "cardA")
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            self.assertNotEqual(snap["pipeline"]["stages"][6]["status"], "done")

        # Case B: top-level card=cardA & die=aaaa... with last_verify_card=cardB (no last_verify_die)
        # for both last_verify_ts/rc=0 and last_verified_at/rc=0
        for extra in (
            {"last_verify_card": "cardB", "last_verify_ts": "2026-12-06T08:00:00Z", "last_verify_rc": 0, "last_verify_dsov": 1},
            {"last_verify_card": "cardB", "last_verified_at": "2026-12-06T08:00:00Z", "last_verified_rc": 0, "last_verify_dsov": 1},
        ):
            with self.subTest(keys=sorted(extra.keys())):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    bs_doc = {
                        "burnstate_format": 2,
                        "card": "cardA",
                        "die_id_sha256": "aaaa1111bbbb2222",
                    }
                    bs_doc.update(extra)
                    (root / "bench-burnstate.json").write_text(json.dumps(bs_doc), encoding="utf-8")
                    self._write_media_receipt(
                        root / "media-test-cardA-20261206T092000Z.json",
                        card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
                    )
                    snap = obs.scan(root)
                    self.assertTrue(snap["verification"]["media"]["present"])
                    self.assertTrue(snap["verification"]["media"]["pass"])
                    self.assertFalse(snap["pipeline"]["cold_verified"])
                    self.assertFalse(snap["pipeline"]["verify_complete"])
                    self.assertNotEqual(snap["pipeline"]["stages"][6]["status"], "done")

        # Case C: burnstate-journal verify record naming cardB (without die) never backfills cardA's die
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bench-burnstate.json").write_text(json.dumps({
                "burnstate_format": 2, "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222",
            }), encoding="utf-8")
            (root / "burnstate-journal.jsonl").write_text(
                json.dumps({"event": "cold_verified", "card": "cardB", "rc": 0, "dsov": 1, "ts": "2026-12-06T08:00:00Z"}) + "\n",
                encoding="utf-8",
            )
            self._write_media_receipt(
                root / "media-test-cardA-20261206T092000Z.json",
                card="cardA", die="aaaa1111bbbb2222", passed=True, ts="2026-12-06T09:20:00Z",
            )
            snap = obs.scan(root)
            self.assertFalse(snap["pipeline"]["cold_verified"])
            self.assertFalse(snap["pipeline"]["verify_complete"])
            self.assertTrue(snap["verification"]["media"]["present"])

        # Case D: explicit card_label conflict is rejected even if die matches
        ok_rec, why_rec = obs._match_receipt_identity(
            {"card": "cardA", "die": "aaaa1111bbbb2222"},
            {"card": "cardB", "die": "aaaa1111bbbb2222"},
        )
        self.assertFalse(ok_rec)
        self.assertEqual(why_rec, "card_mismatch")

    def test_p2_raw_memtest_vulkan_multi_gpu_log_attributes_tested_gpu_only(self):
        two_gpu_pass_bus02 = (
            "https://github.com/GpuZelenograd/memtest_vulkan v0.5.0 by GpuZelenograd\n"
            "To finish testing use Ctrl+C\n"
            "\n"
            "0: Bus=0x01:00 DevId=0x20C2   8GB NVIDIA CMP 170HX\n"
            "1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Override index to test: 1\n"
            "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "      1 iteration. Passed  0.1413 seconds  written:   75.0GB1146.1GB/sec        checked:   78.8GB1038.5GB/sec\n"
            "Standard 5-minute test PASSed! Just press Ctrl+C\n"
        )

        # Case A: standalone two-adapter log -> attributes to bus 02 (NOT bus 01), keeps unknown domain/func bdf=None
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "memtest_vulkan.log").write_text(two_gpu_pass_bus02, encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertTrue(hbm["present"])
            self.assertEqual(hbm["bus_dev"], "02:00")
            self.assertEqual(hbm["gpu_index"], 1)
            self.assertIsNone(hbm["bdf"])
            self.assertEqual(snap["bench"]["bdf"], "")
            self.assertEqual(hbm["vram_gib"], 80.0)
            self.assertEqual(hbm["verdict"], "CLEAN")
            self.assertTrue(hbm["pass_evidence"])
            self.assertEqual(hbm["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")
            self.assertIsNone(hbm["cleared_for_production"])

        # Case B: active card on bus 01 (0000:01:00.0) -> bus 02 raw log is NOT credited to bus 01 active card
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plans = root / "plans"
            plans.mkdir()
            (plans / "cardA-cold-20261206T080000.json").write_text(json.dumps({
                "bdf": "0000:01:00.0", "pci_did": "0x20c2", "label": "cold", "utc": "2026-12-06T08:00:00Z",
                "card": "cardA", "die_id_sha256": "aaaa1111bbbb2222",
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0", "FBP_DISABLE": "0x0"},
            }), encoding="utf-8")
            (root / "memtest_vulkan.log").write_text(two_gpu_pass_bus02, encoding="utf-8")
            snap = obs.scan(root)
            self.assertEqual(snap["bench"]["bdf"], "0000:01:00.0")
            self.assertFalse(snap["verification"]["hbm"]["present"])
            self.assertEqual(snap["verification"]["hbm"]["other_card_receipts"], 1)
            other_entries = [e for e in snap["timeline"] if e.get("other_card")]
            self.assertEqual(len(other_entries), 1)
            self.assertIn("02:00", other_entries[0]["title"])
            self.assertNotIn("01:00", other_entries[0]["title"])

        # Case C: active card on bus 02 (0000:02:00.0) -> bus 02 raw log attaches with bus_dev=02:00, bdf=None
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plans = root / "plans"
            plans.mkdir()
            (plans / "cardB-cold-20261206T080000.json").write_text(json.dumps({
                "bdf": "0000:02:00.0", "pci_did": "0x20b5", "label": "cold", "utc": "2026-12-06T08:00:00Z",
                "card": "cardB", "die_id_sha256": "9999888877776666",
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0", "FBP_DISABLE": "0x0"},
            }), encoding="utf-8")
            (root / "memtest_vulkan.log").write_text(two_gpu_pass_bus02, encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertTrue(hbm["present"])
            self.assertEqual(hbm["bus_dev"], "02:00")
            self.assertIsNone(hbm["bdf"])
            self.assertEqual(hbm["verdict"], "CLEAN")

        # Case D: explicit full BDF & UUID on both listed adapters -> binds strictly to adapter 1, never leaks UUID
        uuid_0 = "GPU-11111111-2222-3333-4444-555555555555"
        uuid_1 = "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        two_gpu_explicit = (
            "0: Bus=0x01:00 DevId=0x20C2   8GB NVIDIA CMP 170HX\n"
            f"  PCI: 0000:01:00.0  {uuid_0}\n"
            "1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            f"  PCI: 0001:02:00.0  {uuid_1}\n"
            "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "      1 iteration. Passed  0.1413 seconds\n"
            "Standard 5-minute test PASSed! Just press Ctrl+C\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "memtest_vulkan.log").write_text(two_gpu_explicit, encoding="utf-8")
            snap = obs.scan(root)
            hbm = snap["verification"]["hbm"]
            self.assertTrue(hbm["present"])
            self.assertEqual(hbm["bdf"], "0001:02:00.0")
            self.assertEqual(hbm["bus_dev"], "02:00")
            dumped = json.dumps(snap)
            self.assertNotIn(uuid_0, dumped)
            self.assertNotIn(uuid_1, dumped)

        # Case E: mixed GPUs, pass-before-header, and ambiguous multi-GPU raw logs NEVER report CLEAN
        bad_logs = {
            "mixed_gpus": (
                "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100\n"
                "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100\n"
                "Standard 5-minute test PASSed! Just press Ctrl+C\n"
            ),
            "pass_before_header": (
                "Standard 5-minute test PASSed! Just press Ctrl+C\n"
                "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100\n"
            ),
            "ambiguous_multi_device": (
                "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100\n"
                "1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100\n"
                "      1 iteration. Passed  0.1413 seconds\n"
                "Standard 5-minute test PASSed! Just press Ctrl+C\n"
            ),
        }
        for kind, raw_txt in bad_logs.items():
            with self.subTest(kind=kind):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    (root / "memtest_vulkan.log").write_text(raw_txt, encoding="utf-8")
                    snap = obs.scan(root)
                    hbm = snap["verification"]["hbm"]
                    self.assertTrue(hbm["present"])
                    self.assertNotEqual(hbm["verdict"], "CLEAN")
                    self.assertEqual(hbm["verdict"], "INSUFFICIENT_EVIDENCE")
                    self.assertFalse(hbm["pass_evidence"])
                    self.assertEqual(hbm["ifttt"]["code"], "AMBIGUOUS_GPU_IDENTITY")

    def test_p1_media_uuid_blocks_foreign_hbm_receipt_with_same_card_label_and_slot(self):
        """P1 from V22_RELEASE_REVIEW_5df6b7f: Card A fresh capture (label+die) + Card A media receipt (GPU A UUID)
        MUST reject an older HBM receipt sharing label+slot with GPU B UUID (other_card=True), while accepting GPU A UUID."""
        import subprocess
        cimp_py = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "cimp.py"
        uuid_a = "GPU-aaaaaaaa-1111-2222-3333-444444444444"
        uuid_b = "GPU-bbbbbbbb-1111-2222-3333-444444444444"
        die_a = "a1b2c3d4e5f60718"

        def _setup_case(hbm_uuid: str) -> dict:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                logs = root / "logs"
                pdir = root / "profile"
                plans = pdir / "plans"
                logs.mkdir()
                plans.mkdir(parents=True)
                (pdir / "bench-burnstate.json").write_text(json.dumps({
                    "fresh_cold_captures": {
                        "cardA": {
                            "card": "cardA",
                            "die_id_sha256": die_a,
                            "ts": "2026-12-06T09:00:00Z",
                            "dsov": 1,
                        }
                    },
                }), encoding="utf-8")
                (logs / "media-test-cardA-20261206T092000Z.json").write_text(json.dumps({
                    "schema": "cimp-media-test-v1",
                    "ts": "2026-12-06T09:20:00Z",
                    "card": "cardA",
                    "die_id_sha256": die_a,
                    "bdf": "0000:01:00.0",
                    "gpu_uuid": uuid_a,
                    "report": {"ok": True, "gpu": {"bdf": "0000:01:00.0", "uuid": uuid_a, "name": "NVIDIA A100 80GB PCIe"}},
                    "pass": True,
                    "groups": ["nvdec", "nvjpg_ofa", "ecc"],
                    "nvdec": {"ok": True, "bar0": {"active_engines": 5}},
                    "nvjpg": {"ok": True, "cases": [{"ok": True}]},
                    "ofa": {"ok": True, "cases": [{"ok": True}]},
                    "ecc": {"ok": True, "sweep": {"bandwidth_gibs": 1600.0, "total_gib": 300}},
                    "dmesg_xids": {"new_xids": []},
                    "pci_stub_restored": True,
                }), encoding="utf-8")
                (plans / "cardA-memtest-20261206T080000Z.receipt.json").write_text(json.dumps({
                    "schema": "cimp.mem.receipt.v1",
                    "ts": "2026-12-06T08:00:00Z",
                    "verdict": "CLEAN",
                    "pass_evidence": True,
                    "event_count": 0,
                    "vram_gib": 80.0,
                    "vram_gib_inferred": 80.0,
                    "capacity_verified": True,
                    "card_identity": {
                        "card_label": "cardA",
                        "bdf": "0000:01:00.0",
                        "gpu_uuid": hbm_uuid,
                        "die_id_sha256": None,
                    },
                    "runtime_context": {"ecc_mode": "ON", "driver_retired_pages_64k": 0},
                    "device_health": {"status": "HEALTHY", "health_evidence_complete": True, "cleared_for_production": True},
                    "ifttt": {"code": "VERIFIED_CLEAN_80GB", "severity": "green", "stage": "complete", "headline": "Cleared"},
                }), encoding="utf-8")
                p = subprocess.run(
                    [sys.executable, "-I", str(cimp_py), "observe",
                     "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertNotIn(uuid_a, p.stdout)
                self.assertNotIn(uuid_b, p.stdout)
                return json.loads(p.stdout)

        # Foreign GPU B HBM receipt MUST be rejected to other-card timeline
        d_bad = _setup_case(uuid_b)
        hbm_bad = d_bad["verification"]["hbm"]
        self.assertFalse(hbm_bad["present"])
        self.assertEqual(hbm_bad["other_card_receipts"], 1)
        hbm_tl = [ev for ev in d_bad["timeline"] if "HBM" in str(ev.get("badge", ""))]
        self.assertEqual(len(hbm_tl), 1)
        self.assertTrue(hbm_tl[0]["other_card"])

        # Control: matching GPU A HBM receipt retains CLEAN + cleared_for_production=True
        d_ok = _setup_case(uuid_a)
        hbm_ok = d_ok["verification"]["hbm"]
        self.assertTrue(hbm_ok["present"])
        self.assertEqual(hbm_ok["verdict"], "CLEAN")
        self.assertTrue(hbm_ok["cleared_for_production"])
        self.assertEqual(hbm_ok.get("other_card_receipts", 0), 0)

    def test_p2_media_bdf_blocks_wrong_bus_and_wrong_domain_raw_memtest_logs(self):
        """P2 from V22_RELEASE_REVIEW_5df6b7f: Card A media receipt supplying 0000:01:00.0 MUST reject
        a raw memtest_vulkan log explicitly run on bus 02:00 or PCI domain 0001:01:00.0 (other_card=True),
        while accepting a matching 0000:01:00.0 raw log."""
        import subprocess
        cimp_py = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "cimp.py"
        die_a = "c1d2e3f4a5b60718"
        uuid_a = "GPU-cccccccc-1111-2222-3333-444444444444"

        def _run_raw(log_text: str) -> dict:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                logs = root / "logs"
                pdir = root / "profile"
                logs.mkdir()
                pdir.mkdir()
                (pdir / "bench-burnstate.json").write_text(json.dumps({
                    "fresh_cold_captures": {
                        "cardA": {
                            "card": "cardA",
                            "die_id_sha256": die_a,
                            "ts": "2026-12-06T09:00:00Z",
                            "dsov": 1,
                        }
                    },
                }), encoding="utf-8")
                (logs / "media-test-cardA-20261206T092000Z.json").write_text(json.dumps({
                    "schema": "cimp-media-test-v1",
                    "ts": "2026-12-06T09:20:00Z",
                    "card": "cardA",
                    "die_id_sha256": die_a,
                    "bdf": "0000:01:00.0",
                    "gpu_uuid": uuid_a,
                    "report": {"ok": True, "gpu": {"bdf": "0000:01:00.0", "uuid": uuid_a, "name": "NVIDIA A100 80GB PCIe"}},
                    "pass": True,
                    "groups": ["nvdec", "ecc"],
                    "nvdec": {"ok": True},
                    "ecc": {"ok": True},
                    "dmesg_xids": {"new_xids": []},
                    "pci_stub_restored": True,
                }), encoding="utf-8")
                ml_dir = logs / "memtest-raw"
                ml_dir.mkdir()
                (ml_dir / "memtest_stdout.log").write_text(log_text, encoding="utf-8")
                p = subprocess.run(
                    [sys.executable, "-I", str(cimp_py), "observe",
                     "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                return json.loads(p.stdout)

        # 1. Two-adapter raw log explicitly running bus 02:00 -> other_card=True
        d_bus2 = _run_raw(
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n"
        )
        self.assertFalse(d_bus2["verification"]["hbm"]["present"])
        self.assertEqual(d_bus2["verification"]["hbm"]["other_card_receipts"], 1)
        self.assertTrue(any(ev.get("other_card") and "HBM" in str(ev.get("badge", "")) for ev in d_bus2["timeline"]))

        # 2. Explicit different PCI domain 0001:01:00.0 -> other_card=True
        d_dom1 = _run_raw(
            "Target PCI: 0001:01:00.0\n"
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n"
        )
        self.assertFalse(d_dom1["verification"]["hbm"]["present"])
        self.assertEqual(d_dom1["verification"]["hbm"]["other_card_receipts"], 1)
        self.assertTrue(any(ev.get("other_card") and "HBM" in str(ev.get("badge", "")) for ev in d_dom1["timeline"]))

        # 3. Positive control: matching 0000:01:00.0 raw log retains CLEAN application verdict
        d_match = _run_raw(
            "Target PCI: 0000:01:00.0\n"
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n"
        )
        self.assertTrue(d_match["verification"]["hbm"]["present"])
        self.assertEqual(d_match["verification"]["hbm"]["verdict"], "CLEAN")
        self.assertEqual(d_match["verification"]["hbm"]["bdf"], "0000:01:00.0")

    def test_p1_slot_move_die_matched_media_uuid_still_blocks_foreign_hbm_receipt(self):
        """P1 from V22_RELEASE_REVIEW_322f1ef: Card A moved from 0000:01:00.0 to 0000:02:00.0.
        Die-matched media receipt from previous slot 01 MUST retain current slot 02 AND propagate GPU A UUID
        so GPU B's HBM receipt on slot 02 goes to other_card=True, while GPU A's HBM receipt retains clearance,
        and a label-only media receipt from slot 01 (no matching die) cannot corroborate a slot move."""
        import subprocess
        cimp_py = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "cimp.py"
        uuid_a = "GPU-aaaaaaaa-9999-2222-3333-444444444444"
        uuid_b = "GPU-bbbbbbbb-9999-2222-3333-444444444444"
        die_a = "d1e2f3a4b5c60718"

        def _run_case(*, media_bdf: str, media_die: str | None, hbm_uuid: str) -> dict:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                logs = root / "logs"
                pdir = root / "profile"
                plans = pdir / "plans"
                logs.mkdir()
                plans.mkdir(parents=True)
                # Current cold snapshot on slot 0000:02:00.0 with Card A die
                (plans / "cardA-cold-20261206T093000.json").write_text(json.dumps({
                    "label": "cardA",
                    "bdf": "0000:02:00.0",
                    "utc": "2026-12-06T09:30:00Z",
                    "identity": {"die_id_sha256": die_a},
                    "regs": {"DSOV": "0x1", "EN_SW": "0x0", "FBP_DISABLE": "0x840", "FBP_DEFECTIVE": "0x840"},
                }), encoding="utf-8")
                (pdir / "bench-burnstate.json").write_text(json.dumps({
                    "fresh_cold_captures": {
                        "cardA": {
                            "card": "cardA",
                            "die_id_sha256": die_a,
                            "ts": "2026-12-06T09:30:00Z",
                            "dsov": 1,
                        }
                    },
                }), encoding="utf-8")
                media_doc = {
                    "schema": "cimp-media-test-v1",
                    "ts": "2026-12-06T08:30:00Z",
                    "card": "cardA",
                    "bdf": media_bdf,
                    "gpu_uuid": uuid_a,
                    "pass": True,
                    "groups": ["nvdec", "ecc"],
                    "report": {
                        "ok": True,
                        "gpu": {"bdf": media_bdf, "uuid": uuid_a, "name": "NVIDIA A100 80GB PCIe"},
                        "nvdec": {"ok": True},
                        "ecc": {"ok": True},
                        "driver_restored": True,
                    },
                }
                if media_die is not None:
                    media_doc["die_id_sha256"] = media_die
                (logs / "media-test-cardA-20261206T083000Z.json").write_text(json.dumps(media_doc), encoding="utf-8")
                (plans / "cardA-memtest-20261206T091500Z.receipt.json").write_text(json.dumps({
                    "schema": "cimp.mem.receipt.v1",
                    "ts": "2026-12-06T09:15:00Z",
                    "verdict": "CLEAN",
                    "pass_evidence": True,
                    "event_count": 0,
                    "vram_gib": 80.0,
                    "vram_gib_inferred": 80.0,
                    "capacity_verified": True,
                    "card_identity": {
                        "card_label": "cardA",
                        "bdf": "0000:02:00.0",
                        "gpu_uuid": hbm_uuid,
                        "die_id_sha256": None,
                    },
                    "runtime_context": {"ecc_mode": "ON", "driver_retired_pages_64k": 0},
                    "device_health": {"status": "HEALTHY", "health_evidence_complete": True, "cleared_for_production": True},
                    "ifttt": {"code": "VERIFIED_CLEAN_80GB", "severity": "green", "stage": "complete", "headline": "Cleared"},
                }), encoding="utf-8")
                p = subprocess.run(
                    [sys.executable, "-I", str(cimp_py), "observe",
                     "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertNotIn(uuid_a, p.stdout)
                self.assertNotIn(uuid_b, p.stdout)
                return json.loads(p.stdout)

        # 1. Previous slot 01 die-matched media + GPU B HBM on slot 02 -> retain slot 02, exclude GPU B (other_card=True)
        d_prev_b = _run_case(media_bdf="0000:01:00.0", media_die=die_a, hbm_uuid=uuid_b)
        self.assertEqual(d_prev_b["bench"]["bdf"], "0000:02:00.0")
        self.assertTrue(d_prev_b["verification"]["media"]["present"])
        self.assertFalse(d_prev_b["verification"]["hbm"]["present"])
        self.assertEqual(d_prev_b["verification"]["hbm"]["other_card_receipts"], 1)
        hbm_tl = [ev for ev in d_prev_b["timeline"] if "HBM" in str(ev.get("badge", ""))]
        self.assertEqual(len(hbm_tl), 1)
        self.assertTrue(hbm_tl[0]["other_card"])

        # 2. Previous slot 01 die-matched media + GPU A HBM on slot 02 -> retain slot 02 and clearance
        d_prev_a = _run_case(media_bdf="0000:01:00.0", media_die=die_a, hbm_uuid=uuid_a)
        self.assertEqual(d_prev_a["bench"]["bdf"], "0000:02:00.0")
        self.assertTrue(d_prev_a["verification"]["hbm"]["present"])
        self.assertEqual(d_prev_a["verification"]["hbm"]["verdict"], "CLEAN")
        self.assertTrue(d_prev_a["verification"]["hbm"]["cleared_for_production"])

        # 3. Label-only media receipt from previous slot 01 (NO matching die) MUST NOT corroborate a slot move
        d_nodie = _run_case(media_bdf="0000:01:00.0", media_die=None, hbm_uuid=uuid_a)
        self.assertEqual(d_nodie["bench"]["bdf"], "0000:02:00.0")
        self.assertFalse(d_nodie["verification"]["media"]["present"])
        self.assertEqual(d_nodie["verification"]["media"]["other_card_receipts"], 1)

    def test_p1_standalone_media_receipt_never_poisons_die_verified_uuid_or_hbm_clearance(self):
        """P1 from V22_RELEASE_REVIEW_05acc37: Card A at slot 02 has a selected 08:00 die-verified media
        receipt (no UUID) and an earlier 06:00 die-verified media receipt (GPU A UUID at former slot 01).
        Adding a standalone unverified-die media receipt (same label + slot 02, GPU B UUID) at 07:00 or 09:00,
        or changing file creation/mtime order, MUST NEVER poison Card A's UUID, mark A's 06:00 receipt foreign,
        give GPU B's HBM clearance to A, or reject GPU A's HBM clearance."""
        import os
        import subprocess
        import cimp_media as cm

        cimp_py = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "cimp.py"
        uuid_a = "GPU-aaaaaaaa-2222-3333-4444-555555555555"
        uuid_b = "GPU-bbbbbbbb-2222-3333-4444-555555555555"
        die_a = "e1f2a3b4c5d60718" * 4

        def _write_media(path: Path, *, ts: str, bdf: str, uuid: str, verified: bool, mtime_s: int):
            rep = {
                "ok": True,
                "driver_restored": True,
                "gpu": {"bdf": bdf, "name": "NVIDIA A100 80GB PCIe"},
                "nvdec": {"ok": True},
                "ecc": {"ok": True},
            }
            if uuid:
                rep["gpu"]["uuid"] = uuid
            out_p, _ = cm.save_media_test_receipt(
                out_dir=str(path.parent),
                card_label="cardA",
                groups=["nvdec", "ecc"],
                passed=True,
                errors=[],
                report=rep,
                die_id_sha256=die_a if verified else "",
                live_die_verified=verified,
                explicit_path=path,
            )
            doc = json.loads(Path(out_p).read_text(encoding="utf-8"))
            doc["ts"] = ts
            Path(out_p).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.utime(out_p, (mtime_s, mtime_s))

        def _write_hbm(path: Path, *, ts: str, uuid: str, mtime_s: int):
            path.write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1",
                "ts": ts,
                "verdict": "CLEAN",
                "pass_evidence": True,
                "event_count": 0,
                "vram_gib": 80.0,
                "vram_gib_inferred": 80.0,
                "capacity_verified": True,
                "card_identity": {
                    "card_label": "cardA",
                    "bdf": "0000:02:00.0",
                    "gpu_uuid": uuid,
                    "die_id_sha256": None,
                },
                "runtime_context": {"ecc_mode": "ON", "driver_retired_pages_64k": 0},
                "device_health": {"status": "HEALTHY", "health_evidence_complete": True, "cleared_for_production": True},
                "ifttt": {"code": "VERIFIED_CLEAN_80GB", "severity": "green", "stage": "complete", "headline": "Cleared"},
            }), encoding="utf-8")
            os.utime(path, (mtime_s, mtime_s))

        def _run_case(*, include_standalone: bool, standalone_ts: str = "2026-12-06T07:00:00Z",
                      hbm_specs: list[tuple[str, str, str, int]], reverse_mtimes: bool = False) -> dict:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                logs = root / "logs"
                pdir = root / "profile"
                plans = pdir / "plans"
                logs.mkdir()
                plans.mkdir(parents=True)
                (plans / "cardA-cold-20261206T081000.json").write_text(json.dumps({
                    "label": "cardA",
                    "bdf": "0000:02:00.0",
                    "utc": "2026-12-06T08:10:00Z",
                    "identity": {"die_id_sha256": die_a},
                    "regs": {"DSOV": "0x1", "EN_SW": "0x0", "FBP_DISABLE": "0x840", "FBP_DEFECTIVE": "0x840"},
                }), encoding="utf-8")
                (pdir / "bench-burnstate.json").write_text(json.dumps({
                    "fresh_cold_captures": {
                        "cardA": {
                            "card": "cardA",
                            "die_id_sha256": die_a,
                            "ts": "2026-12-06T08:10:00Z",
                            "dsov": 1,
                        }
                    },
                }), encoding="utf-8")

                t06 = 1796540000 if not reverse_mtimes else 1796530000
                t07 = 1796543600 if not reverse_mtimes else 1796550000
                t08 = 1796547200 if not reverse_mtimes else 1796540000
                _write_media(
                    logs / "media-test-cardA-20261206T060000Z.json",
                    ts="2026-12-06T06:00:00Z", bdf="0000:01:00.0", uuid=uuid_a, verified=True, mtime_s=t06,
                )
                _write_media(
                    logs / "media-test-cardA-20261206T080000Z.json",
                    ts="2026-12-06T08:00:00Z", bdf="0000:02:00.0", uuid="", verified=True, mtime_s=t08,
                )
                if include_standalone:
                    _write_media(
                        logs / "media-test-cardA-standalone.json",
                        ts=standalone_ts, bdf="0000:02:00.0", uuid=uuid_b, verified=False, mtime_s=t07,
                    )
                for fname, hts, huuid, hmtime in hbm_specs:
                    _write_hbm(plans / fname, ts=hts, uuid=huuid, mtime_s=hmtime)

                p = subprocess.run(
                    [sys.executable, "-I", str(cimp_py), "observe",
                     "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertNotIn(uuid_a, p.stdout)
                self.assertNotIn(uuid_b, p.stdout)
                return json.loads(p.stdout)

        # 1. Exact b255 matrix: standalone absent vs present (07:00), and newer standalone (09:00) + reversed mtimes
        for label, inc_st, st_ts, rev in [
            ("absent", False, "2026-12-06T07:00:00Z", False),
            ("present_0700", True, "2026-12-06T07:00:00Z", False),
            ("present_0700_reversed_mtime", True, "2026-12-06T07:00:00Z", True),
            ("present_0900_newer_standalone", True, "2026-12-06T09:00:00Z", True),
        ]:
            with self.subTest(case=label, target="hbm_A"):
                d_a = _run_case(
                    include_standalone=inc_st, standalone_ts=st_ts, reverse_mtimes=rev,
                    hbm_specs=[("cardA-memtest-a.receipt.json", "2026-12-06T08:20:00Z", uuid_a, 1796548000)],
                )
                self.assertEqual(d_a["bench"]["bdf"], "0000:02:00.0")
                self.assertTrue(d_a["verification"]["media"]["present"])
                self.assertEqual(d_a["verification"]["media"]["file"], "media-test-cardA-20261206T080000Z.json")
                self.assertTrue(d_a["verification"]["hbm"]["present"])
                self.assertEqual(d_a["verification"]["hbm"]["verdict"], "CLEAN")
                self.assertTrue(d_a["verification"]["hbm"]["cleared_for_production"])
                self.assertEqual(d_a["verification"]["hbm"]["other_card_receipts"], 0)
                other_media_srcs = [
                    ev["source"] for ev in d_a["timeline"]
                    if ev.get("other_card") and "MEDIA" in str(ev.get("badge", ""))
                ]
                self.assertNotIn("media-test-cardA-20261206T060000Z.json", other_media_srcs)
                if inc_st:
                    self.assertIn("media-test-cardA-standalone.json", other_media_srcs)
                    self.assertEqual(d_a["verification"]["media"]["other_card_receipts"], 1)
                else:
                    self.assertEqual(other_media_srcs, [])

            with self.subTest(case=label, target="hbm_B"):
                d_b = _run_case(
                    include_standalone=inc_st, standalone_ts=st_ts, reverse_mtimes=rev,
                    hbm_specs=[("cardA-memtest-b.receipt.json", "2026-12-06T08:20:00Z", uuid_b, 1796548000)],
                )
                self.assertEqual(d_b["bench"]["bdf"], "0000:02:00.0")
                self.assertEqual(d_b["verification"]["media"]["file"], "media-test-cardA-20261206T080000Z.json")
                self.assertFalse(d_b["verification"]["hbm"]["present"])
                self.assertEqual(d_b["verification"]["hbm"]["other_card_receipts"], 1)
                hbm_tl = [ev for ev in d_b["timeline"] if "HBM" in str(ev.get("badge", ""))]
                self.assertEqual(len(hbm_tl), 1)
                self.assertTrue(hbm_tl[0]["other_card"])
                other_media_srcs = [
                    ev["source"] for ev in d_b["timeline"]
                    if ev.get("other_card") and "MEDIA" in str(ev.get("badge", ""))
                ]
                self.assertNotIn("media-test-cardA-20261206T060000Z.json", other_media_srcs)

        # 2. Both HBM A and newer HBM B present simultaneously alongside standalone B media receipt
        d_both = _run_case(
            include_standalone=True, standalone_ts="2026-12-06T09:00:00Z", reverse_mtimes=True,
            hbm_specs=[
                ("cardA-memtest-a.receipt.json", "2026-12-06T08:20:00Z", uuid_a, 1796548000),
                ("cardA-memtest-b.receipt.json", "2026-12-06T08:30:00Z", uuid_b, 1796549000),
            ],
        )
        self.assertEqual(d_both["bench"]["bdf"], "0000:02:00.0")
        self.assertTrue(d_both["verification"]["hbm"]["present"])
        self.assertEqual(d_both["verification"]["hbm"]["file"], "cardA-memtest-a.receipt.json")
        self.assertTrue(d_both["verification"]["hbm"]["cleared_for_production"])
        self.assertEqual(d_both["verification"]["hbm"]["other_card_receipts"], 1)
        hbm_other_srcs = [
            ev["source"] for ev in d_both["timeline"]
            if ev.get("other_card") and "HBM" in str(ev.get("badge", ""))
        ]
        self.assertEqual(hbm_other_srcs, ["cardA-memtest-b.receipt.json"])

    def test_p1_81_media_files_and_uncorroborated_hbm_clearance_gate(self):
        """P1 from V22_RELEASE_REVIEW_85e70b0: With 81 media receipts (80 standalone B + 1 oldest die-verified A),
        touching or restoring file mtime MUST leave B's HBM clearance off A's pane (other_card=True) while A's
        matching HBM receipt retains clearance; and if durable identity cannot be established (no corroborating
        receipt or scan limit hit), production clearance MUST stay unknown (None), never True."""
        import os
        import subprocess
        import cimp_media as cm

        cimp_py = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "cimp.py"
        uuid_a = "GPU-aaaaaaaa-3333-4444-5555-666666666666"
        uuid_b = "GPU-bbbbbbbb-3333-4444-5555-666666666666"
        die_a = "f1e2d3c4b5a69788" * 4

        def _build_fixture(td: str, *, a_oldest: bool, hbm_uuid: str, include_verified_a: bool = True, n_standalone: int = 80):
            root = Path(td)
            logs = root / "logs"
            pdir = root / "profile"
            plans = pdir / "plans"
            logs.mkdir()
            plans.mkdir(parents=True)
            (plans / "cardA-cold-20261206T081000.json").write_text(json.dumps({
                "label": "cardA",
                "bdf": "0000:02:00.0",
                "utc": "2026-12-06T08:10:00Z",
                "identity": {"die_id_sha256": die_a},
                "regs": {"DSOV": "0x1", "EN_SW": "0x0", "FBP_DISABLE": "0x840", "FBP_DEFECTIVE": "0x840"},
            }), encoding="utf-8")
            (pdir / "bench-burnstate.json").write_text(json.dumps({
                "fresh_cold_captures": {
                    "cardA": {
                        "card": "cardA",
                        "die_id_sha256": die_a,
                        "ts": "2026-12-06T08:10:00Z",
                        "dsov": 1,
                    }
                },
            }), encoding="utf-8")

            base_mtime = 1796540000
            for i in range(n_standalone):
                mp = logs / f"media-test-cardA-standalone-{i:03d}.json"
                rep = {
                    "ok": True,
                    "driver_restored": True,
                    "gpu": {"bdf": "0000:02:00.0", "uuid": uuid_b, "name": "NVIDIA A100 80GB PCIe"},
                    "nvdec": {"ok": True},
                    "ecc": {"ok": True},
                }
                out_p, _ = cm.save_media_test_receipt(
                    out_dir=str(logs),
                    card_label="cardA",
                    groups=["nvdec", "ecc"],
                    passed=True,
                    errors=[],
                    report=rep,
                    die_id_sha256="",
                    live_die_verified=False,
                    explicit_path=mp,
                )
                doc = json.loads(Path(out_p).read_text(encoding="utf-8"))
                doc["ts"] = f"2026-12-06T07:{i // 60:02d}:{i % 60:02d}Z"
                Path(out_p).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                os.utime(out_p, (base_mtime + 100 + i, base_mtime + 100 + i))

            if include_verified_a:
                va_path = logs / "media-test-cardA-20261206T060000Z.json"
                rep_a = {
                    "ok": True,
                    "driver_restored": True,
                    "gpu": {"bdf": "0000:01:00.0", "uuid": uuid_a, "name": "NVIDIA A100 80GB PCIe"},
                    "nvdec": {"ok": True},
                    "ecc": {"ok": True},
                }
                out_a, _ = cm.save_media_test_receipt(
                    out_dir=str(logs),
                    card_label="cardA",
                    groups=["nvdec", "ecc"],
                    passed=True,
                    errors=[],
                    report=rep_a,
                    die_id_sha256=die_a,
                    live_die_verified=True,
                    explicit_path=va_path,
                )
                doc_a = json.loads(Path(out_a).read_text(encoding="utf-8"))
                doc_a["ts"] = "2026-12-06T06:00:00Z"
                Path(out_a).write_text(json.dumps(doc_a, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                va_mtime = (base_mtime + 10) if a_oldest else (base_mtime + 5000)
                os.utime(out_a, (va_mtime, va_mtime))

            (plans / "cardA-memtest-20261206T082000Z.receipt.json").write_text(json.dumps({
                "schema": "cimp.mem.receipt.v1",
                "ts": "2026-12-06T08:20:00Z",
                "verdict": "CLEAN",
                "pass_evidence": True,
                "event_count": 0,
                "vram_gib": 80.0,
                "vram_gib_inferred": 80.0,
                "capacity_verified": True,
                "card_identity": {
                    "card_label": "cardA",
                    "bdf": "0000:02:00.0",
                    "gpu_uuid": hbm_uuid,
                    "die_id_sha256": None,
                },
                "runtime_context": {"ecc_mode": "ON", "driver_retired_pages_64k": 0},
                "device_health": {"status": "HEALTHY", "health_evidence_complete": True, "cleared_for_production": True},
                "ifttt": {"code": "VERIFIED_CLEAN_80GB", "severity": "green", "stage": "complete", "headline": "Cleared"},
            }), encoding="utf-8")
            return logs, pdir

        def _run_cli(logs: Path, pdir: Path) -> dict:
            p = subprocess.run(
                [sys.executable, "-I", str(cimp_py), "observe",
                 "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn(uuid_a, p.stdout)
            self.assertNotIn(uuid_b, p.stdout)
            return json.loads(p.stdout)

        # 1. 81 media files: oldest vs newest mtime for A's verified receipt -> IDENTICAL rejection of B and clearance of A
        for a_oldest in (True, False):
            with self.subTest(files=81, a_oldest=a_oldest, target="hbm_B"):
                with tempfile.TemporaryDirectory() as td:
                    logs, pdir = _build_fixture(td, a_oldest=a_oldest, hbm_uuid=uuid_b)
                    d = _run_cli(logs, pdir)
                    self.assertEqual(d["bench"]["bdf"], "0000:02:00.0")
                    self.assertTrue(d["verification"]["media"]["present"])
                    self.assertEqual(d["verification"]["media"]["file"], "media-test-cardA-20261206T060000Z.json")
                    self.assertFalse(d["verification"]["hbm"]["present"])
                    self.assertEqual(d["verification"]["hbm"]["other_card_receipts"], 1)
                    hbm_tl = [ev for ev in d["timeline"] if "HBM" in str(ev.get("badge", ""))]
                    self.assertEqual(len(hbm_tl), 1)
                    self.assertTrue(hbm_tl[0]["other_card"])

            with self.subTest(files=81, a_oldest=a_oldest, target="hbm_A"):
                with tempfile.TemporaryDirectory() as td:
                    logs, pdir = _build_fixture(td, a_oldest=a_oldest, hbm_uuid=uuid_a)
                    d = _run_cli(logs, pdir)
                    self.assertEqual(d["bench"]["bdf"], "0000:02:00.0")
                    self.assertTrue(d["verification"]["hbm"]["present"])
                    self.assertTrue(d["verification"]["hbm"]["cleared_for_production"])
                    self.assertTrue(d["verification"]["hbm"]["identity_corroborated"])
                    self.assertEqual(d["verification"]["hbm"]["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

        # 2. Fail-closed gate when NO die-verified receipt links A's die to any UUID: clearance MUST stay None
        with self.subTest(case="no_corroborating_media_receipt"):
            with tempfile.TemporaryDirectory() as td:
                logs, pdir = _build_fixture(td, a_oldest=True, hbm_uuid=uuid_b, include_verified_a=False, n_standalone=2)
                d = _run_cli(logs, pdir)
                self.assertEqual(d["bench"]["bdf"], "0000:02:00.0")
                hbm = d["verification"]["hbm"]
                self.assertIsNone(hbm.get("cleared_for_production"))
                self.assertFalse(hbm.get("identity_corroborated", True))
                self.assertEqual(hbm["ifttt"]["code"], "UNCORROBORATED_GPU_IDENTITY")

        # 3. Fail-closed gate when scan limit prevents matching A's oldest receipt: clearance MUST stay None
        with self.subTest(case="scan_limit_truncated"):
            with tempfile.TemporaryDirectory() as td:
                logs, pdir = _build_fixture(td, a_oldest=True, hbm_uuid=uuid_b, include_verified_a=True, n_standalone=4)
                orig_cap = obs._MAX_IDENTITY_SCAN_FILES
                try:
                    obs._MAX_IDENTITY_SCAN_FILES = 2
                    d = obs.scan(logs, profile_dir=pdir)
                finally:
                    obs._MAX_IDENTITY_SCAN_FILES = orig_cap
                hbm = d["verification"]["hbm"]
                self.assertIsNone(hbm.get("cleared_for_production"))
                self.assertFalse(hbm.get("identity_corroborated", True))
                self.assertEqual(hbm["ifttt"]["code"], "UNCORROBORATED_GPU_IDENTITY")

    def test_p2_label_only_profile_standalone_media_cannot_grant_hbm_clearance(self):
        """P2 from V22_RELEASE_REVIEW_27c912a: When a profile identifies card A by label alone
        (no current die_id_sha256 or gpu_uuid), adding GPU B's standalone media receipt
        (live_die_verified=false) MUST leave A's HBM clearance unknown (None / UNCORROBORATED_GPU_IDENTITY),
        while a current active UUID match or a die-verified receipt binding that UUID still grants clearance."""
        import subprocess
        import cimp_media as cm

        cimp_py = Path(__file__).resolve().parents[1] / "tools" / "cimp" / "cimp.py"
        uuid_a = "GPU-aaaaaaaa-4444-5555-6666-777777777777"
        uuid_b = "GPU-bbbbbbbb-4444-5555-6666-777777777777"
        die_a = "1234abcd5678ef90" * 4

        def _run_case(*, add_standalone_media: bool, active_uuid: str = "", active_die: str = "",
                      media_verified: bool = False, media_uuid: str = uuid_b, hbm_uuid: str = uuid_b) -> dict:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                logs = root / "logs"
                pdir = root / "profile"
                plans = pdir / "plans"
                logs.mkdir()
                plans.mkdir(parents=True)
                bs_doc = {"burnstate_format": 2, "card": "cardA"}
                if active_uuid:
                    bs_doc["gpu_uuid"] = active_uuid
                if active_die:
                    bs_doc["die_id_sha256"] = active_die
                (pdir / "bench-burnstate.json").write_text(json.dumps(bs_doc), encoding="utf-8")

                if add_standalone_media:
                    rep = {
                        "ok": True,
                        "driver_restored": True,
                        "gpu": {"bdf": "0000:02:00.0", "uuid": media_uuid, "name": "NVIDIA A100 80GB PCIe"},
                        "nvdec": {"ok": True},
                        "ecc": {"ok": True},
                    }
                    cm.save_media_test_receipt(
                        out_dir=str(logs),
                        card_label="cardA",
                        groups=["nvdec", "ecc"],
                        passed=True,
                        errors=[],
                        report=rep,
                        die_id_sha256=active_die if media_verified else "",
                        live_die_verified=media_verified,
                        explicit_path=logs / "media-test-cardA-20261206T080000Z.json",
                    )

                (plans / "cardA-memtest-20261206T082000Z.receipt.json").write_text(json.dumps({
                    "schema": "cimp.mem.receipt.v1",
                    "ts": "2026-12-06T08:20:00Z",
                    "verdict": "CLEAN",
                    "pass_evidence": True,
                    "event_count": 0,
                    "vram_gib": 80.0,
                    "vram_gib_inferred": 80.0,
                    "capacity_verified": True,
                    "card_identity": {
                        "card_label": "cardA",
                        "bdf": "0000:02:00.0",
                        "gpu_uuid": hbm_uuid,
                        "die_id_sha256": None,
                    },
                    "runtime_context": {"ecc_mode": "ON", "driver_retired_pages_64k": 0},
                    "device_health": {"status": "HEALTHY", "health_evidence_complete": True, "cleared_for_production": True},
                    "ifttt": {"code": "VERIFIED_CLEAN_80GB", "severity": "green", "stage": "complete", "headline": "Cleared"},
                }), encoding="utf-8")

                p = subprocess.run(
                    [sys.executable, "-I", str(cimp_py), "observe",
                     "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertNotIn(uuid_a, p.stdout)
                self.assertNotIn(uuid_b, p.stdout)
                return json.loads(p.stdout)

        # 1. Label-only profile + HBM B alone -> clearance unknown
        d_alone = _run_case(add_standalone_media=False)
        self.assertFalse(d_alone["verification"]["hbm"]["identity_corroborated"])
        self.assertIsNone(d_alone["verification"]["hbm"]["cleared_for_production"])
        self.assertEqual(d_alone["verification"]["hbm"]["ifttt"]["code"], "UNCORROBORATED_GPU_IDENTITY")

        # 2. Label-only profile + standalone media B (live_die_verified=False) + HBM B -> clearance MUST stay unknown
        d_with_st = _run_case(add_standalone_media=True, media_verified=False, media_uuid=uuid_b, hbm_uuid=uuid_b)
        self.assertFalse(d_with_st["verification"]["hbm"]["identity_corroborated"])
        self.assertIsNone(d_with_st["verification"]["hbm"]["cleared_for_production"])
        self.assertEqual(d_with_st["verification"]["hbm"]["ifttt"]["code"], "UNCORROBORATED_GPU_IDENTITY")

        # 3. Positive control: current active UUID on profile matching HBM A still grants clearance
        d_uuid = _run_case(add_standalone_media=False, active_uuid=uuid_a, hbm_uuid=uuid_a)
        self.assertTrue(d_uuid["verification"]["hbm"]["identity_corroborated"])
        self.assertTrue(d_uuid["verification"]["hbm"]["cleared_for_production"])
        self.assertEqual(d_uuid["verification"]["hbm"]["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

        # 4. Positive control: verified active die + die-verified media binding UUID A still grants clearance
        d_die = _run_case(add_standalone_media=True, active_die=die_a, media_verified=True, media_uuid=uuid_a, hbm_uuid=uuid_a)
        self.assertTrue(d_die["verification"]["hbm"]["identity_corroborated"])
        self.assertTrue(d_die["verification"]["hbm"]["cleared_for_production"])
        self.assertEqual(d_die["verification"]["hbm"]["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

    def test_b275_snapshot_inferred_burned_ops_and_favicon_and_driver_norm(self):
        """Regression b275: Observer infers burned rows from matching-die cold/postburn snapshot when local
        bench burn journals are absent, normalizes driver='None' to 'unbound', and serves 204 for /favicon.ico."""
        import subprocess
        cimp_py = Path(__file__).resolve().parent.parent / "tools" / "cimp" / "cimp.py"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            logs = root / "logs"
            pdir = root / "profile"
            plans = pdir / "plans"
            logs.mkdir()
            plans.mkdir(parents=True)

            die_rows = ["0x00000000"] * 512
            for idx, r in enumerate(range(8, 16)):
                die_rows[r] = f"0x1111000{idx}"
            die_rows[327] = "0x416a0942"
            die_rows[328] = "0x41ea0982"
            import hashlib
            die_hex = hashlib.sha256(
                "".join(f"{int(die_rows[r], 0):08x}" for r in range(8, 16)).encode("ascii")
            ).hexdigest()

            (plans / "a10-plan.json").write_text(json.dumps({
                "card": "a10", "sku": "8gb", "devid_target": "0x20b5",
                "die_id_sha256": die_hex,
                "groups": ["a100_devid"], "allow_red_groups": ["a100_devid"],
                "burn": [
                    {"row": 327, "chain": 2, "block": 37, "record": "0x416a0942", "fields": ["pcie_devida"]},
                    {"row": 328, "chain": 2, "block": 38, "record": "0x41ea0982", "fields": ["pcie_devida", "pcie_devidb"]},
                ],
                "column_writes": [],
            }), encoding="utf-8")
            (plans / "a10-cold-ext-20261206T200000.json").write_text(json.dumps({
                "label": "cold-ext", "utc": "2026-12-06T20:00:00Z", "bdf": "0000:01:00.0",
                "identity": {"driver": "None", "device": "0x20b5", "die_id_sha256": die_hex},
                "regs": {"DEVIDA": "0x000020b5", "DSOV": "0x1", "EN_SW_OVERRIDE": "0x0",
                         "GFW_BOOT_118234": "0x000003ff", "GPC_DISABLE": "0x2", "FBP_DISABLE": "0x24"},
                "rows": die_rows, "sm_status_now": 110, "sm_ceiling_nondefective": 110,
            }), encoding="utf-8")

            p = subprocess.run(
                [sys.executable, "-I", str(cimp_py), "observe",
                 "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            pl = out["burn"]["plan"]
            self.assertEqual(pl["burned_ops"], 0)
            self.assertEqual(pl["matched_ops"], 2)
            self.assertEqual(pl["progress_source"], "snapshot")
            self.assertEqual(pl["total_ops"], 2)
            self.assertEqual(pl["rows_truncated"], 0)
            self.assertTrue(all(r["status"] == "matched" for r in pl["rows"]))

            # 41-row plan counts all 41 snapshot matches BEFORE 40-row display truncation
            big_rows = list(die_rows)
            big_burn = []
            for idx in range(41):
                rnum = 300 + idx
                word = 0x41000001 + idx
                big_rows[rnum] = hex(word)
                big_burn.append({"row": rnum, "record": hex(word), "fields": [f"f{idx}"]})
            (plans / "a10-plan.json").write_text(json.dumps({
                "card": "a10", "sku": "8gb", "devid_target": "0x20b5",
                "die_id_sha256": die_hex, "groups": ["compute"],
                "burn": big_burn, "column_writes": [],
            }), encoding="utf-8")
            (plans / "a10-cold-ext-20261206T200000.json").write_text(json.dumps({
                "label": "cold-ext", "utc": "2026-12-06T20:00:00Z", "bdf": "0000:01:00.0",
                "identity": {"driver": "None", "device": "0x20b5", "die_id_sha256": die_hex},
                "regs": {"DEVIDA": "0x000020b5", "DSOV": "0x1", "EN_SW_OVERRIDE": "0x0",
                         "GFW_BOOT_118234": "0x000003ff", "GPC_DISABLE": "0x2", "FBP_DISABLE": "0x24"},
                "rows": big_rows, "sm_status_now": 110, "sm_ceiling_nondefective": 110,
            }), encoding="utf-8")
            p41 = subprocess.run(
                [sys.executable, "-I", str(cimp_py), "observe",
                 "--logs", str(logs), "--profile-dir", str(pdir), "--json"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p41.returncode, 0, p41.stderr)
            big_pl = json.loads(p41.stdout)["burn"]["plan"]
            self.assertEqual(big_pl["total_ops"], 41)
            self.assertEqual(big_pl["burned_ops"], 0)
            self.assertEqual(big_pl["matched_ops"], 41)
            self.assertEqual(big_pl["progress_source"], "snapshot")
            self.assertEqual(big_pl["rows_truncated"], 1)
            self.assertEqual(len(big_pl["rows"]), 40)
            self.assertTrue(all(r["status"] == "matched" for r in big_pl["rows"]))
            self.assertEqual(out["bench"]["driver"], "unbound")
            obs_html = (Path(__file__).resolve().parent.parent / "tools" / "cimp" / "observer.html").read_text(encoding="utf-8")
            self.assertIn("function shortTs(ts, sortMs)", obs_html)
