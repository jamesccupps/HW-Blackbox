"""HW Blackbox's logic, without Windows' state: run with  python -m unittest discover -s tests  (from the project)."""
import datetime as dt
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hwblackbox import config, paths  # noqa: E402

DAY = 86400


class TempData(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="hwb-test-")
        paths.init(self.dir)
        paths.P.make("logs", "state", "incidents", "sessions")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class Recorder:
    """A journal that keeps records in a list."""
    def __init__(self):
        self.recs = []

    def write(self, kind, payload=None, hard=True):
        self.recs.append(dict({"kind": kind}, **(payload or {})))

    def recent(self, seconds):
        return []


class ConfigTest(TempData):
    def write(self, text, bom=False):
        with open(paths.P.config, "wb") as f:
            f.write((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))

    def test_defaults_without_a_file(self):
        cfg = config.load()
        self.assertEqual(cfg["dashboard"]["port"], 9070)
        self.assertNotIn("error", cfg)

    def test_byte_order_mark(self):
        self.write('{"dashboard": {"port": 9071}}', bom=True)
        cfg = config.load()
        self.assertEqual(cfg["dashboard"]["port"], 9071)
        self.assertNotIn("error", cfg)

    def test_unreadable_keeps_defaults(self):
        self.write("{not json")
        cfg = config.load()
        self.assertIn("error", cfg)
        self.assertEqual(cfg["dashboard"]["port"], 9070)

    def test_watch_rules_checked(self):
        self.write(json.dumps({"watch": [{"exe": "a.exe"}, {"label": "no exe"}, "junk",
                                         {"exe": "b.exe", "ports": [8080, "x", "9090"]}],
                               "sensors": {"interval_s": 0.01}, "disk_warn_gb": "lots"}))
        cfg = config.load()
        self.assertEqual([w["exe"] for w in cfg["watch"]], ["a.exe", "b.exe"])
        self.assertEqual(cfg["watch"][0]["label"], "a.exe")
        self.assertEqual(cfg["watch"][1]["ports"], [8080, 9090])
        self.assertEqual(cfg["sensors"]["interval_s"], 1.0)          # (clamped)
        self.assertIn("disk_warn_gb", cfg.get("error", ""))

    def test_disk_settings_are_live(self):
        self.assertEqual((config.defaults()["disk_warn_gb"], config.defaults()["disk_drop_gb"]), (10, 10))
        self.assertIn("disk_drop_gb", config.LIVE)
        self.write('{"disk_drop_gb": 5}')
        self.assertEqual(config.load()["disk_drop_gb"], 5)

    def test_public_hides_the_env_file(self):
        self.assertNotIn("env_file", config.public(config.load())["home_assistant"])


class PortsTest(unittest.TestCase):
    def setUp(self):
        from hwblackbox.ports import PortWatch
        self.j = Recorder()
        self.pw = PortWatch(self.j)
        import hwblackbox.ports as ports
        ports.describe_pid = lambda pid: ({1: "node.exe", 2: "python.exe", 3: "evil.exe"}.get(pid, "?"), None)
        self.cfg = {"ports": {"expected": {"8765": {"label": "Server", "exe": "node.exe", "always": True},
                                           "8788": {"label": "Cast", "exe": "pythonw.exe"}},
                              "ignore": [], "down_after_min": 0}}

    def scan(self, table):
        self.pw.scan(self.cfg, lambda pid, port, exe: None, current=table)

    def events(self):
        return [r for r in self.j.recs if r["kind"] == "port"]

    def test_open_close_needs_two_scans(self):
        self.scan({("127.0.0.1", 8765): 1})
        self.scan({("127.0.0.1", 8765): 1})
        self.assertTrue(self.pw.listed)
        self.scan({("127.0.0.1", 8765): 1, ("127.0.0.1", 5000): 2})
        self.assertEqual(self.events(), [])                          # (one scan: not yet)
        self.scan({("127.0.0.1", 8765): 1, ("127.0.0.1", 5000): 2})
        self.assertEqual([e["event"] for e in self.events()], ["open"])
        self.scan({("127.0.0.1", 8765): 1})
        self.scan({("127.0.0.1", 8765): 1})
        self.assertEqual([e["event"] for e in self.events()], ["open", "closed"])

    def test_problems(self):
        # python.exe counts as pythonw.exe; another program on 8788 and a second one on 8765 are problems
        t = {("127.0.0.1", 8765): 1, ("0.0.0.0", 8765): 3, ("127.0.0.1", 8788): 2}
        self.scan(t)
        self.scan(t)
        found = sorted(self.pw.problems)
        self.assertEqual(found, ["owner:8765", "shared:8765"])
        self.scan({("127.0.0.1", 8788): 2})
        self.scan({("127.0.0.1", 8788): 2})
        self.scan({("127.0.0.1", 8788): 2})
        self.assertIn("down:8765", self.pw.problems)                 # (down_after_min 0: at once)
        self.assertIn("problem over", [e["event"] for e in self.events()])

    def test_shared_only_where_addresses_overlap(self):
        t = {("100.64.0.7", 443): 1, ("127.0.0.2", 443): 2,             # two addresses of one family: no clash
             ("127.0.0.1", 8809): 1, ("::1", 8809): 2,                    # IPv4 and IPv6: no clash
             ("0.0.0.0", 8787): 2, ("127.0.0.1", 8787): 3,                # all addresses and one of them: a clash
             ("::", 9000): 1, ("::1", 9000): 3}
        self.scan(t)
        self.scan(t)
        self.assertEqual(sorted(k for k in self.pw.problems if k.startswith("shared")), ["shared:8787", "shared:9000"])

    def test_docker_and_wsls_relay_are_one_server(self):
        # Docker Desktop publishes a container's port on every address, and WSL's relay the same port on loopback:
        # one server (2026-11-14..18, a Minecraft server's 25565 was a "problem" for four days). A program of Windows'
        # own with the relay is still a clash, and so is a third program with Docker's pair. The page marks clashes
        # as the service judged them ("clash" in ports.json).
        import json
        import tempfile
        import hwblackbox.ports as ports
        ports.describe_pid = lambda pid: ({2: "python.exe", 3: "evil.exe", 4: "com.docker.backend.exe",
                                           5: "wslrelay.exe", 6: "wslrelay.exe"}.get(pid, "?"), None)
        t = {("::", 25565): 4, ("::1", 25565): 5, ("0.0.0.0", 25565): 4, ("127.0.0.1", 25565): 5,
             ("0.0.0.0", 3000): 2, ("127.0.0.1", 3000): 6,
             ("::", 7000): 4, ("::1", 7000): 5, ("0.0.0.0", 7000): 3, ("127.0.0.1", 7000): 6}
        with tempfile.TemporaryDirectory() as d:
            self.pw.save_path = os.path.join(d, "ports.json")
            self.scan(t)
            self.scan(t)
            self.assertEqual(sorted(k for k in self.pw.problems if k.startswith("shared")), ["shared:3000", "shared:7000"])
            self.assertIn("python.exe (pid 2, on 0.0.0.0), wslrelay.exe (pid 6", self.pw.problems["shared:3000"])
            self.assertIn("evil.exe", self.pw.problems["shared:7000"])
            self.assertNotIn("com.docker", self.pw.problems["shared:7000"])
            with open(self.pw.save_path, encoding="utf-8") as f:
                saved = json.load(f)
        clash = {(r["port"], r["exe"]): r["clash"] for r in saved["listening"]}
        self.assertFalse(clash[(25565, "com.docker.backend.exe")] or clash[(25565, "wslrelay.exe")])
        self.assertTrue(clash[(3000, "python.exe")] and clash[(7000, "evil.exe")])

    def test_holders(self):
        self.scan({("127.0.0.1", 8765): 1})
        self.scan({("127.0.0.1", 8765): 1})
        self.assertEqual(self.pw.holders([8765], but=99), {"8765": "node.exe (pid 1)"})
        self.assertEqual(self.pw.holders([8765], but=1), {})


class EventsTest(unittest.TestCase):
    def test_event_app(self):
        from hwblackbox.events import event_app, wanted
        self.assertEqual(event_app({"source": "Application Error", "id": 1000, "inserts": ["claude.exe", "1.0"]}),
                         ("claude.exe", True))
        self.assertEqual(event_app({"source": "Application Hang", "id": 1002, "inserts": ["x.exe"]}), ("x.exe", False))
        wer = {"source": "Windows Error Reporting", "id": 1001,
               "inserts": ["b", "4", "APPCRASH", "Not available", "0", "game.exe", "1", "2", "ntdll.dll"]}
        self.assertEqual(event_app(wer), ("game.exe", True))
        self.assertTrue(wanted(wer))
        store = dict(wer, inserts=["b", "4", "StoreAgentScanForUpdatesFailure0", "", "", "x"])
        self.assertFalse(wanted(store))
        self.assertEqual(event_app({"source": "Winlogon", "id": 1002, "inserts": []}), ("explorer.exe", True))
        self.assertEqual(event_app({"source": "Service Control Manager", "id": 7031, "inserts": ["HW Blackbox"]}),
                         ("HW Blackbox", False))

    def test_describe_1074(self):
        from hwblackbox.events import describe_1074
        self.assertEqual(describe_1074("2026-10-08 19:01:22", r"C:\Windows\system32\winlogon.exe (MY-PC)",
                                       "restart", "No title"),
                         "2026-10-08 19:01:22: restart by winlogon.exe (No title)")


class ExitCodesTest(unittest.TestCase):
    def test_meaning(self):
        from hwblackbox.watcher import crashed, meaning
        self.assertTrue(crashed(0xC0000005))
        self.assertFalse(crashed(0xFFFFFFFF))            # (killed, not crashed)
        self.assertFalse(crashed(1))
        self.assertFalse(crashed(None))
        self.assertTrue(crashed(0x80000003))
        self.assertFalse(crashed(0xC000013A))            # (Ctrl+C or its console closing)
        self.assertIn("NTSTATUS 0xC0001234", meaning(0xC0001234))
        self.assertEqual(meaning(0), "clean exit")
        self.assertIn("couldn't be read", meaning(None))


class JournalTest(TempData):
    def test_write_and_read_tail(self):
        from hwblackbox.journal import Journal, read_tail
        j = Journal(paths.P.logs, "events", 30)
        j.write("a", {"x": 1})
        j.write("b", {"y": 2}, hard=False)
        j.close()
        recs = read_tail(j.path_for(dt.date.today()), 60)
        self.assertEqual([r["kind"] for r in recs], ["a", "b"])
        self.assertEqual(len(j.recent(60)), 2)

    def test_prune(self):
        from hwblackbox.util import prune
        old = os.path.join(paths.P.logs, "events_20000101.jsonl")
        new = os.path.join(paths.P.logs, "events_%s.jsonl" % dt.date.today().strftime("%Y%m%d"))
        # (and yesterday's: a PC that was running. Without a day file in the last two, the clean-up waits a day:
        # NewIn120Test.test_a_clock_that_jumps_forward_deletes_nothing)
        before = os.path.join(paths.P.logs, "flight_%s.csv" % (dt.date.today() - dt.timedelta(days=1)).strftime("%Y%m%d"))
        for p in (old, new, before):
            open(p, "w").close()
        self.assertEqual(prune(paths.P.logs, "events_", ".jsonl", 30), 1)
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(new))


class DashboardTest(TempData):
    def test_describe(self):
        from hwblackbox.dashboard.server import describe
        t = time.time()
        d = describe({"kind": "exit", "app": "Claude", "meaning": "crash: access violation", "ran": "1h"}, t)
        self.assertEqual(d["level"], "bad")
        d = describe({"kind": "startup", "pid": 1, "version": 5, "session_lock": True}, t)           # AppWatch's
        self.assertEqual(d["text"], "AppWatch started (v5)")
        d = describe({"kind": "startup", "version": "1.0.0", "data_dir": "x",
                      "previous_run": {"ended_cleanly": False}}, t)
        self.assertIn("ended without stopping", d["text"])
        self.assertEqual(d["level"], "warn")
        d = describe({"kind": "startup", "version": "1.0.0", "user": "alice"}, t, src="alice")
        self.assertEqual(d["text"], "The session agent (alice) started (1.0.0)")
        d = describe({"kind": "winevent", "source": "Microsoft-Windows-Kernel-Power", "id": 41, "at": "x"}, t)
        self.assertEqual((d["text"], d["level"], d["group"]), ("Power lost", "bad", "power"))
        d = describe({"kind": "shutdown", "phase": "services stopping"}, t)
        self.assertIn("shutting down", d["text"])
        d = describe({"kind": "exit", "app": "Windows Explorer", "code": "0x40010004", "while_session_ends": True,
                      "meaning": "ended by Windows (sign-out, or a debugger)", "ran": "1h"}, t)
        self.assertEqual(d["level"], "info")
        self.assertIn("session was ending", d["text"])

    def test_event_wording(self):
        from hwblackbox.dashboard.server import describe, human_ran
        # how long an app ran, the way a person says it (rounded to the smaller unit first: never "1 h 60 min")
        self.assertEqual([human_ran(x) for x in ("0h 00m 03s", "0h 01m 01s", "0h 05m 00s", "26h 12m 45s",
                                                  "1h 59m 50s", "47h 40m 00s", "?")],
                         ["3 s", "1 min 1 s", "5 min", "1 d 2 h", "2 h", "2 d", "?"])
        t = time.time()
        d = describe({"kind": "exit", "app": "Slate", "meaning": "clean exit", "code": "0x00000000",
                      "ran": "0h 01m 01s"}, t)
        self.assertEqual(d["text"], "Slate ended: clean exit (ran 1 min 1 s)")
        # a port whose program restarted, and one another program took over
        d = describe({"kind": "port", "event": "new owner", "addr": "127.0.0.1:8737", "exe": "tool.exe", "pid": 31,
                      "before": "tool.exe/29652"}, t)
        self.assertEqual(d["text"], "Port 127.0.0.1:8737: tool.exe restarted (pid 29652, now 31)")
        d = describe({"kind": "port", "event": "new owner", "addr": "0.0.0.0:80", "exe": "b.exe", "app": "Web",
                      "pid": 7, "before": "a.exe/5"}, t)
        self.assertEqual(d["text"], "Port 0.0.0.0:80: now b.exe (Web) (before: a.exe, pid 5)")
        d = describe({"kind": "port", "event": "open", "addr": "[::]:443", "exe": "srv.exe", "pid": 9}, t)
        self.assertEqual(d["text"], "Port [::]:443 open: srv.exe")
        # Windows Error Reporting's names, in words
        d = describe({"kind": "winevent", "source": "Windows Error Reporting", "id": 1001, "app": "app.exe",
                      "inserts": ["", "", "RADAR_PRE_LEAK_64"]}, t)
        self.assertEqual(d["text"], "Windows Error Reporting, app.exe: Windows' memory-leak check flagged it "
                                    "(RADAR_PRE_LEAK_64)")

    def test_page_carries_its_version(self):
        # an open page compares its own version with the API's, to offer a reload after an update
        from hwblackbox import VERSION
        from hwblackbox.dashboard import server
        body = server.page().decode("utf-8")
        self.assertIn('<meta name="hwb-version" content="%s">' % VERSION, body)
        self.assertNotIn("__HWB_VERSION__", body)
        self.assertEqual(server.api_overview({})["version"], VERSION)

    def test_bucketed(self):
        from hwblackbox.dashboard.server import bucketed
        nan = float("nan")
        out = bucketed([0, 5, 10, 100], {"a": [1.0, 3.0, nan, 7.0]}, 0, 100, 10)
        self.assertEqual(out["series"]["a"]["avg"][0], 2.0)
        self.assertIsNone(out["series"]["a"]["avg"][5])                 # (a gap)
        self.assertEqual(out["series"]["a"]["max"][-1], 7.0)

    def test_incident_names_only(self):
        from hwblackbox.dashboard.server import api_incident
        for bad in ("..\\config.json", "incident_20261013_220452_x.txt\\..\\..\\config.json", "x.txt", ""):
            with self.assertRaises(KeyError):
                api_incident({"name": bad})
        name = "incident_20261013_220452_explorer.exe.txt"
        with open(os.path.join(paths.P.incidents, name), "w") as f:
            f.write("Windows Explorer ended\n")
        self.assertIn("Explorer", api_incident({"name": name})["text"])

    def test_power_offs(self):
        from hwblackbox.dashboard.server import power_offs
        with open(os.path.join(paths.P.incidents, "incident_20261007_021512.txt"), "w") as f:
            f.write("HW Blackbox: power-off report\n\nBooted at:    2026-10-07 02:15:12, after a shutdown that wasn't clean\n"
                    "Went down:    2026-10-07 02:14:58.697  (...)\n\n"
                    "rails_20261007.csv: 2026-10-07T02:14:58.697,12.168,5.04,3.346,0.9,1.1,11.2,40.5,,,\n")
        po = power_offs()
        self.assertEqual(len(po), 1)
        self.assertEqual(po[0]["went_down"], "2026-10-07T02:14:58.697")
        self.assertAlmostEqual(po[0]["gap_s"], 13.3, places=1)
        self.assertEqual(po[0]["last_rails"]["v12_v"], 12.168)


class SensorsTest(unittest.TestCase):
    def test_pick_and_vcore(self):
        from hwblackbox.sensors import _pick, _temp, _vcore
        lhm = {("Cpu", "Voltage", "Core (SVI2 TFN)"): 1.55, ("SuperIO", "Voltage", "Vcore"): 1.2,
               ("SuperIO", "Voltage", "+5V"): 5.04, ("SuperIO", "Voltage", "5VSB"): 5.1}
        self.assertEqual(_vcore(lhm), 1.2)                              # (the board's, not the CPU's flat 1.55)
        self.assertEqual(_pick(lhm, "SuperIO", "Voltage", ("+5",), ("5vsb",)), 5.04)
        self.assertEqual(_temp(0), "")
        self.assertEqual(_temp(150), "")
        self.assertEqual(_temp(45.06), 45.1)

    def test_flat_cpu_voltage_noted(self):
        from hwblackbox.sensors import FLAT_AFTER, SensorStats
        st = SensorStats("now")
        for _ in range(FLAT_AFTER):
            st.entry("Cpu/Voltage/Core (SVI2 TFN)", "CPU", "x", "Voltage", "Core (SVI2 TFN)", "V", 1.55, 3)
            st.entry("SuperIO/Voltage/+3V Standby", "Motherboard", "x", "Voltage", "+3V Standby", "V", 3.312, 3)
        self.assertIsNotNone(st.note("Cpu/Voltage/Core (SVI2 TFN)", "Cpu", "Voltage"))
        self.assertIsNone(st.note("SuperIO/Voltage/+3V Standby", "SuperIO", "Voltage"))   # (a flat rail can be real)

    def test_gpu_from_lhm(self):
        from hwblackbox.sensors import gpu_from_lhm
        lhm = {("GpuIntel", "Load", "D3D 3D"): 3.0, ("GpuIntel", "Temperature", "GPU Core"): 40.0,
               ("GpuAmd", "Temperature", "GPU Core"): 61.24, ("GpuAmd", "Temperature", "GPU Hot Spot"): 75.0,
               ("GpuAmd", "Power", "GPU Package"): 182.36, ("GpuAmd", "Load", "GPU Core"): 97.0,
               ("GpuAmd", "Clock", "GPU Core"): 2412.4, ("GpuAmd", "SmallData", "GPU Memory Used"): 6120.6,
               ("GpuAmd#2", "Temperature", "GPU Core"): 30.0, ("Cpu", "Temperature", "Core (Tctl/Tdie)"): 55.0}
        self.assertEqual(gpu_from_lhm(lhm), {"gpu_temp_c": 61.2, "gpu_power_w": 182.4, "gpu_util_pct": 97.0,
                                             "gpu_clock_mhz": 2412, "gpu_vram_mb": 6121})     # (the discrete one)
        self.assertEqual(gpu_from_lhm({("Cpu", "Load", "CPU Total"): 5.0}), {})
        self.assertEqual(gpu_from_lhm({("GpuIntel", "Load", "D3D 3D"): 3.0}), {"gpu_util_pct": 3.0})

    def test_gpu_sensors_grouped(self):
        from hwblackbox.sensors import SensorStats

        class Fake:
            admin = False                               # (unelevated: GPU readings still count, the CPU's don't)
            lhm = type("L", (), {"names": {"GpuAmd": "AMD Radeon RX 7800 XT", "GpuAmd#2": "AMD Radeon(TM)"}})()
            nvml = type("N", (), {"name": None, "handle": None})()
            last_nv = {}
            ram_total_gb = None
        lhm = {("GpuAmd", "Temperature", "GPU Core"): 61.0, ("GpuAmd#2", "Temperature", "GPU Core"): 30.0,
               ("Cpu", "Temperature", "Core (Tctl/Tdie)"): 55.0}
        built = SensorStats("now").build(Fake(), lhm, {"timestamp": "x"})
        out = built["sensors"]
        self.assertNotIn("Nvml", built["devices"])                   # (no NVIDIA GPU: the page names the AMD one)
        self.assertEqual([(x["group"], x["device"]) for x in out],
                         [("GPU", "AMD Radeon RX 7800 XT"), ("GPU", "AMD Radeon(TM)")])


class SensorsAgeTest(unittest.TestCase):
    def test_last_sample_age_from_a_steady_clock(self):
        from hwblackbox.sensors import Sensors
        s = Sensors({"sensors": {"interval_s": 5, "rails_interval_s": 0.25, "keep_days": 1, "rails_keep_days": 1}},
                    Recorder(), "now")
        self.assertIsNone(s.status()["last_sample_age_s"])
        # a row stamped in the hour that repeats when daylight saving ends, written 4 s ago: 4 s old, not an hour
        s.latest, s.written = {"timestamp": "2026-11-01T01:00:05"}, time.monotonic() - 4
        self.assertAlmostEqual(s.status()["last_sample_age_s"], 4, delta=1)


class PowerOffTest(TempData):
    def test_rows_before_skips_damage(self):
        from hwblackbox.poweroff import _rows_before
        p = os.path.join(paths.P.logs, "flight_20261007.csv")
        with open(p, "wb") as f:
            f.write(b"timestamp,a\n2026-10-07T02:14:50,1\n2026-10-07T02:14:55,2\n\x00\x00\x00\n"
                    b"garbage line\n2026-10-07T02:16:00,3\n")
        rows = _rows_before(p, dt.datetime(2026, 10, 7, 2, 15, 12).timestamp(), 5)
        self.assertEqual([r[1].split(": ")[1] for r in rows], ["2026-10-07T02:14:50,1", "2026-10-07T02:14:55,2"])

    def test_the_last_rows_across_versions_and_packed_days(self):
        # 1.1.0 writes times with their offset; the day before, without; the day before that is packed (.csv.gz)
        import gzip
        from hwblackbox.poweroff import _tail_rows
        from hwblackbox.util import iso_at
        t0 = dt.datetime(2026, 11, 8, 23, 59, 55).timestamp()
        with gzip.open(os.path.join(paths.P.logs, "flight_20261107.csv.gz"), "wb") as f:
            f.write(b"timestamp,a\n2026-11-07T23:59:59,0\n")
        with open(os.path.join(paths.P.logs, "flight_20261108.csv"), "w") as f:
            f.write("timestamp,a\n%s,1\n" % dt.datetime.fromtimestamp(t0).isoformat())
        with open(os.path.join(paths.P.logs, "flight_20261109.csv"), "w") as f:
            f.write("timestamp,a\n%s,2\n%s,3\n" % (iso_at(t0 + 10), iso_at(t0 + 20)))
        rows = _tail_rows("flight_", t0 + 15, 3)
        self.assertEqual([r[1].rsplit(",", 1)[1] for r in rows], ["0", "1", "2"])
        self.assertEqual([round(r[0] - t0) for r in rows][1:], [0, 10])
        self.assertTrue(rows[0][1].startswith("flight_20261107.csv: "))       # (named as the day's log, packed or not)

    def test_check_reads_the_times_through_the_event_api(self):
        # (wevtutil's text names its fields in Windows' display language: the check doesn't read it, the report does)
        from unittest import mock
        from hwblackbox import events, poweroff
        boot = dt.datetime(2026, 10, 23, 22, 24, 31)
        times = {poweroff.Q41: "2026-10-23 22:24:35", poweroff.Q6008: "2026-10-23 22:24:40"}
        with mock.patch.object(events, "newest_event", lambda log, q: (times.get(q), {})), \
                mock.patch.object(poweroff, "_wevtutil", lambda q, n: "Ereignis[0]:\n  Datum: ...\n"):
            found = poweroff.check(boot=boot, now=boot + dt.timedelta(minutes=1))
            self.assertIn("incident_20261023_222431.txt", found)
            self.assertTrue(os.path.exists(os.path.join(paths.P.incidents, "incident_20261023_222431.txt")))
            # a clean boot later: the newest 41 / 6008 are the old ones
            later = boot + dt.timedelta(hours=3)
            self.assertEqual(poweroff.check(boot=later, now=later + dt.timedelta(minutes=1)), "")


class AgentsTest(TempData):
    def test_a_failed_read_is_not_a_missing_heartbeat(self):
        from unittest import mock
        from hwblackbox import agents
        folder = paths.P.session_dir("u")
        os.makedirs(folder)
        hb = os.path.join(folder, "agent.json")
        with open(hb, "w", encoding="utf-8") as f:
            json.dump({"ts": "2026-10-16T20:10:00", "session": 1, "pid": 42, "version": "x"}, f)
        a = agents.Agents(Recorder())
        calls = []
        a.maybe_restart = lambda sid, user, state, age, now: calls.append(state)
        with mock.patch.object(agents.winapi, "sessions", return_value=[{"id": 1, "user": "u", "state": "active"}]):
            a.refresh()
            self.assertEqual((a.view[0]["agent"], a.view[0]["pid"], calls), ("running", 42, []))
            with mock.patch.object(agents, "read_json", return_value=None):     # (the file mid-swap)
                a.refresh()
            self.assertEqual((a.view[0]["agent"], a.view[0]["pid"], calls), ("running", 42, []))
            os.utime(hb, (time.time() - 200, time.time() - 200))              # really stuck: no new heartbeat
            a.refresh()
            self.assertEqual((a.view[0]["agent"], calls), ("stale", ["stale"]))

    def test_never_heard_from(self):
        from unittest import mock
        from hwblackbox import agents
        a = agents.Agents(Recorder())
        calls = []
        a.maybe_restart = lambda sid, user, state, age, now: calls.append(state)
        with mock.patch.object(agents.winapi, "sessions", return_value=[{"id": 1, "user": "u", "state": "active"}]):
            a.refresh()
        self.assertEqual((a.view[0]["agent"], calls), ("none", ["none"]))


class DisksTest(TempData):
    """Free space: the log, the Windows drive's problems, and the dashboard's chart of it."""

    def test_problems(self):
        from hwblackbox import disks
        w = disks.DiskWatch(Recorder(), 183)
        sysd, now = disks.system_drive(), time.time()
        cfg = {"disk_warn_gb": 10, "disk_drop_gb": 10}
        def look(free, history, at=now):
            w.now = {sysd: (free, 465.0)}
            w.history.clear()
            w.history.extend(history)
            return w.problems(cfg, at)

        fast = "%s is filling up fast: 14.2 GB gone in 50 min; at that rate it's under 10 GB free in about 1 h 16 min"
        self.assertEqual(look(31.8, [(now - 3000, 46.0), (now - 1800, 40.0), (now, 31.8)]), [fast % sysd])
        # held on for a quarter of an hour after it was last true, so a swing doesn't make it flicker; then off
        self.assertEqual(look(33.0, [(now - 3000, 38.0), (now + 600, 33.0)], now + 600), [fast % sysd])
        self.assertEqual(look(33.0, [(now - 3000, 38.0), (now + 1000, 33.0)], now + 1000), [])
        # 15 GB in 50 min with 85 GB left: under 10 GB only in four hours, so not urgent (2026-10-23's swings)
        self.assertEqual(look(85.0, [(now - 3000, 100.0), (now, 85.0)]), [])
        self.assertEqual(look(31.8, [(now - 3000, 38.0), (now, 31.8)]), [])            # 6.2 GB: not fast
        self.assertEqual(look(8.5, [(now - 3000, 30.0), (now, 8.5)]), ["%s has only 8.5 GB free" % sysd])
        self.assertEqual(w.problems(dict(cfg, disk_drop_gb=0), now), ["%s has only 8.5 GB free" % sysd])

    def test_log_and_seed(self):
        from hwblackbox import disks
        w = disks.DiskWatch(Recorder(), 183)
        w.sample()
        sysd = disks.system_drive()
        self.assertIn(sysd, w.now)
        rows = disks.read_rows(disks.path_for(dt.date.today()))
        self.assertTrue(any(r[1] == sysd for r in rows))
        self.assertEqual(len(disks.DiskWatch(Recorder(), 183).history), 1)     # a restart remembers the last hour

    def test_chart(self):
        from hwblackbox.dashboard import server
        now = time.time()
        with open(os.path.join(paths.P.logs, "disks_%s.csv" % dt.date.today().strftime("%Y%m%d")), "w") as f:
            f.write("timestamp,drive,free_gb,total_gb\n")
            for k in range(30, 0, -1):                      # a reading a minute over the last half hour
                t = dt.datetime.fromtimestamp(now - k * 60).isoformat(timespec="seconds")
                f.write("%s,C:,%.1f,465.0\n%s,G:,800.0,1863.0\n" % (t, 40 - k / 10, t))
        server._cache.clear()
        server._disk_files.clear()
        ids = [c["id"] for c in server.api_flight_columns({})["cols"]]
        self.assertEqual(ids[-2:], ["disk:C:", "disk:G:"])
        h = server.api_history({"cols": "disk:C:", "hours": "1", "points": "720"})          # 5 s buckets
        avg = h["series"]["disk:C:"]["avg"]
        self.assertEqual(h["cols"]["disk:C:"]["unit"], "GB free")
        seen = [i for i, v in enumerate(avg) if v is not None]
        self.assertEqual(sum(1 for i in range(seen[0], seen[-1]) if avg[i] is None), 0)  # held, not dots
        self.assertLess(seen[0], len(avg) // 2 + 5)                                   # from half an hour ago
        self.assertEqual(h["rows"], 30)


class WatcherTest(TempData):
    """An app Windows ends as its session ends is recorded, not an incident (2026-10-16: a restart wrote two)."""
    SIGN_OUT = 0x40010004

    def ended(self, code, agent_recs=(), signed_out=False, session=1, taskbar=None, shell=None, exe="explorer.exe",
              rec=False):
        from hwblackbox import watcher

        class FakeAgents:
            def taskbar_pids(self):
                return {taskbar} if taskbar else set()

            def taskbar_of(self, sid):
                return taskbar if sid == 1 else None

            def recent_records(self, seconds):
                return list(agent_recs)

            def screens(self):
                return {}

            def front(self, seconds):
                return {}

        jr = Recorder()
        w = watcher.Watcher(jr, {"watch": []}, None, FakeAgents())
        if signed_out:
            w.signed_out[1] = time.time()
        if shell:                                       # (pid, exe, session) of a running process the watcher tracks
            s = watcher.Tracked()
            s.pid, s.exe, s.label, s.started, s.main, s.handle, s.mem = shell[0], shell[1], "Explorer", time.time(), \
                True, None, None
            s.by_port, s.policy, s.ports, s.session = False, "nonzero", None, shell[2]
            w.tracked[s.pid] = s
        t = watcher.Tracked()
        t.pid, t.exe, t.label, t.started, t.main, t.handle, t.mem = 4242, exe, "Explorer", time.time(), True, \
            None, None
        t.by_port, t.policy, t.ports, t.session = False, "nonzero", None, session
        w.tracked[t.pid] = t
        w.ended(t, code)
        exit_rec = next(r for r in jr.recs if r["kind"] == "exit")
        if rec:
            return w.notes["last_incident"] is not None, exit_rec
        return w.notes["last_incident"] is not None, bool(exit_rec.get("while_session_ends"))

    def test_explorer_hand_off(self):
        """2026-11-09: an updater ran explorer.exe to start a program; it handed that to the running shell and ended
        with exit code 1 (ran 1 s), which wrote "Windows Explorer ended" though the taskbar never went away."""
        from hwblackbox.dashboard.server import describe
        shell = (8568, "explorer.exe", 1)
        incident, rec = self.ended(1, taskbar=8568, shell=shell, rec=True)
        self.assertFalse(incident)
        self.assertEqual(rec["shell_running"], 8568)
        d = describe(rec, time.time())
        self.assertEqual(d["level"], "info")
        self.assertIn("the taskbar's kept running", d["text"])
        # still incidents: a crash; the taskbar's own Explorer; no taskbar known (no agent); the taskbar's pid no
        # longer a running Explorer (restarted, or another program got the pid); its taskbar in another session;
        # another program
        self.assertTrue(self.ended(0xC0000005, taskbar=8568, shell=shell)[0])
        self.assertTrue(self.ended(1, taskbar=4242, shell=shell)[0])
        self.assertTrue(self.ended(1, taskbar=None, shell=shell)[0])
        self.assertTrue(self.ended(1, taskbar=8568)[0])
        self.assertTrue(self.ended(1, taskbar=8568, shell=(8568, "notepad.exe", 1))[0])
        self.assertTrue(self.ended(1, taskbar=8568, shell=(8568, "explorer.exe", 2))[0])
        self.assertTrue(self.ended(1, taskbar=8568, shell=shell, exe="claude.exe")[0])
        self.assertTrue(self.ended(1, session=2, taskbar=8568, shell=shell)[0])

    def test_session_ending(self):
        asked = {"kind": "shutdown", "phase": "asked", "session": 1}
        self.assertEqual(self.ended(self.SIGN_OUT), (True, False))                       # a debugger, say
        self.assertEqual(self.ended(self.SIGN_OUT, [asked]), (False, True))              # Windows asked the agent
        self.assertEqual(self.ended(self.SIGN_OUT, signed_out=True), (False, True))      # the service saw the sign-out
        self.assertEqual(self.ended(self.SIGN_OUT, [asked, {"kind": "shutdown", "phase": "cancelled", "session": 1}]),
                         (True, False))                                                  # ... and it was cancelled
        self.assertEqual(self.ended(self.SIGN_OUT, [asked], session=2), (True, False))   # another session
        self.assertEqual(self.ended(0xC0000005, [asked]), (True, False))                 # a crash still counts
        self.assertEqual(self.ended(0xC000013A, [asked]), (False, True))                 # a console closing with it


def free_port():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class HardeningTest(TempData):
    """The 2026-11-05 review's findings: what another account on the PC, a web page or a typo could do."""

    def test_com_cache_must_be_the_programs_own(self):
        from unittest import mock
        from hwblackbox import agents
        prog = r"C:\Program Files\HWBlackbox\python"
        self.assertTrue(agents.inside(prog + r"\Lib\site-packages\win32com\gen_py", prog))
        self.assertFalse(agents.inside(r"C:\Windows\TEMP\gen_py\3.12", prog))
        self.assertFalse(agents.inside(r"D:\HWBlackbox\python", prog))
        self.assertFalse(agents.inside(r"C:\Program Files\HWBlackbox\python2", prog))
        # outside it, the service doesn't touch COM at all (importing win32com.client unpickles the cache)
        with mock.patch.object(agents, "com_cache_ok", return_value=False):
            self.assertEqual(agents.get_task(), ("unsafe", None))

    def test_a_typo_in_the_settings_never_stops_the_service(self):
        with open(paths.P.config, "w", encoding="utf-8") as f:
            json.dump({"sensors": {"interval_s": "fast", "keep_days": "30", "rails_keep_days": -1, "lhm_gpu": True},
                       "events": {"keep_days": None}, "dashboard": {"port": 99999, "enabled": "yes",
                                                                    "milestones": [{"at": "2026-10-08", "text": "x"}, 5]},
                       "ports": {"expected": {"80": "web", "443": {"label": "Web"}}, "ignore": "all"},
                       "watch": [{"exe": "a.exe", "ports": 8080, "match": 5}], "disk_warn_gb": -3}, f)
        cfg = config.load()
        self.assertEqual((cfg["sensors"]["interval_s"], cfg["sensors"]["keep_days"], cfg["sensors"]["rails_keep_days"]),
                         (5.0, 183, 7))
        self.assertIs(cfg["sensors"]["lhm_gpu"], True)                   # (it may be "auto", true or false)
        self.assertEqual((cfg["events"]["keep_days"], cfg["dashboard"]["port"], cfg["dashboard"]["enabled"]),
                         (183, 9070, True))
        self.assertEqual(cfg["dashboard"]["milestones"], [{"at": "2026-10-08", "text": "x"}])
        self.assertEqual((cfg["ports"]["expected"], cfg["ports"]["ignore"]), ({"443": {"label": "Web"}}, []))
        self.assertEqual(cfg["watch"], [{"exe": "a.exe", "ports": [], "label": "a.exe"}])
        self.assertEqual(cfg["disk_warn_gb"], 10)
        for name in ("sensors.interval_s", "dashboard.port", "ports.ignore", "disk_warn_gb", "ports.expected"):
            self.assertIn(name, cfg["error"])

    def test_secrets_in_command_lines_are_hidden(self):
        from hwblackbox.ports import redact
        cases = {
            "--port 8080 --password hunter2 --verbose": "--port 8080 --password *** --verbose",
            "-api-key=abc123 serve": "-api-key=*** serve",
            "/token:xyz run": "/token:*** run",
            'db --auth-token "a b c" x': 'db --auth-token *** x',
            "connect https://bob:s3cret@db.local:5432/x": "connect https://bob:***@db.local:5432/x",
            "PASSWORD=pw1 node app.js": "PASSWORD=*** node app.js",
            "-m hwblackbox agent": "-m hwblackbox agent",
            "server.js --port 8765 --data G:\\Beam\\data": "server.js --port 8765 --data G:\\Beam\\data",
        }
        for cmd, want in cases.items():
            self.assertEqual(redact(cmd), want, cmd)
        # a long run of keywords with no value after it took seconds until 1.1.3 (12 s for 30,000 characters: the
        # 2026-11-14 review's H2); Windows allows 32,767
        for n in (2000, 4000, 10000):
            t = time.perf_counter()
            redact("-" + "key" * n)
            redact("key" * n + "=")
            self.assertLess(time.perf_counter() - t, 0.5, n)

    def test_history_reads_each_column_once(self):
        from unittest import mock
        from hwblackbox.dashboard import server
        seen = []
        with mock.patch.object(server.FLIGHT_CACHE, "rows_between",
                               side_effect=lambda s, e, cols: seen.append(list(cols)) or ([], {})):
            server.api_history({"cols": ",".join(["cpu_temp_c"] * 5000 + ["v12_v"]), "hours": "1"})
        self.assertEqual(seen, [["cpu_temp_c", "v12_v"]])

    def test_events_survive_bad_and_forged_session_records(self):
        from hwblackbox.dashboard import server
        now = dt.datetime.now().replace(microsecond=0)
        day = now.strftime("%Y%m%d")

        def line(**r):
            return json.dumps(dict({"ts": now.isoformat()}, **r)) + "\n"
        from hwblackbox import winapi
        with open(os.path.join(paths.P.logs, "events_%s.jsonl" % day), "w", encoding="utf-8") as f:
            f.write(line(kind="startup", version="1.0.6", data_dir="x"))
        # (a folder named "service", posing as the service: an older version's kind of folder, not read since 1.1.0)
        for name in ("service", winapi.token_sid()):
            folder = os.path.join(paths.P.sessions, name)
            os.makedirs(folder)
            with open(os.path.join(folder, "session_%s.jsonl" % day), "w", encoding="utf-8") as f:
                f.write("[]\n")                                                       # not a record
                f.write(line(kind="winevent", source="Microsoft-Windows-Kernel-Power", id=41, at=now.isoformat()))
                f.write(line(kind="display", before=5, after=6))                      # wrong types
                f.write(json.dumps({"ts": "2099-01-01T00:00:00", "kind": "startup", "version": "x"}) + "\n")
                f.write(line(kind="startup", version="1.0.6", data_dir="x"))
        texts = [e["text"] for e in server.api_events({})["events"]]
        self.assertEqual(texts, ["HW Blackbox's service started (1.0.6)",
                                 "The session agent (%s) started (1.0.6)" % winapi.user_name()])

    def test_app_reports_are_capped_and_pruned(self):
        from hwblackbox import watcher

        class FakeAgents:
            def screens(self):
                return {}

            def recent_records(self, seconds):
                return []

            def front(self, seconds):
                return {}
        jr = Recorder()
        w = watcher.Watcher(jr, {"watch": [], "events": {"keep_days": 30}}, None, FakeAgents())
        for i in range(watcher.REPORTS_PER_HOUR + 5):
            w.incident("app%d.exe" % i, "app%d crashed" % i, {})
        reports = [f for f in os.listdir(paths.P.incidents) if f.endswith(".txt")]
        self.assertEqual(len(reports), watcher.REPORTS_PER_HOUR)
        self.assertEqual(len([r for r in jr.recs if r["kind"] == "error"]), 1)
        # old app reports go; power-off reports stay
        for name in ("incident_20200101_120000_old.exe.txt", "incident_20200101_120000.txt"):
            open(os.path.join(paths.P.incidents, name), "w").close()
        self.assertEqual(w.prune_reports(), 1)
        self.assertTrue(os.path.exists(os.path.join(paths.P.incidents, "incident_20200101_120000.txt")))
        self.assertEqual(len(os.listdir(paths.P.incidents)), watcher.REPORTS_PER_HOUR + 1)

    def test_no_network_paths_from_other_programs(self):
        from unittest import mock
        from hwblackbox import watcher
        proc = mock.Mock()
        proc.exe.return_value = r"\\host\share\venv\Scripts\pythonw.exe"
        with mock.patch.object(watcher.psutil, "Process", return_value=proc), \
                mock.patch.object(watcher.os.path, "isfile", side_effect=AssertionError("looked on the share")):
            self.assertFalse(watcher.is_venv_launcher(1234))

    def test_links_are_not_followed(self):
        import _winapi
        from hwblackbox.dashboard import server
        from hwblackbox.util import is_link
        from hwblackbox import winapi
        target = os.path.join(self.dir, "elsewhere")
        os.makedirs(target)
        me = winapi.token_sid()
        os.makedirs(os.path.join(paths.P.sessions, me))
        os.makedirs(os.path.join(paths.P.sessions, "alice"))           # (an older version's folder: not read)
        _winapi.CreateJunction(target, os.path.join(paths.P.sessions, "S-1-5-21-1-2-3-1009"))
        self.assertTrue(is_link(os.path.join(paths.P.sessions, "S-1-5-21-1-2-3-1009")))
        self.assertEqual([p for _, p in server.session_dirs()], [os.path.join(paths.P.sessions, me)])
        self.assertEqual(server.session_dirs()[0][0], winapi.user_name())        # (named by the account)
        # the service reads a user's own files without following a link: a check of the path before an open can't
        # hold, since the user can swap the file in between (the 2026-11-14 review's H3)
        import win32security
        from hwblackbox import agents
        from hwblackbox.util import open_no_link
        mine = os.path.join(paths.P.sessions, me)
        beat = os.path.join(mine, "agent.json")
        with open(beat, "w") as f:
            f.write('{"session": 1}')
        hb, written = agents.read_own_json(beat)
        self.assertEqual(hb, {"session": 1})
        self.assertAlmostEqual(written, os.path.getmtime(beat), delta=1)
        _winapi.CreateJunction(target, os.path.join(mine, "front.json"))
        self.assertEqual(agents.read_own_json(os.path.join(mine, "front.json")), (None, None))
        with self.assertRaises(OSError):
            open_no_link(os.path.join(mine, "front.json"))
        # giving the files back their permissions leaves a junction, and what it points at, alone; and a moved folder
        # that's become a link isn't given the user's permissions
        dacl = lambda p: win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(       # noqa: E731
            win32security.GetFileSecurity(p, win32security.DACL_SECURITY_INFORMATION), 1,
            win32security.DACL_SECURITY_INFORMATION)
        before = dacl(target)
        agents.inherit_children(mine, me)
        self.assertEqual(dacl(target), before)
        self.assertFalse(agents._make_theirs(os.path.join(mine, "front.json"), me, False))
        self.assertEqual(dacl(target), before)

    def test_each_users_folder_is_theirs(self):
        # the service's side: a folder another user made first (anyone could, before 1.1.0) is moved aside; an older
        # version's folder, named by the user and made by them, moves to the SID with its history
        import win32security
        from hwblackbox import agents, winapi
        me, name = winapi.token_sid(), winapi.user_name()
        my_sid = win32security.ConvertStringSidToSid(me)

        def mine(p):
            # (an agent runs unelevated, so what it makes is its user's; run elevated, as on GitHub's runner, a new
            # file's owner would be the administrators: made the user's here, as an agent's are. SetFileSecurity: it
            # changes the owner alone, where SetNamedSecurityInfo works the inherited grants out again)
            if agents.owner_of(p) != me:
                sd = win32security.SECURITY_DESCRIPTOR()
                sd.SetSecurityDescriptorOwner(my_sid, False)
                win32security.SetFileSecurity(p, win32security.OWNER_SECURITY_INFORMATION, sd)
        old = paths.P.session_dir(name)
        os.makedirs(old)
        mine(old)
        with open(os.path.join(old, "session_20261101.jsonl"), "w") as f:
            f.write("{}\n")
        jr = Recorder()
        path = agents.make_user_folder(me, name, jr)
        self.assertEqual(path, paths.P.session_dir(me))
        self.assertTrue(os.path.exists(os.path.join(path, "session_20261101.jsonl")))
        self.assertFalse(os.path.exists(old))
        self.assertEqual(jr.recs[0]["event"], "folder moved")
        # 2026-11-10: the moved files kept the permissions of where they were, read-only for their own user (the
        # installer had taken the old folder's grants off), and the agent couldn't open its own crash log
        ro = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor("D:P(A;;0x1200a9;;;%s)" % me, 1)

        def read_only(p):
            win32security.SetNamedSecurityInfo(p, win32security.SE_FILE_OBJECT,
                                               win32security.DACL_SECURITY_INFORMATION |
                                               win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                                               None, None, ro.GetSecurityDescriptorDacl(), None)
        old_file = os.path.join(path, "agent_crash.log")
        open(old_file, "w").close()
        mine(old_file)
        read_only(old_file)
        linked = os.path.join(path, "linked.txt")
        open(linked, "w").close()
        mine(linked)
        os.link(linked, os.path.join(self.dir, "elsewhere.txt"))           # (two names: never handed over)
        read_only(linked)
        with self.assertRaises(PermissionError):
            open(old_file, "a").close()
        self.assertGreaterEqual(agents.inherit_children(path, me), 1)
        with open(old_file, "a") as f:                                       # its own again
            f.write("x")
        with self.assertRaises(PermissionError):
            open(linked, "a").close()
        for p in (linked, os.path.join(self.dir, "elsewhere.txt")):          # (so the clean-up can remove them)
            win32security.SetNamedSecurityInfo(p, win32security.SE_FILE_OBJECT,
                                               win32security.DACL_SECURITY_INFORMATION |
                                               win32security.UNPROTECTED_DACL_SECURITY_INFORMATION,
                                               None, None, win32security.ACL(), None)
        # (made unelevated here, so owned by this user; the real service's are the administrators')
        if agents.owner_of(path) not in (agents.SYSTEM, agents.ADMINS):
            self.assertIsNone(agents.make_user_folder("S-1-5-21-1-2-3-1009", None) and None)
            os.makedirs(paths.P.session_dir("S-1-5-21-1-2-3-1010"))      # someone else's, made first
            agents.make_user_folder("S-1-5-21-1-2-3-1010", None, jr)
            self.assertTrue([f for f in os.listdir(paths.P.sessions) if f.startswith("S-1-5-21-1-2-3-1010.untrusted-")])

    def test_the_data_only_for_the_page_itself(self):
        import urllib.error
        import urllib.request
        from hwblackbox.dashboard import server
        port = free_port()
        httpd = server.start(port)
        try:
            def get(path, site=None):
                req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path),
                                             headers={"Sec-Fetch-Site": site} if site else {})
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(req, timeout=5) as r:
                        return r.status
                except urllib.error.HTTPError as e:
                    return e.code
            self.assertEqual(get("/api/ping", "cross-site"), 403)
            self.assertEqual(get("/api/ping", "same-site"), 403)                 # (another local port's page)
            self.assertEqual(get("/api/ping", "same-origin"), 200)
            self.assertEqual(get("/api/ping"), 200)                              # (a program: the installer's check)
            self.assertEqual(get("/", "cross-site"), 200)                        # (a link to the page from elsewhere)
            self.assertEqual(server.who_serves(port)[:11], "HW Blackbox")
            # only from this page's own Windows session: 127.0.0.1 is every signed-in user's (the 2026-11-14 review's
            # H4). Windows' table names this process as the one at the other end of a connection from here.
            import socket
            from unittest import mock
            from hwblackbox import winapi
            c = socket.create_connection(("127.0.0.1", port))
            try:
                self.assertEqual(winapi.tcp_client_pid(c.getsockname(), port), os.getpid())
            finally:
                c.close()

            def post(path):
                req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=b"{}", method="POST",
                                             headers={"Sec-Fetch-Site": "same-origin", "X-HWB": "1"})
                try:
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
                        return r.status
                except urllib.error.HTTPError as e:
                    return e.code
            self.assertEqual(post("/api/nothing-here"), 404)                    # (this session: on to the routes)
            with mock.patch.object(server.winapi, "session_of", lambda pid=None: 2 if pid else 1):
                self.assertEqual(get("/api/ping", "same-origin"), 403)
                self.assertEqual(get("/"), 403)
                self.assertEqual(post("/api/nothing-here"), 403)
                self.assertEqual(server.who_serves(port), "HW Blackbox, another user's")
            with mock.patch.object(server.winapi, "tcp_client_pid", lambda client, server_port: None):
                self.assertEqual(get("/api/ping"), 403)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_a_slow_port_holder_cant_hold_the_agent(self):
        import socket
        import threading
        from hwblackbox.dashboard import server
        lst = socket.socket()
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)
        port, stop, conns = lst.getsockname()[1], threading.Event(), []

        def trickle():                  # answers, then a byte a second for ever
            conn, _ = lst.accept()
            conns.append(conn)
            conn.recv(4096)
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 100000\r\n\r\n")
            while not stop.is_set():
                try:
                    conn.sendall(b" ")
                except OSError:
                    break
                time.sleep(1)
            conn.close()
        threading.Thread(target=trickle, daemon=True).start()
        t0 = time.monotonic()
        try:
            self.assertIsNone(server.who_serves(port, wait=2))
            self.assertLess(time.monotonic() - t0, 3)
        finally:
            stop.set()
            lst.close()
            for conn in conns:          # (not left for the collector to close, with a warning)
                conn.close()

    def test_home_assistant_redirects_are_not_followed(self):
        import http.server
        import threading
        from hwblackbox.homeassistant import HaReporter
        got = []

        class Elsewhere(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                got.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
            do_POST = do_GET

            def log_message(self, *a):
                pass
        other = http.server.HTTPServer(("127.0.0.1", 0), Elsewhere)

        class Moved(Elsewhere):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:%d/steal" % other.server_port)
                self.end_headers()
        ha = http.server.HTTPServer(("127.0.0.1", 0), Moved)
        for s in (other, ha):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        env = os.path.join(self.dir, "ha.env")
        with open(env, "w", encoding="utf-8") as f:
            f.write("HA_URL=http://127.0.0.1:%d\nHA_TOKEN=secret-token\n" % ha.server_port)
        try:
            r = HaReporter._post({"env_file": env, "entity": "sensor.x"}, {"state": "ok"})
            self.assertFalse(r["ok"])
            self.assertTrue(r["error"].startswith("HTTP 302"))
            self.assertEqual(got, [])
        finally:
            for s in (other, ha):
                s.shutdown()
                s.server_close()


class FakeHw:
    """A LibreHardwareMonitor device: its type, name, sensors, and an Update() that can be made to hang."""
    def __init__(self, kind, sensors, gate=None):
        self.HardwareType, self.Name, self.SubHardware, self.gate = kind, kind + " chip", [], gate
        self.Sensors = [type("S", (), {"SensorType": t, "Name": n, "Value": v})() for t, n, v in sensors]

    def Update(self):
        if self.gate is not None:
            self.gate.wait(10)


class RailsLaneTest(TempData):
    """2026-11-05: a core kept busy all night by another program held up every CPU read, and the rails, read on the same
    thread, slowed to 2 a second. The CPU now has a lane (and a lock) of its own."""

    def backend(self, gate=None):
        import threading
        from hwblackbox.sensors import LhmBackend
        b = LhmBackend.__new__(LhmBackend)
        b.error, b.gpu, b.names = None, False, {}
        b.lock, b.cpu_lock = threading.Lock(), threading.Lock()
        b.computer = type("C", (), {"Hardware": [
            FakeHw("Cpu", [("Temperature", "Core (Tctl/Tdie)", 52.0), ("Power", "Package", 14.2)], gate),
            FakeHw("SuperIO", [("Voltage", "+12V", 12.168), ("Voltage", "+5V", 5.04), ("Voltage", "Vcore", 1.2)])]})()
        return b

    def test_a_held_up_cpu_read_doesnt_hold_up_the_rails(self):
        import threading
        gate = threading.Event()
        b = self.backend(gate)
        t = threading.Thread(target=b.read_cpu, daemon=True)
        t.start()                                    # (the CPU read now waits on its "busy core", holding its lock)
        time.sleep(0.1)
        t0 = time.monotonic()
        fast = b.read_fast()
        self.assertLess(time.monotonic() - t0, 1)
        self.assertEqual(fast[("SuperIO", "Voltage", "+12V")], 12.168)
        self.assertNotIn(("Cpu", "Temperature", "Core (Tctl/Tdie)"), fast)
        gate.set()
        t.join(5)

    def test_rows_take_the_cpu_lanes_newest_reading(self):
        from hwblackbox import sensors
        s = sensors.Sampler.__new__(sensors.Sampler)
        s.lhm, s.admin, s.cpu_mark, s.ram_total_gb, s.lhm_gpu, s.last_nv = self.backend(), True, None, None, False, {}
        s.nvml = type("N", (), {"read": lambda self: {}})()
        import psutil
        s.psutil = psutil
        s.cpu_lane, s.cpu_last = False, None
        s.read_cpu()                                                # (the lane's read)
        s.cpu_lane = True
        calls = []
        real = s.lhm.read_cpu
        s.lhm.read_cpu = lambda: calls.append(1) or real()
        row = s.sample_fast()
        self.assertEqual((row["v12_v"], row["cpu_temp_c"], row["cpu_power_w"]), (12.168, 52.0, 14.2))
        self.assertEqual(calls, [])                                 # the rails lane never reads the CPU itself
        s.cpu_last = (time.monotonic() - 5, s.cpu_last[1])          # the CPU lane held up for 5 s
        row = s.sample_fast()
        self.assertEqual((row["v12_v"], row["cpu_temp_c"], row["cpu_power_w"]), (12.168, "", ""))
        row, _ = s.sample()                                         # (the 5-second row still takes a 5 s old one)
        self.assertEqual((row["v12_v"], row["cpu_temp_c"]), (12.168, 52.0))
        self.assertEqual(calls, [])
        s.cpu_last = (time.monotonic() - 60, s.cpu_last[1])
        row, _ = s.sample()
        self.assertEqual(row["cpu_temp_c"], "")

    def status(self, fast_hz, cpu_age=0.5, cpu_temp_ok=True):
        from hwblackbox import status

        class Sens:
            def status(self):
                return {"last_sample_age_s": 2, "admin": True, "rails_ok": True, "cpu_temp_ok": cpu_temp_ok,
                        "fast_hz": fast_hz, "cpu_age_s": cpu_age}

            def rails_on(self):
                return True

        none = lambda *a: None                                                     # noqa: E731
        svc = type("Svc", (), {})()
        svc.cfg, svc.sensors, svc.want_sensors, svc.started, svc.test = config.defaults(), Sens(), True, 0, False
        svc.watcher = type("W", (), {"events": None, "notes": {}, "logs_mb": 1})()
        svc.agents = type("A", (), {"view": []})()
        svc.agent_down = {}
        svc.ports = type("P", (), {"listed": False, "error": None})()
        svc.disks = type("D", (), {"free_gb": none, "problems": lambda self, cfg: []})()
        svc.drives = type("Dr", (), {"latest": None, "problems": lambda self: []})()
        svc.thread_ages, svc.STUCK = lambda: {}, {}
        return status.build(svc)

    def test_a_slow_rails_lane_is_a_note_not_a_problem(self):
        state, problems, attrs = self.status(2.0)
        self.assertEqual((state, problems), ("ok", []))
        self.assertEqual(attrs["rails_note"], "read 2.0 times a second instead of 4: still read, only less often")
        self.assertNotIn("rails_note", self.status(4.0)[2])
        from hwblackbox import status
        self.assertNotIn("rails_note", status.HA_KEYS)              # (the page shows it; Home Assistant doesn't get it)

    def test_a_held_up_cpu_lane_says_so(self):
        _s, problems, _a = self.status(4.0, cpu_age=42, cpu_temp_ok=False)
        self.assertTrue(problems[0].startswith("No CPU readings for 42 s"))
        _s, problems, _a = self.status(4.0, cpu_age=0.5, cpu_temp_ok=False)
        self.assertEqual(problems, ["No CPU temperature (the sensor driver, PawnIO, may be gone)"])


class LaptopTest(TempData):
    """1.0.9: a laptop (2026-11-06, a Framework with an i7-1260P) had two false problems: "No rail voltages" (a laptop
    has none to read) and "No CPU temperature (the driver may be gone)" when the driver had never been installed."""

    def problems(self, **sens):
        from hwblackbox import status
        s = {"rails_ok": False, "cpu_temp_ok": False, "cpu_age_s": 0.5, "driver": "running", "board_chip": None,
             "board_chip_before": None, "portable": False}
        s.update(sens)
        a = {}
        return status.sensor_problems(s, a), a

    def test_a_laptop_without_the_driver(self):
        probs, a = self.problems(driver="missing", portable=True)
        self.assertEqual(len(probs), 1)
        self.assertTrue(probs[0].startswith("The PawnIO driver isn't installed, so there's no reading of the CPU's "
                                            "temperature and power: run Setup.exe again"), probs)
        self.assertEqual((a["rails"], a["cpu_temperature"]), ("none on this PC", "missing"))
        self.assertEqual(a["board_note"], "A laptop: no power supply rails to read")

    def test_a_laptop_with_the_driver_has_no_problems(self):
        probs, a = self.problems(portable=True, cpu_temp_ok=True)
        self.assertEqual(probs, [])
        self.assertEqual(a["rails"], "none on this PC")

    def test_a_desktop(self):
        probs, a = self.problems(driver="missing")                  # no driver: one problem, rails included
        self.assertEqual(len(probs), 1)
        self.assertIn("the rail voltages", probs[0])
        self.assertEqual(a["rails"], "missing")
        probs, a = self.problems(driver="stopped", cpu_temp_ok=True)
        self.assertTrue(probs[0].startswith("The PawnIO driver isn't running (stopped)"))
        probs, a = self.problems(cpu_temp_ok=True)                  # a board chip it can't read: a note
        self.assertEqual(probs, [])
        self.assertIn("No board sensor chip", a["board_note"])
        probs, a = self.problems(cpu_temp_ok=True, board_chip_before="Nuvoton NCT6798D")
        self.assertIn("The board's sensor chip (Nuvoton NCT6798D) didn't answer", probs[0])
        self.assertEqual(a["rails"], "missing")
        probs, a = self.problems(cpu_temp_ok=True, rails_ok=True, board_chip="Nuvoton NCT6798D")
        self.assertEqual((probs, a["rails"]), ([], "ok"))
        self.assertNotIn("board_note", a)
        probs, a = self.problems(driver=None, cpu_temp_ok=True)    # the driver's state unknown: as before 1.0.9
        self.assertEqual(probs, ["No rail voltages (the sensor driver, PawnIO, may be gone)"])

    def test_the_board_chip_is_remembered(self):
        from hwblackbox import sensors
        s = sensors.Sensors.__new__(sensors.Sensors)
        s.sampler = type("S", (), {})()
        s.sampler.lhm = type("L", (), {"names": {"Motherboard": "MSI B550", "SuperIO": "Nuvoton NCT6798D"}})()
        self.assertEqual(s.find_board_chip()["now"], "Nuvoton NCT6798D")
        s.sampler.lhm.names = {"Motherboard": "MSI B550"}           # (the chip didn't answer this time)
        self.assertEqual(s.find_board_chip()["before"], "Nuvoton NCT6798D")
        s.sampler.lhm.names = {"Motherboard": "Another board"}      # (a new board: what the old one had doesn't count)
        self.assertIsNone(s.find_board_chip()["before"])

    def test_an_intel_cpus_temperature(self):
        from hwblackbox.sensors import _cpu_temp
        intel = {("Cpu", "Temperature", "P-Core #1"): 47.0, ("Cpu", "Temperature", "P-Core #1 Distance to TjMax"): 53.0,
                 ("Cpu", "Temperature", "Core Max"): 49.0, ("Cpu", "Temperature", "CPU Package"): 50.0}
        self.assertEqual(_cpu_temp(intel), 50.0)
        del intel[("Cpu", "Temperature", "CPU Package")]
        self.assertEqual(_cpu_temp(intel), 49.0)
        del intel[("Cpu", "Temperature", "Core Max")]
        self.assertEqual(_cpu_temp(intel), 47.0)                     # (never the 53 "Distance to TjMax")
        self.assertEqual(_cpu_temp({("Cpu", "Temperature", "Core (Tctl/Tdie)"): 61.0,
                                    ("Cpu", "Temperature", "CCD1 (Tdie)"): 55.0}), 61.0)

    def test_why_it_went_off(self):
        from hwblackbox.poweroff import why_41
        self.assertEqual(why_41({"BugcheckCode": "159", "PowerButtonTimestamp": "0"}),
                         "Windows crashed: a blue screen, stop code 0x0000009F (DRIVER_POWER_STATE_FAILURE: a driver "
                         "failed going to sleep, waking, or a power change)")
        self.assertEqual(why_41({"BugcheckCode": "0x1C9"}), "Windows crashed: a blue screen, stop code 0x000001C9")
        self.assertIn("WHEA_UNCORRECTABLE_ERROR", why_41({"BugcheckCode": "292"}))     # (0x124)
        self.assertEqual(why_41({"BugcheckCode": "0", "PowerButtonTimestamp": "133000000000000000"}),
                         "the power button was held down (a forced power-off)")
        self.assertEqual(why_41({"BugcheckCode": "0", "LongPowerButtonPressDetected": "true"}),
                         "the power button was held down (a forced power-off)")
        self.assertEqual(why_41({"BugcheckCode": "0", "SleepInProgress": "4"}),
                         "it had gone to sleep and didn't come back from it")
        self.assertEqual(why_41({"BugcheckCode": "0", "PowerButtonTimestamp": "0", "SleepInProgress": "0"}), "")
        self.assertEqual(why_41({}), "")

    def test_the_battery_before_it_went_off(self):
        from hwblackbox.poweroff import battery_before
        from hwblackbox.sensors import COLUMNS
        old = ",".join(["2026-11-05T09:00:00"] + ["1"] * 19)              # (a row from before 1.0.9: no battery)
        new = dict.fromkeys(COLUMNS, "")
        new.update(timestamp="2026-11-05T09:01:00", battery_pct="3", on_ac="0", note="a, quoted note")
        import csv
        import io
        buf = io.StringIO()
        csv.writer(buf).writerow([new[c] for c in COLUMNS])
        rows = [(0, "flight_20261105.csv: " + old), (1, "flight_20261105.csv: " + buf.getvalue().strip())]
        self.assertEqual(battery_before(rows), "3 %, on battery")
        self.assertEqual(battery_before(rows[:1]), "")

    def test_a_logs_column_names_are_written_again_after_an_update(self):
        from hwblackbox.sensors import CsvLogger
        log = CsvLogger("flight_", ["timestamp", "a"])
        log.write({"timestamp": "2026-11-06T10:00:00", "a": 1})
        log.close()
        log = CsvLogger("flight_", ["timestamp", "a", "b"])                # (the new version: one more column)
        log.write({"timestamp": "2026-11-06T10:00:05", "a": 2, "b": 3})
        log.close()
        log = CsvLogger("flight_", ["timestamp", "a", "b"])                # (a restart: no new header)
        log.write({"timestamp": "2026-11-06T10:00:10", "a": 4, "b": 5})
        log.close()
        with open(os.path.join(paths.P.logs, "flight_20261106.csv"), encoding="utf-8") as f:
            self.assertEqual(f.read().split(), ["timestamp,a", "2026-11-06T10:00:00,1", "timestamp,a,b",
                                                "2026-11-06T10:00:05,2,3", "2026-11-06T10:00:10,4,5"])
        from hwblackbox.dashboard.server import FlightCache
        c = FlightCache().get("flight_20261106.csv")
        self.assertEqual(len(c["t"]), 3)
        self.assertEqual(list(c["a"]), [1.0, 2.0, 4.0])
        self.assertEqual(len(c["b"]), 3)                                    # (a value for every row: blank first)
        self.assertEqual(list(c["b"])[1:], [3.0, 5.0])


MB = 2 ** 20


class ProgramLogTest(TempData):
    """Each program's CPU, memory and GPU use, minute by minute: Windows keeps no such history."""

    def snap(self, procs):
        from hwblackbox.winapi import Proc
        return {pid: Proc(name, 1, 1, created, int(cpu_s * 1e7), int(mem_mb * MB))
                for pid, (name, created, cpu_s, mem_mb) in procs.items()}

    def test_a_minute_by_program(self):
        from unittest import mock
        from hwblackbox import programs
        log = programs.ProgramLog(183)
        t0 = time.time()
        old = t0 - 3600
        eng = "luid_0x00000000_0x000124D4_phys_0_eng_0"
        with mock.patch.object(programs, "interrupt_seconds", side_effect=[100.0, 100.9]):
            log.look(self.snap({1752: ("dwm.exe", old, 500.0, 300), 10: ("chrome.exe", old, 30.0, 400),
                                11: ("chrome.exe", old, 20.0, 300), 77: ("python.exe", old, 9.0, 50),
                                88: ("idle.exe", old, 1.0, 20), 99: ("big.exe", old, 0.0, 900)}), now=0, wall=t0)
            log.look(self.snap({1752: ("dwm.exe", old, 559.0, 310),                 # a core flat out
                                10: ("chrome.exe", old, 33.0, 500), 11: ("chrome.exe", old, 21.5, 300),
                                77: ("python.exe", t0 + 30, 2.0, 40),               # pid 77 again: a new process
                                90: ("build.exe", t0 + 40, 4.0, 60),                # started since the last look
                                91: ("old.exe", old, 50.0, 10),                     # (missing from the last look)
                                88: ("idle.exe", old, 1.1, 20), 99: ("big.exe", old, 0.0, 700)}),
                     now=60, wall=t0 + 60)
            # Windows' GPU counters: dwm 1.3 GB and 12 % of the 3D engine, chrome 4 % + 3 % on the same engine
            log.gpu.latest = (time.monotonic(), {1752: 1300 * MB, 10: 200 * MB, 4242: 50 * MB},
                              {1752: {eng: 12.0}, 10: {eng: 4.0}, 11: {eng: 3.0}})
            rows = log.minute()
        got = {r[0]: (round(r[1], 2), r[2], r[3], r[4], r[5], r[6]) for r in rows}
        self.assertEqual(got["dwm.exe"], (59.0, 310.0, 1300.0, 12.0, 1, 1752))
        self.assertEqual(got["chrome.exe"], (4.5, 800.0, 200.0, 7.0, 2, 10))        # (its processes summed)
        self.assertEqual(got["big.exe"][:2], (0.0, 900.0))                         # memory alone: the most it held
        self.assertEqual(got["build.exe"][0], 4.0)
        self.assertEqual(got["python.exe"][0], 2.0)
        self.assertNotIn("idle.exe", got)                                        # small in everything
        self.assertNotIn("old.exe", got)
        self.assertEqual(got[programs.INTERRUPTS][0], 0.9)
        self.assertEqual(got[programs.ALL][0], round(59 + 4.5 + 4 + 2 + 0.1 + 0.9, 2))
        self.assertEqual(got[programs.ALL][2:4], (1550.0, 19.0))                  # all VRAM; the engine's total
        on_disk = programs.read_rows(programs.path_for(dt.date.today()))
        self.assertEqual(on_disk[0][2:7], ("dwm.exe", 59.0, 310.0, 1300.0, 12.0))
        self.assertTrue(log.busiest()[0].startswith("dwm.exe: 98 % of one core (1 process, the busiest pid 1752)"))

    def test_without_the_gpu_counters(self):
        from hwblackbox import programs
        log = programs.ProgramLog(183)
        log.look(self.snap({5: ("a.exe", time.time() - 99, 1.0, 300)}), now=0)
        log.look(self.snap({5: ("a.exe", time.time() - 99, 31.0, 300)}), now=60)
        rows = log.minute()
        self.assertEqual(rows[0][:5], ("a.exe", 30.0, 300.0, None, None))       # (blank, not 0)

    def test_the_counters_names(self):
        from hwblackbox.programs import gpu_by_pid
        vram, eng = gpu_by_pid({"pid_1752_luid_0x00000000_0x000124D4_phys_0": 100,
                                "pid_1752_luid_0x00000000_0x0000AAAA_phys_0": 20, "junk": 5},
                               {"pid_1752_luid_0x00000000_0x000124D4_phys_0_eng_0_engtype_3D": 10.5,
                                "pid_1752_luid_0x00000000_0x000124D4_phys_0_eng_3_engtype_VideoDecode": 0.0,
                                "pid_9_luid_0x00000000_0x000124D4_phys_0_eng_0_engtype_3D": 2.0})
        self.assertEqual(vram, {1752: 120})
        self.assertEqual(eng, {1752: {"luid_0x00000000_0x000124D4_phys_0_eng_0": 10.5},
                               9: {"luid_0x00000000_0x000124D4_phys_0_eng_0": 2.0}})

    def write_minutes(self, prefix, rows, now):
        """rows(k, t) -> CSV lines for the minute k minutes ago."""
        from hwblackbox import programs
        cols = programs.COLUMNS if prefix == programs.PREFIX else programs.OLD_COLUMNS
        with open(programs.path_for(dt.date.today(), prefix), "w", encoding="utf-8") as f:
            f.write(",".join(cols) + "\n")
            for k in range(30, 0, -1):
                f.write(rows(k, dt.datetime.fromtimestamp(now - k * 60).isoformat(timespec="seconds")))

    def test_the_page_reads_1_0_7s_cpu_log(self):
        from hwblackbox import programs
        from hwblackbox.dashboard import server
        now = time.time()
        # the last half hour in 1.0.7's log: dwm.exe a core flat out
        self.write_minutes(programs.OLD_PREFIX, lambda k, t: (
            "%s,60.0,dwm.exe,60.0,1,1752\n%s,60.0,chrome.exe,%.1f,9,10\n%s,60.0,System interrupts,0.6,0,\n"
            "%s,60.0,(all),%.1f,250,\n" % (t, t, 3 + (k == 10) * 30, t, t, 63.6 + (k == 10) * 30)), now)
        with open(paths.P.status, "w", encoding="utf-8") as f:
            json.dump({"pc": {"threads": 12}}, f)
        server._prog_files.clear()
        d = server.api_programs({"metric": "cpu", "hours": "1", "points": "60"})
        self.assertEqual([p["name"] for p in d["programs"]], ["dwm.exe", "chrome.exe", "System interrupts"])
        dwm, chrome = d["programs"][0], d["programs"][1]
        self.assertEqual((dwm["avg_cores"], dwm["peak_cores"], dwm["avg"]), (1.0, 1.0, 8.33))
        self.assertEqual(chrome["peak_cores"], 0.55)
        self.assertAlmostEqual(chrome["peak_at"], now - 600, delta=1.5)
        self.assertEqual(d["logged_s"], 1800)
        dw = d["series"]["dwm.exe"]
        self.assertTrue(all(v is None for v in dw[:25]))                   # before the log: a gap, not 0
        self.assertEqual([v for v in dw if v is not None], [8.33] * 30)
        self.assertEqual([v for v in d["total"] if v is not None][-1], 8.83)
        self.assertEqual(server.api_programs({"metric": "mem", "hours": "1"})["logged_s"], 0)   # (1.0.7: no memory)

    def test_memory_and_the_gpu_on_the_page(self):
        from hwblackbox import programs
        from hwblackbox.dashboard import server
        now = time.time()
        # explorer.exe grows from 350 MB to 2.9 GB; chrome.exe holds 1.5 GB and the GPU's 3D engine at 20 %
        self.write_minutes(programs.PREFIX, lambda k, t: (
            "%s,60.0,explorer.exe,0.5,%d,180,0,1,7060\n%s,60.0,chrome.exe,3.0,1536,300,20,9,10\n"
            "%s,60.0,(all),3.5,%d,480,20,250,\n" % (t, 350 if k > 20 else 1976 if k > 5 else 2900, t, t,
                                                   (350 if k > 20 else 1976 if k > 5 else 2900) + 1536)), now)
        server._prog_files.clear()
        d = server.api_programs({"metric": "mem", "hours": "1", "points": "60"})
        ex = next(p for p in d["programs"] if p["name"] == "explorer.exe")
        self.assertEqual([p["name"] for p in d["programs"]], ["explorer.exe", "chrome.exe"])   # by the most held
        self.assertEqual((ex["now"], ex["peak"], ex["change"]), (2900, 2900, 2550))
        self.assertEqual(d["unit"], "MB")
        g = server.api_programs({"metric": "gpu", "hours": "1", "points": "60"})
        self.assertEqual((g["programs"][0]["name"], g["programs"][0]["avg"]), ("chrome.exe", 20.0))
        self.assertEqual([v for v in g["total"] if v is not None][-1], 20.0)
        v = server.api_programs({"metric": "vram", "hours": "1", "points": "60"})
        self.assertEqual(v["programs"][0]["now"], 300)


class UpdateTest(TempData):
    """1.0.10: updates from GitHub, offered on the page, installed only on a click and Windows' admin prompt."""

    def zip_of(self, version, extra=None):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("HWBlackbox/MANIFEST.json", json.dumps({"version": version, "files": 2}))
            z.writestr("HWBlackbox/install.ps1", "# the installer")
            for name, data in (extra or {}).items():
                z.writestr(name, data)
        return buf.getvalue()

    def release(self, tag="v1.0.10", data=b"zip", body_sha=True, digest=True, **kw):
        import hashlib
        sha = hashlib.sha256(data).hexdigest()
        rel = {"tag_name": tag, "draft": False, "prerelease": False,
               "html_url": "https://github.com/jamesccupps/HW-Blackbox/releases/tag/" + tag,
               "body": "notes\n\nSHA-256: `%s`\n" % sha if body_sha else "notes",
               "assets": [{"name": "HWBlackbox-win64.zip", "size": len(data),
                           "browser_download_url": "https://github.com/jamesccupps/HW-Blackbox/releases/download/%s/"
                                                   "HWBlackbox-win64.zip" % tag,
                           "digest": "sha256:" + sha if digest else None}]}
        rel.update(kw)
        return rel

    def test_versions(self):
        from hwblackbox.update import parse_version
        self.assertEqual(parse_version("v1.0.10"), (1, 0, 10))
        self.assertGreater(parse_version("1.0.10"), parse_version("v1.0.9"))
        self.assertEqual(parse_version("1.1"), (1, 1, 0))
        self.assertIsNone(parse_version("1.1.0-beta"))                  # (pre-releases are never offered)
        self.assertIsNone(parse_version("latest"))

    def test_what_a_release_offers(self):
        from hwblackbox.update import offer
        off = offer(self.release(), (1, 0, 9))
        self.assertEqual((off["version"], off["size"]), ("1.0.10", 3))
        self.assertIsNone(offer(self.release(), (1, 0, 10)))            # (no newer)
        self.assertIsNone(offer(self.release(tag="v1.0.8"), (1, 0, 9)))
        self.assertIsNone(offer(self.release(draft=True), (1, 0, 9)))
        self.assertIsNone(offer(self.release(prerelease=True), (1, 0, 9)))
        self.assertEqual(offer(self.release(digest=False), (1, 0, 9))["sha256"], off["sha256"])   # (the notes')
        self.assertEqual(offer(self.release(body_sha=False), (1, 0, 9))["sha256"], off["sha256"])  # (GitHub's)
        bad = [self.release(digest=False, body_sha=False),                                  # no SHA-256 at all
               self.release(assets=[]),                                                     # no zip
               self.release(body="SHA-256: `%s`" % ("0" * 64))]                             # two that disagree
        elsewhere = self.release()
        elsewhere["assets"][0]["browser_download_url"] = "https://example.com/HWBlackbox-win64.zip"
        bad.append(elsewhere)
        for rel in bad:
            with self.assertRaises(ValueError):
                offer(rel, (1, 0, 9))
        odd = self.release()
        odd["html_url"] = "javascript:alert(1)"
        self.assertIsNone(offer(odd, (1, 0, 9))["page"])                 # (the page links only to GitHub)

    def test_a_zip_that_points_outside_is_refused(self):
        from hwblackbox.update import unpack
        z = os.path.join(self.dir, "evil.zip")
        for name in ("HWBlackbox/../../evil.txt", "C:/evil.txt", "elsewhere/x.txt"):
            with open(z, "wb") as f:
                f.write(self.zip_of("1.0.10", {name: "x"}))
            with self.assertRaises(ValueError):
                unpack(z, os.path.join(self.dir, "out"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "evil.txt")))

    def test_the_download_is_checked(self):
        import io
        from unittest import mock
        from hwblackbox import update
        data = self.zip_of("1.0.10", {"HWBlackbox/HWBlackbox.cat": "the catalog"})
        rel = self.release(data=data)
        staging = os.path.join(self.dir, "update")
        lines = []

        def fake_open(served):
            def _open(url, timeout):
                return io.BytesIO(json.dumps(rel).encode() if url == update.LATEST else served)
            return _open
        ekus = ["1.3.6.1.4.1.311.97.1.0", "1.3.6.1.5.5.7.3.3", update.IDENTITY]
        signed = mock.patch.object(update, "signatures",
                                   lambda files: [("Valid", update.PUBLISHER + ", C=US", ekus)] * 2)
        with mock.patch.object(update, "_open", fake_open(data)), mock.patch.object(update, "VERSION", "1.0.9"), \
                signed:
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 0)
        self.assertTrue(os.path.isfile(os.path.join(staging, "1.0.10", "HWBlackbox", "install.ps1")))
        with open(os.path.join(staging, "run-install.cmd")) as f:
            text = f.read()
        self.assertIn(os.path.join(staging, "1.0.10", "HWBlackbox", "install.ps1"), text)
        self.assertIn('set "PSModulePath=%s"' % os.path.join(update.POWERSHELL, "Modules"), text)
        # (programs by their full path, never a bare name cmd would look for in the folder it runs in first)
        self.assertIn('"%s" -NoProfile' % os.path.join(update.POWERSHELL, "powershell.exe"), text)
        self.assertNotRegex(text, r"(?m)^\s*(powershell(\.exe)?|timeout(\.exe)?) ")
        self.assertIn("signed by James Cupps", lines[-2])
        self.assertIn("dry run", lines[-1])
        lines.clear()
        # not signed by James Cupps (Windows' own answer for these unsigned files), or signed by someone else
        with mock.patch.object(update, "_open", fake_open(data)), mock.patch.object(update, "VERSION", "1.0.9"):
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 1)
        self.assertIn("its install.ps1 isn't signed by James Cupps (NotSigned)", lines[-2])
        for who in ("CN=Someone Else, O=Someone Else", "CN=James Cupps, O=James Cuppsy Ltd"):
            with mock.patch.object(update, "_open", fake_open(data)), mock.patch.object(update, "VERSION", "1.0.9"), \
                    mock.patch.object(update, "signatures", lambda files: [("Valid", who, ekus)] * 2):
                self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 1)
            self.assertIn("isn't signed by James Cupps (Valid, by %s)" % who, lines[-2])
        # the right name, but not the signing identity (another certificate authority's certificate in that name)
        with mock.patch.object(update, "_open", fake_open(data)), mock.patch.object(update, "VERSION", "1.0.9"), \
                mock.patch.object(update, "signatures",
                                  lambda files: [("Valid", update.PUBLISHER + ", C=US", ["1.3.6.1.5.5.7.3.3"])] * 2):
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 1)
        self.assertIn("not with James Cupps's signing identity", lines[-2])
        unsigned = self.zip_of("1.0.10")                                # (a release before signing: no catalog)
        rel = self.release(data=unsigned)
        with mock.patch.object(update, "_open", fake_open(unsigned)), mock.patch.object(update, "VERSION", "1.0.9"), \
                signed:
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 1)
        self.assertIn("no HWBlackbox.cat, so it isn't a signed release", lines[-2])
        rel = self.release(data=data)
        # the check is Windows': a Microsoft file reads as Valid, by Microsoft
        plain = os.path.join(self.dir, "plain.ps1")
        with open(plain, "w") as f:
            f.write("'not signed'\n")
        ms, mine = update.signatures([os.path.join(update.POWERSHELL, "powershell.exe"), plain])
        self.assertEqual((ms[0], ms[1].split(",")[0]), ("Valid", "CN=Microsoft Windows"))
        self.assertIn("1.3.6.1.5.5.7.3.3", ms[2])                       # (code signing, among its key usages)
        self.assertEqual(mine, ("NotSigned", "", []))
        lines.clear()
        lines.clear()
        tampered = data[:-1] + bytes([data[-1] ^ 1])                    # (one bit changed on the way)
        with mock.patch.object(update, "_open", fake_open(tampered)), mock.patch.object(update, "VERSION", "1.0.9"):
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 1)
        self.assertTrue(any("SHA-256 isn't the release's" in x for x in lines), lines)
        self.assertEqual(os.listdir(staging), [])                       # (nothing left to install from)
        other = self.zip_of("1.0.11", {"HWBlackbox/HWBlackbox.cat": "the catalog"})   # (the zip of another version)
        rel = self.release(data=other)
        with mock.patch.object(update, "_open", fake_open(other)), mock.patch.object(update, "VERSION", "1.0.9"):
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 1)
        self.assertIn("holds HW Blackbox 1.0.11, not 1.0.10", lines[-2])
        with mock.patch.object(update, "_open", fake_open(data)), mock.patch.object(update, "VERSION", "1.0.10"):
            self.assertEqual(update.run(dry_run=True, staging=staging, out=lines.append), 0)
        self.assertEqual(lines[-1], "This is the newest version.")

    def test_windows_folders_come_from_windows(self):
        # A program running as the user can set that user's environment variables for every program started after,
        # the elevated update and installer included: Windows' folders come from Windows, and the data folder can't be
        # moved by a variable (until 1.1.3 HWBLACKBOX_DATA did: the 2026-11-14 review's H1)
        import re
        from unittest import mock
        from hwblackbox import update
        data, files, system = (paths.known_folder(paths.PROGRAM_DATA, None),
                               paths.known_folder(paths.PROGRAM_FILES, None), paths.system_dir())
        self.assertTrue(data and files and os.path.isdir(data) and os.path.isdir(files) and os.path.isdir(system))
        with mock.patch.dict(os.environ, {"ProgramData": self.dir, "ProgramFiles": self.dir, "SystemRoot": self.dir,
                                          "HWBLACKBOX_DATA": self.dir}):
            self.assertEqual((paths.known_folder(paths.PROGRAM_DATA, None), paths.known_folder(paths.PROGRAM_FILES, None),
                              paths.system_dir()), (data, files, system))
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for name in ("paths.py", "update.py"):
            with open(os.path.join(root, "hwblackbox", name), encoding="utf-8") as f:
                self.assertIsNone(re.search(r"environ\.get\(\"(ProgramData|ProgramFiles|SystemRoot|HWBLACKBOX_DATA)",
                                            f.read()), name)
        with open(os.path.join(root, "install.ps1"), encoding="ascii") as f:
            code = [ln for ln in f.read().splitlines() if not ln.lstrip().startswith("#")]
        self.assertEqual([ln for ln in code if re.search(r"\$env:(ProgramFiles|ProgramData|SystemRoot|windir|TEMP)", ln, re.I)],
                         [])
        # the real update's staging folder: made again, for SYSTEM and the administrators only, in a folder of theirs
        from hwblackbox.agents import ADMINS, SYSTEM, owner_of
        staging = os.path.join(self.dir, "update")
        if owner_of(self.dir) in (SYSTEM, ADMINS):          # (elevated, as on GitHub's runner)
            import _winapi
            import win32security
            elsewhere = os.path.join(self.dir, "elsewhere")
            os.makedirs(elsewhere)
            open(os.path.join(elsewhere, "keep.txt"), "w").close()
            _winapi.CreateJunction(elsewhere, staging)         # (a link there: removed, never followed)
            update._admins_folder(staging)
            self.assertTrue(os.path.exists(os.path.join(elsewhere, "keep.txt")))
            os.makedirs(os.path.join(staging, "left"))
            update._admins_folder(staging)
            self.assertEqual((os.listdir(staging), owner_of(staging)), ([], ADMINS))
            sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                win32security.GetFileSecurity(staging, win32security.DACL_SECURITY_INFORMATION), 1,
                win32security.DACL_SECURITY_INFORMATION)
            self.assertEqual(sorted(re.findall(r";;;([A-Z]{2}|S-[\d-]+)\)", sddl)), ["BA", "SY"])
        else:                                               # (a folder the user owns: refused)
            with self.assertRaises(ValueError):
                update._admins_folder(staging)

    def test_the_pages_check(self):
        from unittest import mock
        from hwblackbox import update
        path = os.path.join(self.dir, "update.json")
        c = update.Checker(path)
        with mock.patch.object(update, "latest_release", return_value=self.release()), \
                mock.patch.object(update, "VERSION", "1.0.9"):
            self.assertTrue(c.view()["checking"])
            for _ in range(50):
                if not c.busy:
                    break
                time.sleep(0.05)
            v = c.view()
            self.assertEqual((v["offer"]["version"], v["latest"], v["error"]), ("1.0.10", "1.0.10", None))
            self.assertFalse(v["checking"])                             # (asked a moment ago: not again for a day)
        with mock.patch.object(update, "VERSION", "1.0.10"):
            self.assertIsNone(update.Checker(path).view()["offer"])     # (kept on disk; this version has it now)
        c = update.Checker(None)
        with mock.patch.object(update, "latest_release", side_effect=OSError("offline")):
            self.assertFalse(c.view(enabled=False)["checking"])          # (the daily look off: never asks)
            c.view(enabled=False, now=True)                             # ("check now" asks anyway)
            for _ in range(50):
                if not c.busy:
                    break
                time.sleep(0.05)
            self.assertEqual(c.view(enabled=False)["error"], "OSError: offline")

    def test_update_only_from_the_page(self):
        import urllib.error
        import urllib.request
        from unittest import mock
        from hwblackbox.dashboard import server
        port = free_port()
        httpd = server.start(port)
        try:
            def post(path, headers):
                req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=b"", headers=headers,
                                             method="POST")
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(req, timeout=5) as r:
                        return r.status, json.loads(r.read())
                except urllib.error.HTTPError as e:
                    return e.code, None
            page = {"Sec-Fetch-Site": "same-origin", "X-HWB": "1"}
            with mock.patch.object(server.update, "launch", return_value={"started": True}) as launch:
                self.assertEqual(post("/api/update/install", {})[0], 403)                      # (a program)
                self.assertEqual(post("/api/update/install", {"Sec-Fetch-Site": "cross-site", "X-HWB": "1"})[0], 403)
                self.assertEqual(post("/api/update/install", {"Sec-Fetch-Site": "same-origin"})[0], 403)
                self.assertEqual(post("/api/other", page)[0], 404)
                launch.assert_not_called()
                self.assertEqual(post("/api/update/install", page), (200, {"started": True}))
                launch.assert_called_once_with()
        finally:
            httpd.shutdown()
            httpd.server_close()


class DiagnoseTest(unittest.TestCase):
    """The Diagnose tab's rules, on made-up records."""

    def inputs(self, **kw):
        now = time.time()
        d = {"now": now, "status": {"problems": [], "pc": {"boot_epoch": now - 3 * 86400, "disks": [
            {"mount": "C:\\", "total_gb": 465, "free_gb": 120}]}, "attributes": {"windows_update": "no restart waiting"}},
             "status_age": 10, "cfg": {"disk_warn_gb": 10}, "sensors": [], "flight_t": [], "flight": {},
             "programs": [], "power_offs": [], "records": [], "displays": []}
        d.update(kw)
        return d

    def run_(self, **kw):
        from hwblackbox import diagnose
        out = diagnose.run(self.inputs(**kw))
        return {c["id"]: c for c in out["checks"]}

    def test_a_busy_windows_program_and_a_leak(self):
        now = time.time()
        rows, shown = [], now - 6 * 3600
        for k in range(600, 0, -1):                          # the last 10 hours, a row a minute
            t = now - k * 60
            rows.append((t, 60.0, "dwm.exe", 59.0 if k > 120 else 1.0, 300.0, 1300.0, 2.0, 1, 1752))
            rows.append((t, 60.0, "Game.exe", 60.0 if k < 60 else 0.0, 4000.0, 2000.0, 90.0, 1, 4444))
            mem = 350.0 if t < shown + 60 else 1976.0
            rows.append((t, 60.0, "explorer.exe", 0.4, mem, 180.0, 0.0, 1, 7060))
            rows.append((t, 60.0, "(all)", 70.0, 8000.0, 3500.0, 90.0, 250, None))
        c = self.run_(programs=rows, displays=[shown])
        dwm = c["busy:dwm.exe"]
        self.assertEqual(dwm["level"], "warn")
        self.assertIn("Desktop Window Manager", dwm["seen"][0])
        self.assertTrue(any("graphics driver" in a for a in dwm["advice"]))
        self.assertNotIn("busy:Game.exe", c)                  # an hour of a game: what games do
        ex = c["memory:explorer.exe"]
        self.assertEqual(ex["level"], "warn")
        self.assertTrue(any("right after the screens changed" in s for s in ex["seen"]))
        self.assertTrue(ex["advice"][0].startswith("Restart it: Task Manager"))
        for ok in ("problems", "power", "crashes", "display", "disk", "update", "uptime"):
            self.assertEqual(c[ok]["level"], "ok", ok)

    def test_a_leak_from_before_the_programs_log(self):
        # (just after an update to 1.0.8 there's no programs log yet: the watched apps' own minute records show it)
        now = time.time()
        jump = now - 5 * 3600
        w = [(now - k * 60, 350.0 if now - k * 60 < jump else 1976.0) for k in range(900, 0, -1)]
        c = self.run_(watched_mem={"explorer.exe": w}, displays=[jump - 40])
        self.assertIn("memory:explorer.exe", c)
        self.assertTrue(any("right after the screens changed" in s for s in c["memory:explorer.exe"]["seen"]))
        self.assertNotIn("memory:explorer.exe", self.run_(watched_mem={"explorer.exe": [(t, 350.0) for t, _v in w]}))
        # (2026-11-06: just after the update, the watch list's record of claude.exe's main process (500 MB) ran into
        # the programs log's all-of-its-processes (7 GB), and read as a leak of 6.5 GB)
        rows = [(now - k * 60, 60.0, "claude.exe", 10.0, 7000.0, 200.0, 1.0, 26, 1) for k in range(40, 0, -1)]
        rows += [(now - k * 60, 60.0, "(all)", 50.0, 30000.0, 3000.0, 10.0, 400, None) for k in range(40, 0, -1)]
        early = [(now - k * 60, 500.0) for k in range(900, 41, -1)]
        self.assertNotIn("memory:claude.exe", self.run_(programs=rows, watched_mem={"claude.exe": early}))
        joined = [(now - k * 60, 350.0) for k in range(900, 300, -1)] + [(now - k * 60, 2000.0) for k in range(300, 41, -1)]
        ex = [(t, 60.0, "explorer.exe", 0.2, 2000.0, 180.0, 0.0, 1, 7060) for t, *_ in rows[:40]]
        self.assertIn("memory:explorer.exe", self.run_(programs=rows + ex, watched_mem={"explorer.exe": joined}))

    def test_crashes_in_several_programs_point_at_the_memory(self):
        now = time.time()
        recs = [{"kind": "winevent", "source": "Application Error", "id": 1000, "t": now - k * 3600,
                 "inserts": [app, "1.0", "x", "ntdll.dll", "1.0", "y", "0xc0000005"]}
                for k, app in enumerate(("a.exe", "b.exe", "c.exe"), start=1)]
        recs.append({"kind": "exit", "t": now - 100, "app": "Blender", "exe": "blender.exe", "code": "0xC0000005",
                     "meaning": "crash: access violation"})
        recs.append({"kind": "winevent", "source": "Application Error", "id": 1000, "t": now - 95,  # (the same crash)
                     "inserts": ["blender.exe", "4.2", "x", "y", "1", "z", "0xc0000005"]})
        c = self.run_(records=recs)["crashes"]
        self.assertEqual((c["level"], c["summary"]), ("warn", "4 crashes in the last 7 days, 4 programs"))
        self.assertIn("test the memory", c["advice"][0])

    def test_heat_and_a_rail_out_of_bounds(self):
        now = time.time()
        ts = [now - 3600 + 5 * k for k in range(600)]
        c = self.run_(flight_t=ts, flight={"cpu_temp_c": [60.0] * 599 + [96.0], "v12_v": [12.1] * 599 + [11.2],
                                           "v5_v": [5.04] * 600, "v33_v": [3.34] * 600})
        self.assertEqual(c["cpu_temp_c"]["level"], "bad")
        self.assertEqual(c["rails"]["level"], "bad")
        self.assertTrue(any("+12 V" in s and "outside the ATX limit" in s for s in c["rails"]["seen"]))

    def test_a_laptops_battery(self):
        self.assertNotIn("battery", self.run_())                                   # (a desktop: no battery at all)
        now = time.time()

        def bat(name, value, kind="Energy"):
            return {"id": "Battery/%s/%s" % (kind, name), "name": name, "value": value}
        worn = [bat("Designed Capacity", 55000.0), bat("Fully-Charged Capacity", 30250.0),
                bat("Degradation Level", 45.0, "Level")]
        # the last 2 hours: an hour plugged in, then 50 min on battery from 60 % to 4 % (a gap, a sleep, in between
        # doesn't count as time on battery), then plugged in again
        ts, pct, ac = [], [], []
        for k in range(1440):
            t = now - 7200 + 5 * k
            if 3600 <= 5 * k < 6600:
                ts.append(t), pct.append(60.0 - (5 * k - 3600) / 3000 * 56), ac.append(0.0)
            elif 5 * k >= 6600:
                ts.append(t), pct.append(5.0 + (5 * k - 6600) / 600), ac.append(1.0)
            else:
                ts.append(t), pct.append(90.0), ac.append(1.0)
        c = self.run_(sensors=worn, flight_t=ts, flight={"battery_pct": pct, "on_ac": ac})["battery"]
        self.assertEqual((c["level"], c["summary"]), ("warn", "Holds 55 % of the charge it held new"))
        self.assertEqual(c["seen"][0], "Holds 30 Wh of the 55 Wh it was made for: 45 % worn")
        self.assertTrue(c["seen"][1].startswith("On battery for 50 min in the last 24 hours, draining about 67 % an "
                                                "hour: a full charge would last about 1 h 30 min"), c["seen"][1])
        self.assertTrue(c["seen"][2].startswith("Ran down to 4 % on battery"), c["seen"])
        self.assertEqual(c["seen"][-1], "Now 6 %, plugged in")
        self.assertIn("plan to replace it", c["advice"][0])
        self.assertTrue(any("Critical battery action" in a for a in c["advice"]))
        self.assertIn("powercfg /batteryreport", c["advice"][-1])
        good = [bat("Designed Capacity", 55000.0), bat("Fully-Charged Capacity", 52800.0)]
        c = self.run_(sensors=good)["battery"]
        self.assertEqual((c["level"], c["summary"], c["advice"]), ("ok", "Holds 96 % of the charge it held new", []))
        c = self.run_(sensors=[bat("Degradation Level", 27.0, "Level")])["battery"]          # (only the wear)
        self.assertEqual((c["level"], c["seen"][0]), ("info", "27 % worn"))
        self.assertIn("charge limit", c["advice"][0])

    def test_a_laptops_power_offs(self):
        now = time.time()
        boot = dt.datetime.fromtimestamp(now - 3600).isoformat(timespec="seconds")
        st = self.inputs()["status"]
        st["sensors"] = {"portable": True}
        po = [{"boot": boot, "went_down": None, "why": None, "battery": "3 %, on battery"}]
        c = self.run_(power_offs=po, status=st)["power"]
        self.assertIn("battery 3 %, on battery", c["seen"][0])
        self.assertTrue(c["advice"][0].startswith("The battery ran out"))
        self.assertFalse(any("power supply" in a for a in c["advice"]))           # (no desktop advice on a laptop)
        po = [{"boot": boot, "went_down": None, "why": "Windows crashed: a blue screen, stop code 0x0000009F"}]
        c = self.run_(power_offs=po, status=st)["power"]
        self.assertTrue(c["seen"][0].endswith("Windows crashed: a blue screen, stop code 0x0000009F"))
        self.assertTrue(c["advice"][0].startswith("A blue screen"))
        po = [{"boot": boot, "went_down": None, "why": None}]
        c = self.run_(power_offs=po, status=st)["power"]
        self.assertIn("on a laptop", c["advice"][0])
        c = self.run_(power_offs=po)["power"]                                       # (a desktop)
        self.assertIn("A power supply that trips", c["advice"][1])

    def test_the_service_not_reporting_and_a_check_that_breaks(self):
        c = self.run_(status_age=None, power_offs=[None])
        self.assertEqual(c["problems"]["level"], "bad")
        self.assertEqual(c["error"]["title"], "A check couldn't run")          # (the rest still ran)
        self.assertIn("disk", c)

    def test_hardware_errors(self):
        now = time.time()
        whea = lambda eid, level, ago, **kw: dict({"kind": "winevent", "source": "Microsoft-Windows-WHEA-Logger",   # noqa
                                                  "id": eid, "level": level, "t": now - ago}, **kw)
        c = self.run_()["hardware"]
        self.assertEqual((c["level"], c["summary"]), ("ok", "None in the last 7 days"))
        c = self.run_(records=[whea(19, "warning", 3600), whea(19, "warning", 600, skipped_before=4),
                               whea(17, "warning", 300), whea(47, "warning", 8 * 86400)])["hardware"]
        self.assertEqual(c["level"], "warn")
        self.assertEqual(c["summary"], "7 hardware errors in the last 7 days")      # (2 + 4 left out, and the PCIe one)
        self.assertTrue(c["seen"][0].startswith("The CPU: 6 corrected"))
        self.assertTrue(any("PBO" in a for a in c["advice"]) and any("PCIe generation" in a for a in c["advice"]))
        self.assertFalse(any("MemTest86" in a for a in c["advice"]))               # (the memory's was 8 days ago)
        c = self.run_(records=[whea(18, "error", 120)])["hardware"]
        self.assertEqual((c["level"], c["summary"]), ("bad", "1 hardware error in the last 7 days, 1 fatal"))
        # a burst: two of the same second and part (until 1.1.3 sorting them compared their dicts, and the check
        # failed as "A check couldn't run": the 2026-11-14 review's H5)
        c = self.run_(records=[whea(19, "warning", 60), whea(19, "warning", 60)])["hardware"]
        self.assertEqual(c["summary"], "2 hardware errors in the last 7 days")

    def test_drives(self):
        now = time.time()
        ok = [{"disk": 0, "model": "ST1000DM010", "media": "HDD", "health": "healthy", "temp_c": 38, "wear_pct": None,
               "read_err_unc": 0, "write_err_unc": 0, "power_on_h": 20000},
              {"disk": 1, "model": "Samsung SSD 990 PRO 1TB", "media": "SSD", "health": "healthy", "temp_c": 41,
               "wear_pct": 2, "read_err_unc": 0, "write_err_unc": 0, "power_on_h": 3000}]
        c = self.run_(drives={"drives": ok})["drives"]
        self.assertEqual((c["level"], c["summary"]), ("ok", "2 drives, all healthy"))
        self.assertIn("Disk 1 (Samsung SSD 990 PRO 1TB): healthy, 41 °C, 2 % worn", c["seen"][1])
        self.assertNotIn("drives", self.run_())                                     # (nothing known: no finding)
        # a drive that's run hot and worn out, and whose uncorrectable errors grew this month
        bad = [dict(ok[0]), dict(ok[1], temp_c=74, wear_pct=100, read_err_unc=3)]
        rows = [(now - 20 * 86400, 1, {"read_err_unc": 1, "write_err_unc": 0}),
                (now - 20 * 86400, 1, {"read_err_unc": 1, "write_err_unc": 0})]           # (the same hour twice)
        c = self.run_(drives={"drives": bad}, drive_rows=rows)["drives"]
        self.assertEqual(c["level"], "bad")
        self.assertIn("3 errors it couldn't correct (+2 this month)", c["seen"][1])
        self.assertTrue(any("heatsink" in a for a in c["advice"]) and c["advice"][0].startswith("Back up"))
        # the drives' error records: a controller reset names its drive; a bad block is serious
        reset = {"kind": "winevent", "source": "stornvme", "id": 129, "level": "warning", "t": now - 600,
                 "inserts": ["\\Device\\RaidPort1"]}
        block = {"kind": "winevent", "source": "disk", "id": 7, "level": "error", "t": now - 300,
                 "inserts": ["\\Device\\Harddisk1\\DR1"]}
        c = self.run_(drives={"drives": ok}, records=[reset])["drives"]
        self.assertEqual(c["level"], "info")
        self.assertIn("Windows reset the drive", c["seen"][-1])
        c = self.run_(drives={"drives": ok}, records=[reset, block])["drives"]
        self.assertEqual(c["level"], "bad")
        self.assertTrue(any(s.startswith("Disk 1 (Samsung SSD 990 PRO 1TB): 1 error record") for s in c["seen"]))
        self.assertTrue(any("chkdsk" in a for a in c["advice"]))

    def test_crashes_name_the_program(self):
        now = time.time()
        ins = ["python.exe", "3.12.10", "0", "gdal313.dll", "3.11", "0", "0xc0000005", "0x1", "0x2a0", "0",
               "C:\\PROGRA~1\\QGIS34~1.15\\bin\\python.exe"]
        rec = {"kind": "winevent", "source": "Application Error", "id": 1000, "t": now - 600, "inserts": ins,
               "app": "python.exe", "program": "QGIS 3.44.15"}
        c = self.run_(records=[rec, dict(rec, t=now - 300)])["crashes"]
        self.assertEqual(c["seen"][0].split(": ")[0], "python.exe (QGIS 3.44.15)")
        self.assertIn("Windows recorded a crash in gdal313.dll (0xc0000005)", c["seen"][0])
        # (as Windows writes the code: without the 0x)
        real = dict(rec, inserts=ins[:6] + ["c0000005"] + ins[7:])
        c = self.run_(records=[real])["crashes"]
        self.assertIn("Windows recorded a crash in gdal313.dll (0xc0000005)", c["seen"][0])


class NewIn110Test(TempData):
    """1.1.0: times with their offset, packed day logs, the hardware's and the drives' records, crashes named by their
    program."""

    def test_times_carry_their_offset_and_the_repeated_hour_is_told_apart(self):
        from hwblackbox.util import iso_at, now_iso, parse_iso
        s = now_iso(ms=True)
        self.assertRegex(s, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d$")
        self.assertAlmostEqual(parse_iso(s), time.time(), delta=2)
        self.assertEqual(parse_iso(iso_at(1794000000.0)), 1794000000.0)
        first = dt.datetime(2026, 11, 1, 1, 30)
        if first.timestamp() == first.replace(fold=1).timestamp():
            self.skipTest("this PC's time zone has no daylight saving")
        t = parse_iso("2026-11-01T01:30:00")                        # (the first 01:30, before 1.1.0: no offset)
        self.assertEqual(parse_iso("2026-11-01T01:20:00", after=t), t + 3600 - 600)    # (the second, after it)
        self.assertEqual(parse_iso("2026-11-01T01:40:00", after=t), t + 600)          # (still the first)

    def test_old_days_are_packed_and_read_as_before(self):
        import gzip
        from hwblackbox import disks, util
        from hwblackbox.dashboard import server
        logs = paths.P.logs
        today = dt.date(2026, 11, 10)
        for day in ("20261107", "20261108", "20261109", "20261110"):
            with open(os.path.join(logs, "flight_%s.csv" % day), "w") as f:
                f.write("timestamp,cpu_temp_c\n%s-%s-%sT12:00:00,50\n\x00\x00" % (day[:4], day[4:6], day[6:]))
        with open(os.path.join(logs, "disks_20261107.csv"), "w") as f:
            f.write("timestamp,drive,free_gb,total_gb\n2026-11-07T12:00:00,C:,40.5,465\n")
        open(os.path.join(logs, "events_20261107.jsonl"), "w").close()
        self.assertEqual(util.pack_logs(logs, ("flight_", "disks_"), today=today), 3)
        # (yesterday's and today's stay plain; the records, events_*.jsonl, aren't a packed kind)
        self.assertEqual(sorted(os.listdir(logs)), ["disks_20261107.csv.gz", "events_20261107.jsonl",
                                                    "flight_20261107.csv.gz", "flight_20261108.csv.gz",
                                                    "flight_20261109.csv", "flight_20261110.csv"])
        with gzip.open(os.path.join(logs, "flight_20261108.csv.gz"), "rb") as f:
            self.assertNotIn(b"\x00", f.read())
        self.assertEqual(disks.read_rows(disks.path_for("2026-11-07"))[0][1:], ("C:", 40.5, 465.0))
        c = server.FlightCache().get("flight_20261108.csv")
        self.assertEqual((list(c["cpu_temp_c"]), c["packed"]), ([50.0], True))
        util.prune(logs, "flight_", ".csv", 1, today=today)            # (packed or not, an old day goes)
        self.assertFalse([f for f in os.listdir(logs) if f.startswith("flight_2026110") and f < "flight_20261109"])

    def test_a_cut_off_row_is_ended_before_the_next(self):
        from hwblackbox.util import ensure_line_end
        p = os.path.join(paths.P.logs, "x.csv")
        with open(p, "wb") as f:
            f.write(b"timestamp,a\n2026-11-10T12:00:00,1\n2026-11-10T12:00:05,\x00\x00\x00")
        ensure_line_end(p)
        with open(p, "ab") as f:
            f.write(b"2026-11-10T12:01:00,3\n")
        with open(p, "rb") as f:
            self.assertTrue(f.read().endswith(b"\x00\n2026-11-10T12:01:00,3\n"))

    def test_hardware_and_drive_records_in_words(self):
        from hwblackbox.dashboard.server import describe
        from hwblackbox.events import drive_note, hardware_note
        whea = {"kind": "winevent", "source": "Microsoft-Windows-WHEA-Logger", "id": 19, "level": "warning",
                "inserts": [], "skipped_before": 12}
        d = describe(whea, time.time())
        self.assertEqual((d["level"], d["group"]), ("warn", "hardware"))
        self.assertTrue(d["text"].startswith("A corrected hardware error in the CPU (a machine check) (WHEA 19)"))
        self.assertIn("12 more like it", d["text"])
        self.assertEqual(describe(dict(whea, id=18, level="error"), 0)["level"], "bad")
        self.assertEqual(hardware_note("x", 17, "warning"), "a corrected hardware error in a PCI Express link (WHEA 17)")
        reset = {"kind": "winevent", "source": "stornvme", "id": 129, "level": "warning",
                 "inserts": ["\\Device\\RaidPort0"]}
        self.assertEqual(describe(reset, 0)["text"], "A drive: Windows reset the drive (it had stopped answering) "
                                                     "(stornvme 129)")
        block = {"kind": "winevent", "source": "disk", "id": 7, "level": "error", "inserts": ["\\Device\\Harddisk2\\DR2"]}
        self.assertEqual(describe(block, 0)["level"], "bad")
        self.assertEqual(drive_note(block), "disk 2: a bad block on the drive (part of it can't be read) (disk 7)")
        self.assertIsNone(drive_note({"source": "disk", "id": 999}))

    def test_a_flood_of_records_is_capped(self):
        from hwblackbox import watcher

        class Ev:
            def __init__(self, recs):
                self.recs, self.last = recs, {}

            def new_records(self):
                out, self.recs = self.recs, []
                return out

            def save(self):
                pass
        jr = Recorder()
        w = watcher.Watcher(jr, {"watch": []}, None, None)
        rec = lambda: {"log": "System", "source": "Microsoft-Windows-WHEA-Logger", "id": 17, "level": "warning",   # noqa
                       "at": "2026-11-10T12:00:00-05:00", "inserts": []}
        w.events = Ev([rec() for _ in range(watcher.FLOOD + 5)])
        w.check_events()
        self.assertEqual(sum(1 for r in jr.recs if r["kind"] == "winevent"), watcher.FLOOD)
        self.assertEqual(w.flood_skipped[("Microsoft-Windows-WHEA-Logger", 17)], 5)
        self.assertEqual(w.notes["last_hardware_error"], "2026-11-10 12:00:00: a corrected hardware error in a PCI "
                                                         "Express link (WHEA 17)")

    def test_notifications(self):
        from hwblackbox import notify
        folder = os.path.join(paths.P.sessions, "S-1-5-21-1-2-3-1001")
        os.makedirs(folder)
        sent, now = [], [1000.0]
        n = notify.Notifier(folder, 9070, send=lambda t, b, link: sent.append((t, b, link)), clock=lambda: now[0])
        st = {"problems": [], "attributes": {"last_incident": "2026-11-09 18:54:10: Windows Explorer ended: exit code 1",
                                             "last_hardware_error": None}, "last_dirty_shutdown": {"incident": "a.txt"}}
        self.assertEqual(n.check(st), [])                       # the first look: what's there isn't news
        self.assertEqual(n.check(st), [])
        st["last_dirty_shutdown"] = {"incident": "incident_20261111_080000.txt"}
        st["attributes"]["last_incident"] = "2026-11-11 08:05:00: Discord.exe ended: crash: access violation"
        self.assertEqual(n.check(st), ["The PC went off without shutting down", "Discord.exe ended: crash: access violation"])
        self.assertEqual(sent[0][2], "http://127.0.0.1:9070/#incidents:incident_20261111_080000.txt")
        self.assertEqual(sent[1][1], "At 08:05. Its report is on the Incidents tab.")
        # one of a kind every 10 minutes: a second crash 5 minutes later is passed over (and not told later either)
        now[0] += 300
        st["attributes"]["last_incident"] = "2026-11-11 08:10:00: Discord.exe ended: crash: access violation"
        self.assertEqual(n.check(st), [])
        # a problem is told once it has lasted a minute; this user turned hardware errors off
        notify.save_setting(folder, "hardware", False)
        st["problems"] = ["The sensors aren't logging"]
        st["attributes"]["last_hardware_error"] = "2026-11-11 08:11:00: a corrected hardware error in the CPU (WHEA 19)"
        self.assertEqual(n.check(st), [])
        now[0] += 61
        self.assertEqual(n.check(st), ["HW Blackbox: a problem"])
        self.assertEqual(n.check(st), [])                        # (told once)
        now[0] += 700
        self.assertEqual(n.check(st, status_age=400), [])                            # (no status for minutes...)
        now[0] += 61
        self.assertEqual(n.check(st, status_age=460), ["HW Blackbox: a problem"])     # (... for a minute more)
        self.assertIn("service isn't running", sent[-1][1])
        # what was told survives a restart of the agent
        n2 = notify.Notifier(folder, 9070, send=lambda *a: sent.append(a), clock=lambda: now[0])
        self.assertEqual(n2.check(st), [])
        self.assertEqual(notify.user_settings(folder), {"power_off": True, "crash": True, "hardware": False,
                                                         "problem": True, "ups": True, "update": True,
                                                         "weekly": True})
        with self.assertRaises(ValueError):
            notify.save_setting(folder, "anything", True)
        with self.assertRaises(ValueError):
            notify.save_setting(folder, "crash", "yes")
        import xml.etree.ElementTree as ET
        x = ET.fromstring(notify.toast_xml("A <b>title</b>", "x & y", "http://127.0.0.1:9070/#a\"b'c"))
        self.assertEqual([t.text for t in x.iter("text")], ["A <b>title</b>", "x & y"])
        self.assertEqual(x.get("launch"), "http://127.0.0.1:9070/#a\"b'c")
        self.assertEqual(x.find("actions/action").get("arguments"), "http://127.0.0.1:9070/#a\"b'c")

    def test_the_page_actions(self):
        import urllib.error
        import urllib.request
        from unittest import mock
        from hwblackbox import notify, winapi
        from hwblackbox.dashboard import server
        os.makedirs(paths.P.session_dir(winapi.token_sid()))
        port = free_port()
        httpd = server.start(port)
        try:
            def post(path, body, site="same-origin", hwb="1"):
                req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method="POST",
                                             data=json.dumps(body).encode(),
                                             headers={"Sec-Fetch-Site": site, "X-HWB": hwb})
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return r.status, json.loads(r.read())
                except urllib.error.HTTPError as e:
                    return e.code, None
            self.assertEqual(post("/api/settings/notify", {"kind": "crash", "on": False}, site="cross-site")[0], 403)
            self.assertEqual(post("/api/settings/notify", {"kind": "crash", "on": False}, hwb="0")[0], 403)
            code, r = post("/api/settings/notify", {"kind": "crash", "on": False})
            self.assertEqual((code, r["notify"]["crash"]), (200, False))
            self.assertIn("error", post("/api/settings/notify", {"kind": "crash", "on": "no"})[1])
            self.assertEqual(post("/api/nothing", {})[0], 404)
            with mock.patch.object(notify, "send", return_value=None) as s:
                self.assertEqual(post("/api/notify/test", {})[1], {"ok": True, "error": None})
                self.assertTrue(s.call_args.kwargs.get("wait"))
            # (a copy run from a checkout: the elevated commands aren't offered)
            self.assertIn("isn't the installed", post("/api/homeassistant/setup", {})[1]["error"])
            with urllib.request.urlopen("http://127.0.0.1:%d/api/settings" % port, timeout=10) as r:
                d = json.loads(r.read())
            self.assertEqual((d["notify"]["crash"], d["ha"]["enabled"], d["installed"]), (False, False, False))
            self.assertEqual([k for k, _ in d["kinds"]], list(notify.KINDS))
        finally:
            httpd.shutdown()

    def test_home_assistant_setup(self):
        from unittest import mock
        from hwblackbox import config, homeassistant
        config.write_default()
        answers = iter(["", "http://ha.local:8123", "sensor.my_pc"])
        tokens = iter(["bad token", "abc.def"])
        tried = []

        def try_it(url, token):
            tried.append((url, token))
            return (True, '{"message": "API running."}') if token == "abc.def" else (False, "refused")
        out = []
        with mock.patch.object(homeassistant, "try_it", try_it):
            code = homeassistant.setup(ask=lambda q: next(answers), secret=lambda q: next(tokens), out=out.append)
        self.assertEqual(code, 0)
        self.assertEqual(tried[-1], ("http://ha.local:8123", "abc.def"))
        cfg = json.load(open(paths.P.config))
        self.assertEqual((cfg["home_assistant"]["enabled"], cfg["home_assistant"]["entity"]), (True, "sensor.my_pc"))
        env = homeassistant.read_env(cfg["home_assistant"]["env_file"])
        self.assertEqual(env, {"HA_URL": "http://ha.local:8123", "HA_TOKEN": "abc.def"})
        self.assertFalse(any("abc.def" in line for line in out))              # (the token is never printed)
        code = homeassistant.setup(off=True, ask=lambda q: "y", out=out.append)
        self.assertEqual(code, 0)
        self.assertFalse(json.load(open(paths.P.config))["home_assistant"]["enabled"])
        self.assertFalse(os.path.exists(cfg["home_assistant"]["env_file"]))

    def test_the_signing_job_runs_nothing_else(self):
        # While signed in to Azure, anything running in the job could sign whatever it liked: so the authenticode job
        # runs only actions pinned to a commit, the ArtifactSigning module and tools/sign_release.ps1, which runs
        # nothing but PowerShell. (The workflow is read as text: the job is the lines under "authenticode:".)
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, ".github", "workflows", "release.yml"), encoding="utf-8") as f:
            wf = f.read()
        job = re.search(r"\n  authenticode:\n(.*?)(?=\n  \w[\w-]*:\n)", wf, re.S).group(1)
        uses = re.findall(r"uses: (\S+)", job)
        self.assertTrue(uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses)
        runs = [r.strip() for r in re.findall(r"run: (.+)", job)]
        self.assertEqual(runs, ["Install-Module -Name ArtifactSigning -RequiredVersion 0.1.8 -Repository PSGallery "
                                "-Scope CurrentUser -Force", "./tools/sign_release.ps1 -Folder build\\HWBlackbox"])
        self.assertIn("environment: release", job)
        self.assertIn("vars.SIGNING == 'on'", job)
        with open(os.path.join(root, "tools", "sign_release.ps1"), encoding="utf-8") as f:
            script = "\n".join(ln for ln in f.read().splitlines() if not ln.lstrip().startswith("#"))
        for word in ("python", "pip", "-m hwblackbox", "Invoke-Expression", "iex ", "Start-Process", "&"):
            self.assertNotIn(word, script.lower() if word.islower() else script, word)
        # and the other jobs never get the signing environment or Azure's secrets
        self.assertEqual(wf.count("environment: release"), 1)
        self.assertEqual(len(re.findall(r"secrets\.AZURE_", wf)), 3)

    def test_packaging_never_rewrites_the_release(self):
        # The package job runs the shipped Python on the release folder after its manifest and catalog were made. Without
        # -B it rewrites the folder's own __pycache__ files (the artifact's files have new times), and the installer then
        # refuses the zip: 1.1.1 shipped that way. And the zip is unpacked and checked as the installer checks it.
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, ".github", "workflows", "release.yml"), encoding="utf-8") as f:
            wf = f.read()
        job = re.search(r"\n  package:\n(.*?)(?=\n  \w[\w-]*:\n)", wf, re.S).group(1)
        runs = [ln for ln in job.splitlines() if re.search(r"build\\HWBlackbox\\python\\python\.exe ", ln)]
        self.assertGreaterEqual(len(runs), 3, runs)
        for ln in runs:
            self.assertIn("python.exe -B ", ln, ln)
        self.assertIn("name: The zip holds what was checked", job)
        # and on users' PCs: the .pyc files are never compared with their sources' times (which an unzip resets), so
        # the installed program never rewrites them in Program Files
        with open(os.path.join(root, "tools", "build.py"), encoding="utf-8") as f:
            self.assertIn('"--invalidation-mode", "unchecked-hash"', f.read())
        self.assertLess(job.index("name: The zip, and its SHA-256"), job.index("name: The zip holds what was checked"))
        # and then a real install from the unpacked zip (Setup.exe when signed) and Installed apps' own uninstall
        self.assertLess(job.index("name: The zip holds what was checked"), job.index("name: Install from the zip, and uninstall"))
        self.assertIn("$entry.UninstallString", job)

    def test_the_virustotal_line(self):
        # tools/virustotal.py (the release's VirusTotal job): only a major engine's flag stops a release, and the line
        # it puts in a draft's notes goes under "Check the download", replaces an earlier one, and never changes the
        # SHA-256 the updater reads from the notes
        import importlib.util
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location("virustotal", os.path.join(root, "tools", "virustotal.py"))
        vt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vt)
        res = {"Microsoft": {"category": "undetected"}, "Bkav": {"category": "malicious", "result": "W32.AIDetect"},
               "Avira": {"category": "harmless"}, "Cylance": {"category": "type-unsupported"}}
        self.assertEqual(vt.tally(res), (3, [("Bkav", "malicious", "W32.AIDetect")], []))
        res["Microsoft"] = {"category": "suspicious", "result": "Trojan:Win32/Wacatac"}
        self.assertEqual(vt.tally(res)[2], [("Microsoft", "suspicious", "Trojan:Win32/Wacatac")])

        h = "ab" * 32
        with open(os.path.join(root, "release-notes", "v1.1.3.md"), encoding="utf-8") as f:
            notes = f.read().replace("{SHA256}", h)
        line = (vt.MARK + "scanned when this was released: [HWBlackbox-win64.zip: 0 of 66 engines flag it]"
                "(https://www.virustotal.com/gui/file/" + "cd" * 32 + ").")
        once = vt.into_notes(notes, line)
        self.assertEqual(once, vt.into_notes(once, line))
        self.assertEqual(once.count(vt.MARK), 1)
        self.assertIn("\n\n" + line + "\n\n### Install or update", once)
        self.assertLess(once.index("### Check the download"), once.index(vt.MARK))
        self.assertEqual(re.search(r"SHA-256:\s*`([0-9a-fA-F]{64})`", once).group(1), h)
        self.assertEqual(once.replace("\n" + line + "\n", ""), notes)
        # no such heading: at the end
        self.assertEqual(vt.into_notes("Notes.\n", line), "Notes.\n\n" + line + "\n")
        # and never ahead of the notes' own SHA-256
        with self.assertRaises(ValueError):
            vt.into_notes("### Check the download\n\nx\n\n### Later\n\nSHA-256: `%s`\n" % h,
                          vt.MARK + "SHA-256: `%s`" % ("cd" * 32))

    def test_setup_runs_the_installer_beside_it(self):
        # Setup.exe's own code, compiled here without its manifest (which asks for an administrator), so it runs as
        # is: install.ps1 from its folder, with -Pause, in its window, and its exit code passed back. (Unsigned, it
        # doesn't ask for a signed install.ps1: that half is tried on a signing-test tag, signed.)
        import subprocess
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
        import build
        if not os.path.exists(build.CSC):
            self.skipTest("no .NET Framework C# compiler")
        src = os.path.join(os.path.dirname(build.__file__), "setup", "Setup.cs")
        d = os.path.join(self.dir, "release")
        os.makedirs(d)
        exe = os.path.join(d, "Setup.exe")
        r = subprocess.run([build.CSC, "/nologo", "/target:exe", "/out:" + exe, src], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        # the script: run with -Pause; while it runs, nothing else can change it; it can check signatures
        with open(os.path.join(d, "install.ps1"), "w") as f:
            f.write("param([switch]$Pause)\n"
                    "$held = try { [IO.File]::OpenWrite($PSCommandPath).Dispose(); 'no' } catch { 'yes' }\n"
                    "$sig = (Get-AuthenticodeSignature -LiteralPath $PSCommandPath).Status\n"
                    "'pause:' + $Pause + ' held:' + $held + ' sig:' + $sig | Out-File (Join-Path $PSScriptRoot 'ran.txt')\n"
                    "exit 7\n")
        # started from PowerShell 7 (a terminal, or GitHub's runner): its module path comes first, and its
        # Microsoft.PowerShell.Security doesn't load in Windows PowerShell. Setup.exe gives it Windows' own modules.
        mods = os.path.join(self.dir, "pwsh7-modules", "Microsoft.PowerShell.Security")
        os.makedirs(mods)
        with open(os.path.join(mods, "Microsoft.PowerShell.Security.psd1"), "w") as f:
            f.write("@{ ModuleVersion = '7.0.0.0'; PowerShellVersion = '7.0'; CompatiblePSEditions = @('Core')\n"
                    "   CmdletsToExport = @('Get-AuthenticodeSignature') }\n")
        env = dict(os.environ, PSModulePath=os.path.dirname(mods) + os.pathsep + os.environ.get("PSModulePath", ""))
        r = subprocess.run([exe], capture_output=True, text=True, timeout=120, env=env)
        self.assertEqual(r.returncode, 7, r.stdout + r.stderr)
        with open(os.path.join(d, "ran.txt"), encoding="utf-16") as f:
            self.assertEqual(f.read().strip(), "pause:True held:yes sig:NotSigned")
        with open(os.path.join(src), encoding="utf-8") as f:
            code = f.read()
        self.assertNotIn("-EncodedCommand", code)          # (a dropper's look: antivirus flagged the first Setup.exe)
        self.assertIn("[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]", code)
        self.assertIn("Identity(its) != Identity(mine)", code)          # (the signing identity, besides the name)
        os.remove(os.path.join(d, "install.ps1"))                         # (unzipped without it)
        r = subprocess.run([exe], capture_output=True, text=True, timeout=60, input="x")
        self.assertEqual(r.returncode, 1)
        self.assertIn("install.ps1 isn't next to Setup.exe", r.stdout)

    def test_which_program_an_exe_is(self):
        from hwblackbox.winapi import program_of
        cases = {r"C:\Program Files\Mozilla Firefox\firefox.exe": "Mozilla Firefox",
                 r"C:\Users\bob\AppData\Local\Discord\app-1.0.9200\Discord.exe": "Discord",
                 r"C:\Windows\explorer.exe": "Windows",
                 r"G:\LocalCast\.venv\Scripts\python.exe": "LocalCast",
                 r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.2361.0_x64__8wekyb3d8bbwe\wt.exe":
                     "Microsoft.WindowsTerminal",
                 "\\\\server\\share\\x.exe": None, "//server/share/x.exe": None, r"C:\a\..\b.exe": None,
                 "python.exe": None, "": None, None: None}
        for path, want in cases.items():
            self.assertEqual(program_of(path), want, path)


class NewIn114Test(TempData):
    def test_which_script_held_the_memory(self):
        # 2026-11-19: "python.exe (26.9 GB)" ran Windows out of memory, and the log, which adds a program's processes
        # up, couldn't say which script. A program of BIG_MB or more gets its biggest process and that process's
        # command line, looked up once while it runs; what a spreadsheet would take for a formula is escaped.
        from unittest import mock
        from hwblackbox import diagnose, programs
        from hwblackbox.winapi import Proc
        t0 = time.time()
        old = t0 - 3600
        snap = lambda big_mb: {500: Proc("python.exe", 1, 1, old, 0, big_mb * MB),           # noqa: E731
                               501: Proc("python.exe", 1, 1, old, 0, 300 * MB),
                               600: Proc("=calc.exe", 1, 1, old, 0, 1500 * MB),
                               700: Proc("small.exe", 1, 1, old, 0, 400 * MB)}
        cmds = {500: r"app.py --port 8777 (in C:\Users\someone\silhouette)", 600: "-m evil", 700: "x"}
        log = programs.ProgramLog(183)
        with mock.patch.object(programs, "command_of", side_effect=lambda pid: cmds[pid]) as cmd_of, \
                mock.patch.object(programs, "interrupt_seconds", return_value=0.0):
            log.look(snap(26000), now=0, wall=t0)
            log.look(snap(27500), now=30, wall=t0 + 30)
            log.look(snap(20000), now=60, wall=t0 + 60)
            rows = {r[0]: r for r in log.minute()}
        self.assertEqual(sorted(c.args[0] for c in cmd_of.call_args_list), [500, 600])   # (once each; not small.exe)
        self.assertEqual(rows["python.exe"][2], 27800.0)                                 # (the program's peak)
        self.assertEqual(rows["python.exe"][7:9], (500, cmds[500]))
        self.assertEqual(rows["small.exe"][7:9], (None, None))
        with open(programs.path_for(dt.date.today()), encoding="utf-8") as f:
            raw = f.read()
        self.assertIn("'=calc.exe", raw)
        self.assertIn("'-m evil", raw)
        on_disk = {r[2]: r for r in programs.read_rows(programs.path_for(dt.date.today()))}
        self.assertEqual(on_disk["python.exe"][9:11], (500, cmds[500]))
        self.assertEqual(on_disk["=calc.exe"][9:11], (600, "-m evil"))                  # (read back as it was)
        self.assertEqual(on_disk["small.exe"][9:11], (None, None))
        # Diagnose names it, at the time memory ran out and for a program that keeps growing
        x = diagnose.Inputs({"now": time.time(), "programs": list(on_disk.values())})
        self.assertEqual(x.big_processes_at(on_disk["python.exe"][0])[0],
                         "python.exe's biggest process: pid 500, " + cmds[500])
        # and the logs of 1.0.8 to 1.1.3, without the two columns, still read
        with open(programs.path_for(dt.date.today()), "a", encoding="utf-8") as f:
            f.write("%s,60.0,old.exe,1.0,250.0,,,1,42\n" % dt.datetime.now().astimezone().isoformat(timespec="seconds"))
        old_row = [r for r in programs.read_rows(programs.path_for(dt.date.today())) if r[2] == "old.exe"][0]
        self.assertEqual(old_row[2:], ("old.exe", 1.0, 250.0, None, None, 1, 42) + (None,) * 5)

    def test_a_command_line_for_the_log(self):
        # its arguments with secrets hidden, and its folder when they name no full path
        from unittest import mock
        from hwblackbox import programs
        p = mock.Mock()
        p.cmdline.return_value = ["python.exe", "app.py", "--token", "abc123"]
        p.cwd.return_value = r"C:\Users\someone\silhouette"
        with mock.patch.object(programs.psutil, "Process", return_value=p):
            self.assertEqual(programs.command_of(5), r"app.py --token *** (in C:\Users\someone\silhouette)")
            p.cmdline.return_value = ["python.exe", r"C:\tools\job.py"]
            self.assertEqual(programs.command_of(5), r"C:\tools\job.py")
            p.cmdline.side_effect = programs.psutil.AccessDenied(5)
            self.assertIsNone(programs.command_of(5))
        self.assertIsInstance(programs.command_of(os.getpid()), str)            # (and a real one: this test's)

    def test_space_on_the_windows_drive(self):
        # the drive Windows is on, from Windows: until 1.1.4 Diagnose looked for C:
        from unittest import mock
        from hwblackbox import diagnose, disks
        st = {"pc": {"disks": [{"mount": "C:\\", "free_gb": 400, "total_gb": 500},
                               {"mount": "D:\\", "free_gb": 5, "total_gb": 100}]},
              "problems": ["D: is filling up fast: 9 GB gone in 30 min", "C: is filling up fast: (not this one)"]}
        with mock.patch.object(disks.paths, "system_dir", return_value=r"D:\Windows\System32"), \
                mock.patch.dict(os.environ, {"SystemDrive": "C:"}):
            self.assertEqual(disks.system_drive(), "D:")
            f = diagnose.check_disk(diagnose.Inputs({"status": st, "cfg": {"disk_warn_gb": 10}}))
        self.assertEqual((f["title"], f["level"], f["link"]), ("Space on D:", "bad", "#charts:168:disk:D:"))
        self.assertEqual(f["seen"], ["D: is filling up fast: 9 GB gone in 30 min"])

    def test_json_files_written_side_by_side(self):
        # each writer's own temporary file, never left behind (until 1.1.4: one path.tmp for all)
        import threading
        from hwblackbox.util import write_json
        path = os.path.join(self.dir, "state", "x.json")
        errors = []

        def writer(n):
            try:
                for i in range(40):
                    write_json(path, {"writer": n, "i": i, "pad": "x" * 2000})
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(len(json.load(f)["pad"]), 2000)                            # (whole: one writer's)
        self.assertEqual([n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")], [])

    def test_csv_text_that_would_be_a_formula(self):
        from hwblackbox.util import csv_safe, csv_text
        for text in ("=1+1", "+x", "-m hwblackbox", "@SUM", "\tx", "plain.exe", "'quoted", "", None):
            self.assertEqual(csv_text(csv_safe(text)), text)
        self.assertEqual(csv_safe("=HYPERLINK()"), "'=HYPERLINK()")
        self.assertEqual(csv_safe("chrome.exe"), "chrome.exe")

    def test_home_assistant_over_plain_http(self):
        # the token goes every minute: plain http:// outside the network is said, and taken only on a yes
        from unittest import mock
        from hwblackbox import homeassistant as ha
        for url, mine in {"http://homeassistant.local:8123": True, "http://192.168.1.5:8123": True,
                          "http://10.0.0.2": True, "http://100.101.102.103:8123": True, "http://homeassistant": True,
                          "http://ha.tail1234.ts.net": True, "http://[::1]:8123": True, "http://localhost": True,
                          "http://ha.example.com:8123": False, "http://203.0.113.9:8123": False}.items():
            self.assertEqual(ha.on_own_network(url), mine, url)
        config.write_default()
        said, answers = [], iter(["http://ha.example.com:8123", "n", "http://192.168.1.5:8123",
                                  "http://ha.example.com:8123", "y"])
        with mock.patch.object(ha, "try_it", return_value=(False, "nope")) as tried:
            code = ha.setup(ask=lambda q: next(answers), secret=lambda q: "tok", out=said.append)
        self.assertEqual(code, 1)
        self.assertEqual([c.args[0] for c in tried.call_args_list],
                         ["http://192.168.1.5:8123", "http://ha.example.com:8123"])
        self.assertEqual(sum("plain http:// to an address outside your network" in s for s in said), 2)

    def test_settings_on_the_command_line_are_checked(self):
        # init --set and set: a setting that isn't one, or a value it can't take, is said and nothing is written
        from hwblackbox.__main__ import main
        self.assertEqual(config.check_settings(["dashboard.port=9071", "home_assistant.enabled=true"]),
                         {"dashboard": {"port": 9071}, "home_assistant": {"enabled": True}})
        for bad in (["dashboard.port=abc"], ["dashboard.port=70000"], ["dashbord.port=1"], ["dashboard.prot=1"],
                    ["disk_warn_gb.x=1"], ["sensors.interval_s=5", "sensors.interval_s.x=1"], ["nothing"]):
            with self.assertRaises(ValueError, msg=bad):
                config.check_settings(bad)
        self.assertEqual(main(["init", "--data-dir", self.dir, "--set", "dashboard.port=abc"]), 2)
        self.assertFalse(os.path.exists(paths.P.config))
        self.assertEqual(main(["init", "--data-dir", self.dir, "--set", "dashboard.port=9071"]), 0)
        self.assertEqual(config.load()["dashboard"]["port"], 9071)
        import pathlib
        text = lambda: pathlib.Path(paths.P.config).read_bytes()             # noqa: E731
        before = text()
        self.assertEqual(main(["set", "--data-dir", self.dir, "dashboard.port=9072", "dashboard.prot=1"]), 2)
        self.assertEqual(text(), before)
        self.assertEqual(main(["set", "--data-dir", self.dir, "ports.expected.8765.label=Server",
                               "ports.expected.8765.exe=node.exe"]), 0)
        self.assertEqual(config.load()["ports"]["expected"]["8765"], {"label": "Server", "exe": "node.exe"})


class NewIn120Test(TempData):
    """The 2026-11-21 audit's findings, its optimizations, and the features from it."""

    def notifier(self, name="n"):
        from hwblackbox import notify
        folder = os.path.join(self.dir, "sessions", name)
        os.makedirs(folder, exist_ok=True)
        now, sent = [1000.0], []
        n = notify.Notifier(folder, 9070, send=lambda *a: sent.append(a), clock=lambda: now[0])
        n.check({"problems": []})                                  # (the first look: nothing is news)
        return n, now, sent

    def test_problems_whose_numbers_move_are_announced(self):
        # finding 1: a problem was known by its whole text, so one whose numbers changed every look (most of them,
        # and the drive filling up) never lasted the minute a notification waits for
        from hwblackbox import notify
        texts = {"sensors": "The sensors aren't logging (last sample {i} min ago)",
                 "agent": "The session agent isn't running for alex (1{i} min)",
                 "cpu": "No CPU readings for 4{i} s: reading the CPU's sensors is held up",
                 "fast": "C: is filling up fast: 1{i}.5 GB gone in {i} min; at that rate it's under 10 GB free in about "
                         "2{i} min",
                 "free": "C: has only 9.{i} GB free",
                 "port": "Port 8765 is held by 2 programs"}
        for name, text in texts.items():
            n, now, sent = self.notifier(name)
            for i in range(60):                                    # (a look every 30 s for half an hour)
                n.check({"problems": [text.format(i=i % 10)]})
                now[0] += 30
            self.assertEqual(len(sent), 1, name)
            self.assertEqual(sent[0][0], "HW Blackbox: a problem")
        # the numbers that say what it's about stay: two ports are two problems; a count is a measurement
        self.assertNotEqual(notify.problem_key("Port 25565 is held by 2 programs"),
                            notify.problem_key("Port 25599 is held by 2 programs"))
        self.assertEqual(notify.problem_key("Port 25565 is held by 2 programs"),
                         notify.problem_key("Port 25565 is held by 3 programs"))
        self.assertEqual(notify.problem_key("disk 1: Windows reset the drive (stornvme 129)"),
                         "disk 1: Windows reset the drive (stornvme 129)")
        # what was told before 1.2.0 (kept by the whole text) isn't told again; nor, after the agent restarts, what
        # it told before (until 1.2.0: told again a minute later, the new run not having seen it last a minute yet)
        n, now, sent = self.notifier("old")
        n.seen["problems"] = ["The sensors aren't logging (last sample 3 min ago)"]
        for i in range(5):
            n.check({"problems": ["The sensors aren't logging (last sample %d min ago)" % (5 + i)]})
            now[0] += 30
        self.assertEqual(sent, [])
        n2 = notify.Notifier(n.folder, 9070, send=lambda *a: sent.append(a), clock=lambda: now[0])
        for i in range(5):
            n2.check({"problems": ["The sensors aren't logging (last sample %d min ago)" % (10 + i)]})
            now[0] += 30
        self.assertEqual(sent, [])
        n2.check({"problems": []})                                 # (it's over; when it comes back, it's told)
        for i in range(4):
            n2.check({"problems": ["The sensors aren't logging (last sample %d min ago)" % i]})
            now[0] += 30
        self.assertEqual(len(sent), 1)

    def test_a_new_version_is_announced_once(self):
        # finding 5 / F1: the agent runs the daily check and says once that a version is out
        from unittest import mock
        from hwblackbox import agent, notify
        n, now, sent = self.notifier()
        self.assertEqual(n.check({}, offer={"version": "9.9.9"}), ["HW Blackbox 9.9.9 is out"])
        self.assertEqual(sent[0][2], "http://127.0.0.1:9070/#overview")
        now[0] += 3600
        self.assertEqual(n.check({}, offer={"version": "9.9.9"}), [])
        notify.save_setting(n.folder, "update", False)
        now[0] += 3600
        self.assertEqual(n.check({}, offer={"version": "9.9.10"}), [])
        # the agent's look: through the page's own checker (one a process), off with updates.check: false
        a = agent.Agent.__new__(agent.Agent)
        a.cfg, a.cfg_at = config.defaults(), time.time()
        from hwblackbox.dashboard import server
        c = mock.Mock()
        c.view.return_value = {"offer": {"version": "9.9.9"}}
        with mock.patch.object(server, "checker", return_value=c):
            self.assertEqual(a.update_offer(), {"version": "9.9.9"})
            self.assertEqual(c.view.call_args.args, (True,))
            a.cfg["updates"]["check"] = False
            self.assertIsNone(a.update_offer())

    def lhm(self, hardware):
        import threading
        from hwblackbox.sensors import LhmBackend
        b = LhmBackend.__new__(LhmBackend)
        b.error, b.gpu, b.names = None, False, {}
        b.lock, b.cpu_lock = threading.Lock(), threading.Lock()
        b.computer = type("C", (), {"Hardware": hardware})()
        return b

    def test_the_fast_lane_on_a_pc_without_a_board_chip(self):
        # finding 3: with no board sensor chip (a laptop) the rows had only their time; and the lane ran 4 a second,
        # each row synced to the disk, for nothing. Now: the CPU's columns, once a second.
        import psutil
        from hwblackbox import sensors
        s = sensors.Sampler.__new__(sensors.Sampler)
        s.lhm = self.lhm([FakeHw("Cpu", [("Temperature", "CPU Package", 61.0), ("Power", "Package", 9.5)])])
        s.admin, s.cpu_mark, s.ram_total_gb, s.lhm_gpu, s.last_nv, s.psutil = True, None, None, False, {}, psutil
        s.nvml = type("N", (), {"read": lambda self: {}})()
        s.cpu_lane, s.cpu_last = False, None
        s.read_cpu()
        s.cpu_lane = True
        row = s.sample_fast()
        self.assertEqual((row["v12_v"], row["cpu_temp_c"], row["cpu_power_w"]), ("", 61.0, 9.5))
        lane = sensors.Sensors(config.defaults(), Recorder(), "now")
        self.assertEqual(lane.fast_interval_for({"now": None, "portable": True}), 1.0)
        self.assertEqual(lane.fast_interval_for({"now": "Nuvoton NCT6798D"}), 0.25)
        # (and a setting of 0.001 is 0.05 at least: a thousand synced rows a second otherwise; 0 is still off)
        for given, got in ((0.001, 0.05), (0, 0.0), (10, 5.0), (0.5, 0.5)):
            with open(paths.P.config, "w") as f:
                json.dump({"sensors": {"rails_interval_s": given}}, f)
            self.assertEqual(config.load()["sensors"]["rails_interval_s"], got, given)

    def test_a_gpu_at_5_degrees_is_a_misread(self):
        from hwblackbox import sensors
        nv = sensors.NvmlBackend.__new__(sensors.NvmlBackend)
        p = type("P", (), {})()
        for name in ("nvmlDeviceGetPowerUsage", "nvmlDeviceGetUtilizationRates", "nvmlDeviceGetClockInfo",
                     "nvmlDeviceGetMemoryInfo", "nvmlDeviceGetFanSpeed", "nvmlDeviceGetEnforcedPowerLimit",
                     "nvmlDeviceGetPerformanceState"):
            setattr(p, name, staticmethod(lambda *a: (_ for _ in ()).throw(RuntimeError("n/a"))))
        p.NVML_TEMPERATURE_GPU, p.NVML_CLOCK_GRAPHICS, p.NVML_CLOCK_MEM = 0, 0, 1
        nv.p, nv.handle, nv.error, nv.name = p, object(), None, "GPU"
        for temp, kept in ((3, False), (45, True), (140, False)):
            p.nvmlDeviceGetTemperature = staticmethod(lambda h, k, t=temp: t)
            nv.handle = object()
            self.assertEqual("gpu_temp_c" in nv.read(), kept, temp)

    def test_write_failures_are_a_problem(self):
        # finding 7: a log that couldn't be written showed nowhere (or as the rails being "read less often")
        from hwblackbox import status
        from hwblackbox.journal import Journal
        from hwblackbox.sensors import Sensors
        lane = Sensors(config.defaults(), Recorder(), "now")
        lane.write_failed("the rails log", OSError(28, "No space left on device"))
        self.assertIn("No space left on device", lane.status()["write_errors"]["the rails log"][1])

        def build(write_errors, jrnl_at=None):
            class Sens:
                def status(self):
                    return {"last_sample_age_s": 2, "admin": True, "rails_ok": True, "cpu_temp_ok": True,
                            "fast_hz": 0.0, "cpu_age_s": 0.5, "write_errors": write_errors, "fast_interval_s": 0.25}

                def rails_on(self):
                    return True
            svc = type("Svc", (), {})()
            svc.cfg, svc.sensors, svc.want_sensors, svc.started, svc.test = config.defaults(), Sens(), True, 0, False
            svc.watcher = type("W", (), {"events": None, "notes": {}, "logs_mb": 1})()
            svc.agents = type("A", (), {"view": []})()
            svc.agent_down = {}
            svc.ports = type("P", (), {"listed": False, "error": None})()
            svc.disks = type("D", (), {"free_gb": lambda self: None, "problems": lambda self, cfg: []})()
            svc.drives = type("Dr", (), {"latest": None, "problems": lambda self: []})()
            svc.thread_ages, svc.STUCK = lambda: {}, {}
            svc.jrnl = type("J", (), {"error_at": jrnl_at, "last_error": "OSError: disk full"})()
            return status.build(svc)
        _s, problems, attrs = build({"the rails log": [5.0, "OSError: [Errno 28] No space left on device"]})
        self.assertEqual(problems, ["HW Blackbox couldn't write the rails log in the last minute (OSError: [Errno 28] "
                                    "No space left on device): is the drive full?"])
        self.assertNotIn("rails_note", attrs)                     # (not "read less often": it can't write)
        _s, problems, _a = build({"the rails log": [200.0, "old"]})
        self.assertEqual(problems, [])
        _s, problems, _a = build({}, jrnl_at=time.monotonic() - 10)
        self.assertEqual(problems, ["HW Blackbox couldn't write the records in the last minute (OSError: disk full): "
                                    "is the drive full?"])
        j = Journal(paths.P.logs, "events", 30)

        def broken():
            raise OSError(28, "No space left on device")
        j._roll = broken
        j.write("x")
        self.assertIsNotNone(j.error_at)
        self.assertIn("No space left", j.last_error)

    def test_a_clock_that_jumps_forward_deletes_nothing(self):
        # finding 4: each clean-up counted back from today's date: one record at a date months ahead deleted every
        # day file. Now nothing goes until a day has been written at the new date.
        from hwblackbox.util import prune
        last = dt.date(2026, 11, 20)
        for back in range(40):
            stamp = (last - dt.timedelta(days=back)).strftime("%Y%m%d")
            for name in ("flight_%s.csv" % stamp, "events_%s.jsonl" % stamp, "rails_%s.csv.gz" % stamp):
                open(os.path.join(paths.P.logs, name), "w").close()
        count = lambda prefix: len([f for f in os.listdir(paths.P.logs) if f.startswith(prefix)])   # noqa: E731
        months = dt.date(2027, 6, 21)
        open(os.path.join(paths.P.logs, "events_20270621.jsonl"), "w").close()      # (the record at the wrong date)
        self.assertEqual(prune(paths.P.logs, "events_", ".jsonl", 30, today=months), 0)
        self.assertEqual(prune(paths.P.logs, "rails_", ".csv", 7, today=last + dt.timedelta(days=8)), 0)
        self.assertEqual((count("flight_"), count("rails_"), count("events_")), (40, 40, 41))
        # a day later at the date that held (yesterday's file there now): the clean-up goes on as before (rails: the
        # 33 days before 11-14; the records: the 10 before 10-22, the one at the wrong date left for later)
        self.assertEqual(prune(paths.P.logs, "rails_", ".csv", 7, today=last + dt.timedelta(days=1)), 33)
        self.assertEqual(prune(paths.P.logs, "events_", ".jsonl", 30, today=last + dt.timedelta(days=1)), 10)

    def test_packing_is_synced_and_the_records_are_packed_after_35_days(self):
        # finding 6: the packed file wasn't synced before the .csv was removed; O4: the records are packed too, once
        # they're older than anything reads
        import gzip
        from unittest import mock
        from hwblackbox import util
        logs, today = paths.P.logs, dt.date(2026, 11, 21)
        for name in ("flight_20261118.csv", "events_20261010.jsonl", "events_20261020.jsonl"):
            with open(os.path.join(logs, name), "w") as f:
                f.write('{"ts": "2026-10-10T12:00:00", "kind": "x"}\n' if name.startswith("events") else "timestamp\n")
        order = []
        real_fsync, real_replace = os.fsync, os.replace
        with mock.patch.object(util.os, "fsync", side_effect=lambda fd: order.append("fsync") or real_fsync(fd)), \
                mock.patch.object(util.os, "replace", side_effect=lambda a, b: order.append("replace") or
                                  real_replace(a, b)):
            self.assertEqual(util.pack_logs(logs, ("flight_",), today=today), 1)
        self.assertEqual(order, ["fsync", "replace"])
        self.assertEqual(util.pack_logs(logs, ("events_",), today=today, suffix=".jsonl", older_days=35), 1)
        self.assertEqual(sorted(f for f in os.listdir(logs) if f.startswith("events_")),
                         ["events_20261010.jsonl.gz", "events_20261020.jsonl"])
        with gzip.open(os.path.join(logs, "events_20261010.jsonl.gz"), "rt") as f:
            self.assertIn('"kind": "x"', f.read())
        with util.open_log(os.path.join(logs, "events_20261010.jsonl")) as f:          # (read as before)
            self.assertIn('"kind": "x"', f.read())

    def stub_events(self, found):
        """newest_event answering from `found`: {query: (local time, data)}."""
        from unittest import mock
        from hwblackbox import events, poweroff
        return [mock.patch.object(events, "newest_event", lambda log, q: found.get(q, (None, {}))),
                mock.patch.object(poweroff, "_wevtutil", lambda q, n: "(the record)"),
                mock.patch.object(events, "hardware_records", lambda lo, hi, limit=30: [])]

    def test_a_power_off_with_the_clock_set_back(self):
        # finding 2: a flat clock battery boots with the date years back; every row was "after" the boot, and the
        # report had none of them
        import contextlib
        from hwblackbox import poweroff
        from hwblackbox.util import iso_at
        t0 = float(int(time.time()) - 120)
        with open(os.path.join(paths.P.logs, "flight_%s.csv" % dt.date.today().strftime("%Y%m%d")), "w") as f:
            f.write("timestamp,a\n" + "".join("%s,%d\n" % (iso_at(t0 + 5 * i), i) for i in range(24)))
        boot = dt.datetime(2019, 1, 1, 0, 0, 5)
        at = (boot + dt.timedelta(seconds=20))
        found = {poweroff.Q41: (at.strftime("%Y-%m-%d %H:%M:%S"), {"_t": at.timestamp()}),
                 poweroff.Q6008: (at.strftime("%Y-%m-%d %H:%M:%S"), {"_t": at.timestamp()})}
        with contextlib.ExitStack() as stack:
            for p in self.stub_events(found):
                stack.enter_context(p)
            summary = poweroff.check(boot=boot, now=boot + dt.timedelta(minutes=1))
        self.assertIn("incident_20190101_000005.txt", summary)
        with open(os.path.join(paths.P.incidents, "incident_20190101_000005.txt"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("The clock:    it read the time above at the boot", text)
        self.assertIn("Went down:    %s" % iso_at(t0 + 115, ms=True).replace("T", " "), text)
        self.assertNotIn("Gap:", text)
        self.assertIn("LAST SAMPLES BEFORE THE GAP (last 24 rows)", text)
        from hwblackbox.dashboard import server
        p = [x for x in server.power_offs() if x["report"] == "incident_20190101_000005.txt"][0]
        self.assertEqual(p["gap_s"], None)                         # (not a negative gap)
        self.assertEqual(parse_epoch(p["went_down"]), round(t0 + 115, 3))

    def test_a_blue_screens_own_record_in_the_report(self):
        # F2: Windows' BugCheck record (the stop code's parameters, the dump) and the dump files; added later when
        # Windows writes it after the report
        import contextlib
        import threading
        from unittest import mock
        from hwblackbox import poweroff
        from hwblackbox.util import iso_at
        t0 = time.time() - 300
        with open(os.path.join(paths.P.logs, "flight_%s.csv" % dt.date.today().strftime("%Y%m%d")), "w") as f:
            f.write("timestamp,a\n%s,1\n" % iso_at(t0))
        boot = dt.datetime.fromtimestamp(t0 + 60)
        at = (boot + dt.timedelta(seconds=10)).strftime("%Y-%m-%d %H:%M:%S")
        t = (boot + dt.timedelta(seconds=10)).timestamp()
        bug = (at, {"_t": t, "param1": "0x0000009f (0x0000000000000003, 0xffffc10f1a2b3c40, 0xfffff8045e8a7850, "
                                       "0xffffc10f22d1e010)", "param2": r"C:\Windows\Minidump\112126-9203-01.dmp",
                    "param3": "4b3a0c1d-2e5f-4a6b-8c7d-9e0f1a2b3c4d"})
        found = {poweroff.Q41: (at, {"_t": t, "BugcheckCode": "159"}), poweroff.Q6008: (at, {"_t": t})}
        dumps = [(r"C:\Windows\Minidump\112126-9203-01.dmp", 1.4, t)]
        name = "incident_%s.txt" % boot.strftime("%Y%m%d_%H%M%S")
        with contextlib.ExitStack() as stack:
            for p in self.stub_events(dict(found, **{poweroff.Q1001: bug})):
                stack.enter_context(p)
            stack.enter_context(mock.patch.object(poweroff, "dump_files", lambda since, folder=None: dumps))
            poweroff.check(boot=boot, now=boot + dt.timedelta(minutes=1))
        with open(os.path.join(paths.P.incidents, name), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("Why:          Windows crashed: a blue screen, stop code 0x0000009F (DRIVER_POWER_STATE_FAILURE", text)
        self.assertIn("The bugcheck: 0x0000009f (0x0000000000000003,", text)
        self.assertIn(r"Dump file:    C:\Windows\Minidump\112126-9203-01.dmp  1.4 MB", text)
        self.assertIsNone(poweroff.LATER)
        # the record not written yet when the report was: it's added at the end once it is
        os.remove(os.path.join(paths.P.incidents, name))
        with contextlib.ExitStack() as stack:
            for p in self.stub_events(found):
                stack.enter_context(p)
            stack.enter_context(mock.patch.object(poweroff, "dump_files", lambda since, folder=None: []))
            poweroff.check(boot=boot, now=boot + dt.timedelta(minutes=1))
        self.assertEqual(poweroff.LATER["name"], name)
        with contextlib.ExitStack() as stack:
            for p in self.stub_events(dict(found, **{poweroff.Q1001: bug})):
                stack.enter_context(p)
            stack.enter_context(mock.patch.object(poweroff, "dump_files", lambda since, folder=None: dumps))
            poweroff.bugcheck_later(threading.Event(), waits=(0,))
        with open(os.path.join(paths.P.incidents, name), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("once Windows had written its record)\nBLUE SCREEN", text)
        self.assertIn("Report id:    4b3a0c1d", text)
        # the dump files: Windows' own folder's, by their time
        win = os.path.join(self.dir, "Windows")
        os.makedirs(os.path.join(win, "Minidump"))
        for n in ("old.dmp", "new.dmp", "notes.txt"):
            open(os.path.join(win, "Minidump", n), "wb").close()
        os.utime(os.path.join(win, "Minidump", "old.dmp"), (t0 - 86400, t0 - 86400))
        self.assertEqual([os.path.basename(d[0]) for d in poweroff.dump_files(t0 - 600, folder=win)], ["new.dmp"])

    def test_event_times_keep_their_offset(self):
        # (finding 9: a record's local time without its offset was read as the first of the hour that repeats)
        from unittest import mock
        from hwblackbox import events, poweroff
        exact = 1793518200.0                         # (2026-11-01 01:30 the second time, in New York)
        with mock.patch.object(events, "newest_event", lambda log, q: ("2026-11-01 01:30:00", {"_t": exact})):
            self.assertEqual(poweroff._event_time(poweroff.Q41).timestamp(), exact)

    def test_new_windows_records_in_words(self):
        from hwblackbox import events
        from hwblackbox.dashboard import server
        throttle = {"kind": "winevent", "source": "Microsoft-Windows-Kernel-Processor-Power", "id": 37,
                    "inserts": ["0", "3", "71"], "message": "The speed of processor 3 in group 0 is being limited by "
                    "system firmware. The processor has been in this reduced performance state for 71 seconds since "
                    "the last report."}
        e = server.describe(throttle, 0)
        self.assertEqual((e["group"], e["level"]), ("hardware", "warn"))
        self.assertIn("71 s since the last report", e["text"])
        self.assertEqual(events.throttled_seconds(throttle), 71)
        bug = {"kind": "winevent", "source": "BugCheck", "id": 1001, "inserts": ["0x0000009f (0x3, 0x4, 0x5, 0x6)"]}
        e = server.describe(bug, 0)
        self.assertEqual((e["group"], e["level"], e["text"]), ("power", "bad", "Windows restarted after a blue "
                                                               "screen: 0x0000009f (0x3, 0x4, 0x5, 0x6)"))
        wer = {"kind": "winevent", "source": "Windows Error Reporting", "id": 1001, "inserts": ["1", "2", "APPCRASH"]}
        self.assertEqual(server.describe(wer, 0)["group"], "windows")                 # (an app's report: not power)
        woke = {"kind": "winevent", "source": "Microsoft-Windows-Power-Troubleshooter", "id": 1,
                "inserts": ["\u200e2026-11-20T03:12:00.5000000Z", "2026-11-20T11:20:30.0Z"] + ["0"] * 12 +
                ["Device -USB Composite Device"]}
        self.assertEqual(events.sleep_span(woke), (dt.datetime(2026, 11, 20, 3, 12, tzinfo=dt.timezone.utc).timestamp(),
                                                   dt.datetime(2026, 11, 20, 11, 20, 30,
                                                               tzinfo=dt.timezone.utc).timestamp()))
        e = server.describe(woke, 0)
        self.assertEqual((e["group"], e["text"]), ("power", "Back from sleep after 8 h 8 min (woken by Device -USB "
                                                            "Composite Device)"))
        ms = server.describe({"kind": "winevent", "source": "Microsoft-Windows-Kernel-Power", "id": 506}, 0)
        self.assertEqual((ms["group"], ms["text"]), ("power", "Modern Standby: asleep (the screen off, still connected)"))
        self.assertIn(("Microsoft-Windows-Kernel-Processor-Power"), events.EVENT_SOURCES["System"])

    def test_diagnose_the_firmware_and_the_battery_asleep(self):
        # F3 and F4
        from hwblackbox import diagnose
        now = time.time()
        rec = lambda t, **k: dict({"kind": "winevent", "t": t}, **k)                 # noqa: E731
        thr = rec(now - 3600, source="Microsoft-Windows-Kernel-Processor-Power", id=37, skipped_before=11,
                  message="... reduced performance state for 30 seconds since the last report.")
        f = diagnose.check_throttle(diagnose.Inputs({"now": now, "records": [thr]}))
        self.assertEqual((f["level"], f["summary"]), ("info", "The firmware held the CPU's speed down 12 times"))
        self.assertIn("Held down for 1 min in all", f["seen"][1])
        hot = {"now": now, "records": [thr], "flight_t": [now - 600, now - 595], "flight": {"cpu_temp_c": [93, 94]}}
        self.assertEqual(diagnose.check_throttle(diagnose.Inputs(hot))["level"], "warn")
        self.assertEqual(diagnose.check_throttle(diagnose.Inputs({"now": now}))["level"], "ok")
        # the sleeps: Power-Troubleshooter's span, Modern Standby's 506 to 507, the service's own; one sleep once
        night = float(int(now - 20 * 3600))                      # (whole seconds: the records' times are)
        utc = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0Z")  # noqa: E731
        recs = [rec(night + 8 * 3600, source="Microsoft-Windows-Power-Troubleshooter", id=1,
                    inserts=[utc(night), utc(night + 8 * 3600)]),
                {"kind": "power", "t": night + 60, "event": "going to sleep"},
                {"kind": "power", "t": night + 8 * 3600, "event": "woke up"},
                rec(now - 3 * 3600, source="Microsoft-Windows-Kernel-Power", id=506),
                rec(now - 2 * 3600, source="Microsoft-Windows-Kernel-Power", id=507)]
        spans = diagnose.sleep_spans(recs)
        self.assertEqual([round(b - a) for a, b in spans], [8 * 3600, 3600])
        x = diagnose.Inputs({"now": now, "sleep_battery": [
            (night, night + 8 * 3600, (night - 5, 90.0, 0), (night + 8 * 3600 + 5, 60.0, 0)),
            (now - 3 * 3600, now - 2 * 3600, (0, 50.0, 1), (0, 52.0, 1))]})          # (plugged in: passed over)
        f = diagnose.check_sleep(x)
        self.assertEqual((f["level"], f["summary"]), ("warn", "The most it lost: 30 % in 8 h asleep (3.8 % an hour)"))
        self.assertEqual(len(f["seen"]), 1)
        x = diagnose.Inputs({"now": now, "sleep_battery": [(night, night + 8 * 3600, (0, 90.0, 0), (0, 86.0, 0))]})
        self.assertEqual(diagnose.check_sleep(x)["level"], "ok")
        self.assertIsNone(diagnose.check_sleep(diagnose.Inputs({"now": now})))      # (no laptop sleep: nothing said)

    def test_durations_come_from_the_rows_times(self):
        # finding 9: Diagnose counted every row as 5 s, wrong with sensors.interval_s set otherwise
        from hwblackbox import diagnose
        now = time.time()
        ts = [now - 3600 + 60 * i for i in range(40)]                             # (a row a minute)
        x = diagnose.Inputs({"now": now, "flight_t": ts, "flight": {"cpu_temp_c": [88.0] * 31 + [50.0] * 9}})
        self.assertEqual(x.seconds(x.series("cpu_temp_c"), lambda v: v >= 85), 31 * 60)
        f = diagnose.check_temperature(x, "cpu_temp_c", "CPU", 85, 95, 3, [])
        self.assertEqual(f["level"], "warn")                                        # (31 minutes: 155 s before)

    def test_the_state_files_are_written_less_often(self):
        # O1: sensors.json every sample only while a page looks (else every 30 s); ports.json when it changes
        from unittest import mock
        from hwblackbox import ports, sensors
        from hwblackbox.agents import Agents
        lane = sensors.Sensors(config.defaults(), Recorder(), "now")
        self.assertTrue(lane.json_due())                                            # (nobody says: every sample)
        looking = [False]
        lane.watched = lambda: looking[0]
        lane.json_at = time.monotonic()
        self.assertFalse(lane.json_due())
        looking[0] = True
        self.assertTrue(lane.json_due())
        looking[0] = False
        lane.json_at = time.monotonic() - sensors.JSON_IDLE - 1
        self.assertTrue(lane.json_due())
        a = Agents(Recorder(), restart=False)
        a.heartbeats, a.last_beat = {1: {"page_s": 4.0}}, {1: time.time() - 20}
        self.assertTrue(a.page_open())
        a.heartbeats = {1: {"page_s": 300.0}}
        self.assertFalse(a.page_open())
        a.heartbeats = {1: {"page_s": None}}
        self.assertFalse(a.page_open())
        w = ports.PortWatch(Recorder(), paths.P.ports)
        table = {("0.0.0.0", 8765): 4242}
        with mock.patch.object(ports, "describe_pid", return_value=("node.exe", "server.js")), \
                mock.patch.object(ports, "write_json") as wrote:
            for _ in range(6):
                w.scan(config.defaults(), lambda *a: None, current=dict(table))
            n = wrote.call_count
            w.scan(config.defaults(), lambda *a: None, current={})
            w.scan(config.defaults(), lambda *a: None, current={})
        self.assertLessEqual(n, 2)                                                  # (the port opening: 1 or 2)
        self.assertEqual(wrote.call_count, n + 1)                                   # (closing: once)
        self.assertAlmostEqual(w.checked, time.time(), delta=5)

    def test_the_agent_gives_back_what_it_kept(self):
        # O5: the programs' and drives' parsed rows and the answers go after 10 idle minutes, as the chart cache did
        from hwblackbox.dashboard import server
        server._prog_files["x"], server._disk_files["y"], server._cache["diagnose"] = (1, [1]), (1, [1]), (0, {})
        server.drop_caches()
        self.assertEqual((server._prog_files, server._disk_files, server._cache), ({}, {}, {}))

    def test_crash_log_is_trimmed(self):
        from hwblackbox.service import trim_crash_log
        p = os.path.join(self.dir, "crash.log")
        with open(p, "wb") as f:
            f.write(b"".join(b"--- line %07d ---\n" % i for i in range(120000)))          # (about 2.4 MB)
        trim_crash_log(p, limit=1 << 20, keep=64 << 10)
        with open(p, "rb") as f:
            data = f.read()
        self.assertLess(len(data), 70 << 10)
        self.assertTrue(data.startswith(b"(older lines cut at "))
        self.assertTrue(data.endswith(b"--- line 0119999 ---\n"))
        self.assertIn(b"\n--- line ", data[:200])                                    # (from a line's start)
        before = len(data)
        trim_crash_log(p, limit=1 << 20)
        self.assertEqual(os.path.getsize(p), before)

    def test_events_around_a_moment_and_the_programs_then(self):
        # F6: a chart's point opens the Events tab at that time, with the busiest programs of that minute
        from hwblackbox import programs
        from hwblackbox.dashboard import server
        from hwblackbox.util import iso_at
        t = time.time() - 3 * 3600
        with open(os.path.join(paths.P.logs, "events_%s.jsonl" % dt.date.fromtimestamp(t).strftime("%Y%m%d")),
                  "w", encoding="utf-8") as f:
            for dt_s, what in ((-4000, "too early"), (-600, "before"), (900, "after"), (4000, "too late")):
                f.write(json.dumps({"ts": iso_at(t + dt_s), "kind": "power", "event": what}) + "\n")
        got = server.api_events({"start": str(t - 1800), "end": str(t + 1800)})
        self.assertEqual([e["text"] for e in got["events"]], ["The PC is before", "The PC is after"])
        self.assertEqual((got["start"], round(got["end"])), (t - 1800, round(t + 1800)))
        for bad in ({"start": "x", "end": "1"}, {"start": "nan", "end": "nan"}, {"start": "5", "end": "1"}):
            with self.assertRaises(KeyError, msg=bad):
                server.api_events(bad)
        far = server.api_events({"start": "0", "end": str(t)})                     # (6 hours at most)
        self.assertEqual(far["start"], t - server.AROUND_MAX)
        with open(programs.path_for(dt.date.fromtimestamp(t)), "w", encoding="utf-8") as f:
            f.write(",".join(programs.COLUMNS) + "\n")
            for prog, cpu, mem, pid in (("(all)", 300.0, 9000.0, ""), ("python.exe", 240.0, 6000.0, 500),
                                        ("chrome.exe", 30.0, 2500.0, 600), ("idle.exe", 0.0, 10.0, 700)):
                f.write("%s,60,%s,%s,%s,,,1,%s,%s,%s\n" % (iso_at(t + 20), prog, cpu, mem, pid,
                                                           pid if prog == "python.exe" else "",
                                                           "app.py" if prog == "python.exe" else ""))
        server._prog_files.clear()
        at = server.api_programs_at({"t": str(t)})
        self.assertEqual([c["name"] for c in at["cpu"]], ["python.exe", "chrome.exe"])
        self.assertEqual(at["cpu"][0]["cores"], 4.0)
        self.assertEqual((at["mem"][0]["name"], at["mem"][0]["cmd"], at["mem"][0]["pid"]), ("python.exe", "app.py", 500))
        self.assertEqual(server.api_programs_at({"t": str(t - 86400)}), {"t": None})
        with self.assertRaises(KeyError):
            server.api_programs_at({"t": "soon"})

    def test_a_report_saved_as_a_zip(self):
        # F5: one file to hand over: the report, the logs of its day(s) and the status
        import io
        import urllib.request
        import zipfile
        from hwblackbox import winapi
        from hwblackbox.dashboard import server
        name = "incident_20261120_101500.txt"
        with open(os.path.join(paths.P.incidents, name), "w", encoding="utf-8") as f:
            f.write("HW Blackbox: power-off report\nWent down:    2026-11-19 23:58:10.250-05:00\n")
        for log in ("flight_20261120.csv", "flight_20261119.csv", "rails_20261119.csv", "events_20261120.jsonl",
                    "flight_20261118.csv"):
            with open(os.path.join(paths.P.logs, log), "w") as f:
                f.write("timestamp\n")
        with open(paths.P.status, "w") as f:
            f.write('{"state": "ok"}')
        body, filename = server.incident_zip({"name": name})
        self.assertEqual(filename, "HWBlackbox-incident_20261120_101500.zip")
        z = zipfile.ZipFile(io.BytesIO(body))
        self.assertEqual(sorted(z.namelist()), ["README.txt", name, "logs/events_20261120.jsonl",
                                                "logs/flight_20261119.csv", "logs/flight_20261120.csv",
                                                "logs/rails_20261119.csv", "status.json"])
        for bad in ("..\\config.json", "incident_x.txt", ""):
            with self.assertRaises(KeyError):
                server.incident_zip({"name": bad})
        # through the page's server: a download, with its name
        os.makedirs(paths.P.session_dir(winapi.token_sid()), exist_ok=True)
        port = free_port()
        httpd = server.start(port)
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/api/incident.zip?name=%s" % (port, name), timeout=10) as r:
                self.assertEqual(r.headers["Content-Type"], "application/zip")
                self.assertIn('filename="HWBlackbox-incident_20261120_101500.zip"', r.headers["Content-Disposition"])
                self.assertEqual(r.read()[:2], b"PK")
        finally:
            httpd.shutdown()

    def test_the_page(self):
        # the page has no test of its own: what 1.2.0 changed in it, read from the file
        from hwblackbox.dashboard import server
        with open(server.PAGE, encoding="utf-8") as f:
            page = f.read()
        self.assertRegex(page, r"\.seg \{[^}]*flex-wrap: wrap")                     # (the Events filters wrap)
        self.assertIn("diagLook(); });", page)                                       # (Diagnose asked at load)
        self.assertNotIn("from the rails log, 4 a second", page)
        self.assertIn('location.hash = "#events:at:"', page)                          # (a chart's point)
        self.assertIn("/api/events?start=", page)
        self.assertIn("/api/programs_at?t=", page)
        self.assertIn("/api/incident.zip?name=", page)


class FakeUps:
    """A UPS's reports for ups.UpsWatch without USB: its fields as ups.Field, their values (already in their units,
    as Device.parse gives them) set by the test; gone: it stops answering."""

    def __init__(self):
        from hwblackbox import ups
        F, V, W = ups.Field, 0x00F0D121, 0x0000D121
        self.fields = [F(11, 0x85, 0xD0, "ACPresent", "summary", 1, button=True),
                       F(11, 0x85, 0x45, "Discharging", "summary", 1, button=True),
                       F(11, 0x85, 0x44, "Charging", "summary", 1, button=True),
                       F(11, 0x85, 0x46, "FullyCharged", "summary", 1, button=True),
                       F(11, 0x85, 0x42, "BelowRemainingCapacityLimit", "summary", 1, button=True),
                       F(8, 0x85, 0x66, "RemainingCapacity", "summary", 1, 8),
                       F(8, 0x85, 0x68, "RunTimeToEmpty", "summary", 1, 16, units=0x1001),
                       F(10, 0x84, 0x30, "Voltage", "summary", 1, 16, units=V, exp=6),
                       F(15, 0x84, 0x30, "Voltage", "input", 2, 16, units=V, exp=7),
                       F(18, 0x84, 0x30, "Voltage", "output", 3, 16, units=V, exp=7),
                       F(19, 0x84, 0x35, "PercentLoad", "output", 3, 8),
                       F(25, 0x84, 0x34, "ActivePower", "output", 3, 16, units=W, exp=7),
                       F(23, 0x84, 0x6E, "Boost", "output", 3, button=True),
                       F(23, 0x84, 0x65, "Overload", "output", 3, button=True),
                       F(20, 0x84, 0x58, "Test", "output", 3, 8),
                       F(24, 0x84, 0x44, "ConfigActivePower", "output", 3, 16, units=W, exp=7)]
        self.v = {"ACPresent": True, "Discharging": False, "Charging": False, "FullyCharged": True,
                  "BelowRemainingCapacityLimit": False, "RemainingCapacity": 100, "RunTimeToEmpty": 1800,
                  ("summary", "Voltage"): 26.4, ("input", "Voltage"): 120.0, ("output", "Voltage"): 120.0,
                  "PercentLoad": 20, "ActivePower": 200, "Boost": False, "Overload": False, "Test": 6,
                  "ConfigActivePower": 1000}
        self.info = {"maker": "Example", "model": "Model 1500", "serial": "X1"}
        self.path = None                       # (no listener thread)
        self.gone = False
        self.asked = []

    def report_ids(self, rtype, names=None):
        return sorted({f.rid for f in self.fields if names is None or f.name in names})

    def read(self, rids):
        from hwblackbox import ups
        if self.gone:
            raise ups.Gone("the UPS stopped answering (1167)")
        self.asked.append(list(rids))
        return [(f, self.v[(f.place, f.name)] if (f.place, f.name) in self.v else self.v[f.name])
                for f in self.fields if f.rid in rids]

    def close(self):
        pass


class NewIn130Test(TempData):
    """1.3.0: a UPS on USB, read (never written) and in the logs, records, reports, page, notifications and Home
    Assistant; and the installer's wait for an antivirus."""

    def watch(self):
        import threading
        from hwblackbox import ups
        dev, rec, now = FakeUps(), Recorder(), [1764340000.0]
        w = ups.UpsWatch(rec, 30, finder=lambda: dev, clock=lambda: now[0], portable=False)
        self.addCleanup(w.logger.close)
        w._connect(threading.Event())
        return w, dev, rec, now

    def test_units_and_meanings(self):
        from hwblackbox import ups
        V, W = 0x00F0D121, 0x0000D121
        self.assertAlmostEqual(ups.scale(119, V, 7), 119.0)           # (volts in the class's cgs units)
        self.assertAlmostEqual(ups.scale(260, V, 6), 26.0)            # (a tenth of a volt)
        self.assertAlmostEqual(ups.scale(209, W, 7), 209.0)
        self.assertAlmostEqual(ups.scale(2275, 0x1001, 0), 2275.0)    # (seconds)
        self.assertAlmostEqual(ups.scale(1234, 0x1001, 0xE), 12.34)   # (an exponent of -2: the nibble 0xE)
        self.assertAlmostEqual(ups.scale(300, 0x00010001, 0), 26.85)  # (kelvin, as °C)
        dev = FakeUps()
        r = ups.interpret(dev.read(dev.report_ids(2)))
        self.assertEqual((r["input_v"], r["output_v"], r["battery_v"], r["load_pct"], r["load_w"], r["charge_pct"],
                          r["runtime_min"], r["test"], r["nominal_w"], r["on_battery"]),
                         (120.0, 120.0, 26.4, 20, 200, 100, 30.0, "none run", 1000, False))
        self.assertEqual(ups.flag_words(r), ["fully charged"])
        self.assertEqual(ups.flag_words({"flags": ["boost", "overload"]}), ["overload", "boost"])
        dev.v.update(ACPresent=False)                                 # (no wall power: on battery, whatever else)
        self.assertTrue(ups.interpret(dev.read([11]))["on_battery"])
        dev.v.update(ACPresent=True, Discharging=True)
        self.assertTrue(ups.interpret(dev.read([11]))["on_battery"])
        self.assertNotIn("on_battery", ups.interpret(dev.read([15])))    # (a report without the status says nothing)
        # some CyberPower UPSs give the battery's voltage half again too high (Network UPS Tools' cps-hid)
        dev.v[("summary", "Voltage")] = 39.6
        dev.fields.append(ups.Field(9, 0x84, 0x40, "ConfigVoltage", "summary", 1, 16, units=V, exp=6))
        dev.v["ConfigVoltage"] = 24.0
        self.assertEqual(ups.interpret(dev.read([10, 9]))["battery_v"], 26.4)
        self.assertEqual(ups.describe_state(ups.interpret(dev.read(dev.report_ids(2)))),
                         "on battery, 120 V in, 120 V out, 20 % load (200 W), battery 100 %, about 30 min")

    def test_switches_flags_and_rows(self):
        from hwblackbox import ups
        from hwblackbox.sensors import CsvLogger
        w, dev, rec, now = self.watch()
        self.assertEqual(rec.recs[0]["event"], "connected")
        self.assertEqual((rec.recs[0]["model"], rec.recs[0]["test"]), ("Model 1500", "none run"))
        self.assertEqual(w.state_word(), "on wall power")
        for _ in range(6):                                            # (15 s on wall power: a row every 5 s)
            w.poll()
            now[0] += ups.POLL_S
        # (what the UPS sent by itself just now isn't asked for again)
        w.pushed[11] = now[0]
        w.poll()
        self.assertNotIn(11, dev.asked[-1])
        w.pushed.clear()
        now[0] += ups.POLL_S
        dev.v.update(ACPresent=False, Discharging=True, Charging=False, FullyCharged=False)
        dev.v[("input", "Voltage")] = 0.0
        w.poll()
        on = rec.recs[-1]
        self.assertEqual((on["event"], on["input_v_before"], on["input_v"]), ("on battery", 120.0, 0.0))
        self.assertTrue(on["before"] and all(len(b) == 4 for b in on["before"]))
        self.assertEqual(w.notice["title"], "The UPS is on battery")
        self.assertIn("The wall power went at", w.notice["body"])
        self.assertIn("Battery 100 %, about 30 min left", w.notice["body"])
        self.assertEqual(w.state_word(), "on battery")
        self.assertTrue(w.changed.is_set())
        for _ in range(4):                                            # (on battery: a row every poll)
            now[0] += ups.BUSY_POLL_S
            w.poll()
        dev.v.update(BelowRemainingCapacityLimit=True, RemainingCapacity=9, RunTimeToEmpty=120)
        now[0] += ups.BUSY_POLL_S
        w.poll()
        self.assertEqual(rec.recs[-1]["event"], "low battery")
        self.assertEqual(w.notice["title"], "The UPS's battery is low")
        self.assertTrue(w.notice["body"].startswith("Battery 9 %, about 2 min left. Save your work"))
        dev.v.update(ACPresent=True, Discharging=False, Charging=True, BelowRemainingCapacityLimit=False)
        dev.v[("input", "Voltage")] = 118.0
        now[0] += ups.BUSY_POLL_S
        w.poll()
        events = [r["event"] for r in rec.recs]
        self.assertEqual(events[-2:], ["back on wall power", "low battery over"])
        self.assertEqual(rec.recs[-2]["on_battery_s"], 6.0)
        self.assertEqual(w.notice["title"], "The wall power is back")
        self.assertIn("ran on battery for 6.0 s, down to 9 %", w.notice["body"])
        # the AVR and the self-test: records; charging coming and going: none
        dev.v.update(Boost=True, Charging=False)
        now[0] += 1
        w.poll()
        dev.v.update(Boost=False, Charging=True, Test=1)
        w.settings_at = 0.0
        now[0] += 1
        w.poll()
        events = [r["event"] for r in rec.recs]
        self.assertEqual(events[-3:], ["boost", "boost over", "self-test"])
        self.assertEqual(rec.recs[-1]["result"], "passed")
        self.assertNotIn("charging", events)
        # the log: a row every 5 s on wall power, every poll on battery and for a minute after a change
        rows = []
        for name in sorted(os.listdir(paths.P.logs)):
            if name.startswith("ups_"):
                with open(os.path.join(paths.P.logs, name), encoding="utf-8") as f:
                    rows += f.read().splitlines()
        self.assertEqual(rows[0].split(","), ups.COLUMNS)
        times = [parse_epoch(r.split(",")[0]) for r in rows[1:]]
        # (polls every 2.5 s: rows at 0, 5, 10 and 15 s; at 17.5 s it switched, and every poll is a row from then)
        self.assertEqual([round(b - a, 1) for a, b in zip(times, times[1:])][:4], [5.0, 5.0, 5.0, 2.5])
        self.assertTrue(all(b - a <= 1.0 for a, b in zip(times[4:], times[5:])))
        on_rows = [r for r in rows[1:] if r.split(",")[1] == "1"]
        self.assertGreaterEqual(len(on_rows), 5)
        self.assertEqual(CsvLogger.header_of(os.path.join(paths.P.logs, name)), ups.COLUMNS)

    def test_a_ups_that_stops_answering(self):
        from hwblackbox import ups
        w, dev, rec, now = self.watch()
        dev.gone = True
        with self.assertRaises(ups.Gone):
            w.poll()
        w._lost("the UPS stopped answering (1167)")
        w._lost("again")                                              # (recorded once)
        self.assertEqual([r["event"] for r in rec.recs], ["connected", "not answering"])
        self.assertEqual((w.state_word(), w.problems(), w.view()["answering"]), ("not answering", [], False))
        now[0] += 30
        dev.gone = False
        import threading
        w._connect(threading.Event())
        self.assertEqual((rec.recs[-1]["event"], rec.recs[-1]["after_s"]), ("connected", 30.0))
        self.assertEqual(w.state_word(), "on wall power")
        # what needs a person
        dev.v.update(Overload=True, Test=3)
        w.settings_at = 0.0
        w.poll()
        self.assertEqual(w.problems(), ["The UPS is overloaded (20 % load): move something off its battery outlets",
                                        "The UPS's last self-test failed: its battery needs replacing"])

    def test_status_and_home_assistant(self):
        from unittest import mock
        from hwblackbox import homeassistant, status
        w, dev, rec, now = self.watch()
        w.poll()
        svc = type("Svc", (), {})()
        svc.cfg = config.defaults()
        svc.cfg["home_assistant"]["ups_entities"] = "sensor.desk_pc_ups"
        svc.ups = w
        states = dict(status.ha_ups_states(svc))
        self.assertEqual(sorted(states), ["sensor.desk_pc_ups_%s" % e for e in (
            "battery", "battery_voltage", "input_voltage", "load", "load_percent", "output_voltage", "runtime",
            "status")])
        v = states["sensor.desk_pc_ups_input_voltage"]
        self.assertEqual((v["state"], v["attributes"]["unit_of_measurement"], v["attributes"]["device_class"],
                          v["attributes"]["state_class"]), (120.0, "V", "voltage", "measurement"))
        self.assertEqual((states["sensor.desk_pc_ups_load"]["state"],
                          states["sensor.desk_pc_ups_load"]["attributes"]["device_class"]), (200, "power"))
        self.assertEqual(states["sensor.desk_pc_ups_status"]["state"], "on wall power")
        self.assertEqual(states["sensor.desk_pc_ups_status"]["attributes"]["model"], "Example Model 1500")
        w._lost("unplugged")                                          # (not answering: the numbers are unavailable)
        states = dict(status.ha_ups_states(svc))
        self.assertEqual(states["sensor.desk_pc_ups_input_voltage"]["state"], "unavailable")
        self.assertEqual(states["sensor.desk_pc_ups_status"]["state"], "not answering")
        svc.cfg["ups"]["home_assistant"] = False
        self.assertEqual(status.ha_ups_states(svc), [])
        svc.ups = None
        svc.cfg["ups"]["home_assistant"] = True
        self.assertEqual(status.ha_ups_states(svc), [])
        self.assertIn("ups", status.HA_KEYS)
        # the status first, then each of the UPS's sensors; the status's result is what the page shows
        posted = []
        with mock.patch.object(homeassistant.HaReporter, "_post", side_effect=lambda s, p: posted.append(
                (s["entity"], p)) or {"ok": True, "at": "now", "error": None}):
            ha = homeassistant.HaReporter()
            ha.submit({"entity": "sensor.desk_pc", "env_file": "x"}, {"state": "ok"},
                      [("sensor.desk_pc_ups_input_voltage", {"state": 120})])
            for _ in range(50):
                if ha.result.get("ok"):
                    break
                time.sleep(0.05)
        self.assertEqual([e for e, _ in posted], ["sensor.desk_pc", "sensor.desk_pc_ups_input_voltage"])
        # the settings: a name that isn't a sensor's is said, and the default kept
        with open(paths.P.config, "w", encoding="utf-8") as f:
            json.dump({"home_assistant": {"ups_entities": "light.desk"}}, f)
        cfg = config.load()
        self.assertTrue(cfg["home_assistant"]["ups_entities"].startswith("sensor."))
        self.assertIn("home_assistant.ups_entities", cfg["error"])
        self.assertEqual(config.defaults()["ups"], {"enabled": True, "keep_days": 183, "home_assistant": True,
                                                    "lost_problem_min": 10})

    def test_status_build_has_the_ups(self):
        from hwblackbox import status
        w, dev, rec, now = self.watch()
        dev.v.update(Overload=True)
        w.poll()

        class Sens:
            def status(self):
                return {"last_sample_age_s": 2, "admin": True, "rails_ok": True, "cpu_temp_ok": True, "fast_hz": 4.0,
                        "cpu_age_s": 0.5, "write_errors": {}, "fast_interval_s": 0.25}

            def rails_on(self):
                return True
        svc = type("Svc", (), {})()
        svc.cfg, svc.sensors, svc.want_sensors, svc.started, svc.test = config.defaults(), Sens(), True, 0, False
        svc.watcher = type("W", (), {"events": None, "notes": {}, "logs_mb": 1})()
        svc.agents = type("A", (), {"view": []})()
        svc.agent_down = {}
        svc.ports = type("P", (), {"listed": False, "error": None})()
        svc.disks = type("D", (), {"free_gb": lambda self: None, "problems": lambda self, cfg: []})()
        svc.drives = type("Dr", (), {"latest": None, "problems": lambda self: []})()
        svc.thread_ages, svc.STUCK = lambda: {}, {}
        svc.ups = w
        state, problems, attrs = status.build(svc)
        self.assertEqual(attrs["ups"], "on wall power")
        self.assertIn("The UPS is overloaded (20 % load): move something off its battery outlets", problems)
        self.assertTrue(attrs["ups_last_event"].endswith("overload"))

    def test_notifications(self):
        from hwblackbox import notify
        folder = os.path.join(self.dir, "sessions", "n")
        os.makedirs(folder)
        now, sent = [1000.0], []
        n = notify.Notifier(folder, 9070, send=lambda *a: sent.append(a), clock=lambda: now[0])
        n.check({"problems": []})
        self.assertIn("ups", notify.KINDS)

        def st(i, title):
            return {"problems": [], "ups": {"notice": {"n": i, "at": "2026-11-28T11:00:0%d-05:00" % i,
                                                       "title": title, "body": "b%d" % i}}}
        self.assertEqual(n.check(st(1, "The UPS is on battery")), ["The UPS is on battery"])
        self.assertEqual(sent[-1][1], "b1")
        now[0] += 30
        self.assertEqual(n.check(st(1, "The UPS is on battery")), [])          # (the same: once)
        now[0] += 31                                                            # (a minute apart, not 10)
        self.assertEqual(n.check(st(2, "The wall power is back")), ["The wall power is back"])
        notify.save_setting(folder, "ups", False)
        now[0] += 120
        self.assertEqual(n.check(st(3, "The UPS is on battery")), [])

    def write_ups(self, rows, records=()):
        from hwblackbox import ups
        from hwblackbox.util import iso_at
        day = time.strftime("%Y%m%d", time.localtime(rows[0][0]))
        with open(os.path.join(paths.P.logs, "ups_%s.csv" % day), "w", encoding="utf-8") as f:
            f.write(",".join(ups.COLUMNS) + "\n")
            for t, on, vin in rows:
                f.write("%s,%d,%s,%s,20,200,100,30.0,26.4,\n" % (iso_at(t, ms=True), on, vin, vin))
        with open(os.path.join(paths.P.logs, "events_%s.jsonl" % day), "w", encoding="utf-8") as f:
            for t, rec in records:
                f.write(json.dumps(dict({"ts": iso_at(t, ms=True), "kind": "ups"}, **rec)) + "\n")

    def test_the_power_off_reports_verdict(self):
        from hwblackbox import ups
        base = time.time() - 600
        last = base + 60.2
        self.write_ups([(base + i, 0, 120.0) for i in range(0, 60, 5)] + [(base + 59.5, 0, 119.0)])
        full = lambda: ({"maker": "Example", "model": "M"}, {"charge_pct": 100, "on_battery": False,   # noqa: E731
                                                              "flags": {"fully charged": True, "charging": False}})
        line, section = ups.report(base + 70, last, base + 70, reader=full, waits=())
        self.assertTrue(line.startswith("on wall power at its last reading"))
        self.assertIn("(0.7 s before the gap): 119.0 V in, 119.0 V out, 20 % load", line)
        self.assertIn("after the boot its battery read 100 %, fully charged: it didn't run on battery, so the power "
                      "was lost inside the PC", line)
        self.assertIn("UPS BEFORE THE GAP (Example M)", section)
        self.assertIn("AFTER THE BOOT", section)
        charging = lambda: (None, {"charge_pct": 98, "flags": {"charging": True}})              # noqa: E731
        line, _ = ups.report(base + 70, last, base + 70, reader=charging, waits=())
        self.assertIn("after the boot its battery read 98 %, charging: it most likely ran on battery", line)
        none = lambda: (None, None)                                                             # noqa: E731
        line, _ = ups.report(base + 70, last, base + 70, reader=none, waits=())
        self.assertTrue(line.startswith("on wall power at its last reading") and "after the boot" not in line)
        # it switched to battery before the gap
        self.write_ups([(base + i, 0, 120.0) for i in range(0, 60, 5)] + [(base + 59.8, 1, 0.0)],
                       [(base + 59.7, {"event": "on battery", "input_v_before": 96.0})])
        line, _ = ups.report(base + 70, last, base + 70, reader=full, waits=())
        self.assertRegex(line, r"^on battery from \d\d:\d\d:\d\d\.\d{3} \(0\.5 s before the gap; 96 V in just before\)"
                               r": the wall power went and the UPS couldn't keep the PC on")
        # no UPS log, or one from long before: nothing said
        shutil.rmtree(paths.P.logs)
        os.makedirs(paths.P.logs)
        self.assertEqual(ups.report(base + 70, last, base + 70, reader=full, waits=()), ("", ""))
        self.write_ups([(base - 7200, 0, 120.0)])
        self.assertEqual(ups.report(base + 70, last, base + 70, reader=full, waits=()), ("", ""))

    def test_the_page_and_diagnose(self):
        from hwblackbox import diagnose
        from hwblackbox.dashboard import server
        self.assertIn("ups", server.EVENT_KINDS)
        self.assertIn(("ups_", ".csv"), server.ZIP_LOGS)
        line = lambda rec: server.describe(dict({"kind": "ups"}, **rec), 0)            # noqa: E731
        d = line({"event": "on battery", "input_v_before": 96.0, "charge_pct": 99, "runtime_min": 31.5})
        self.assertEqual((d["text"], d["level"], d["group"]),
                         ("The UPS switched to battery: the wall power went (96 V in just before); battery 99 %, "
                          "about 31 min", "bad", "power"))
        self.assertEqual(line({"event": "back on wall power", "on_battery_s": 12.5})["text"],
                         "The wall power is back: the UPS ran on battery for 12 s")
        self.assertEqual(line({"event": "boost", "input_v": 101.0})["text"],
                         "The UPS is raising the voltage (AVR boost): the wall power is low (101 V in)")
        self.assertEqual(line({"event": "boost over"})["level"], "info")
        self.assertEqual(line({"event": "self-test", "result": "error"})["level"], "bad")
        self.assertIn("103 V or above 135 V", line({"event": "connected", "maker": "CPS", "model": "M",
                                                    "nominal_va": 1500, "nominal_w": 1000,
                                                    "transfer_v": [103, 135]})["text"])
        # the charts read the UPS's log
        base = time.time() - 300
        self.write_ups([(base + i, 0, 118.0 + (i % 2)) for i in range(0, 120, 5)])
        server._cache.clear()
        cols = [c["id"] for c in server.api_flight_columns({})["cols"]]
        self.assertIn("ups:input_v", cols)
        h = server.api_history({"cols": "ups:input_v,ups:load_w", "hours": "1", "points": "60"})
        self.assertEqual(h["cols"]["ups:input_v"]["unit"], "V")
        vals = [v for v in h["series"]["ups:input_v"]["avg"] if v is not None]
        self.assertTrue(vals and all(118 <= v <= 119 for v in vals))
        # a power-off's UPS line, on the Power tab and in Diagnose
        with open(os.path.join(paths.P.incidents, "incident_20261128_102814.txt"), "w", encoding="utf-8") as f:
            f.write("HW Blackbox: power-off report\n\nBooted at:    2026-11-28 10:28:14-05:00, after a shutdown that "
                    "wasn't clean\nWent down:    2026-11-28 10:28:03.050-05:00\nUPS:          on wall power at its last "
                    "reading, 10:28:02.900 (0.2 s before the gap): 119 V in, 119 V out, 20 % load; after the boot its "
                    "battery read 100 %, fully charged: it didn't run on battery, so the power was lost inside the PC "
                    "(its power supply, or the board)\n")
        p = server.power_offs()[0]
        self.assertTrue(p["ups"].startswith("on wall power at its last reading"))
        self.assertEqual(diagnose.ups_said(p["ups"]), ("wall", "the UPS on wall power throughout"))
        self.assertEqual(diagnose.ups_said("on battery from 10:28:02.512 (0.5 s before the gap)")[0], "battery")
        x = diagnose.Inputs({"now": parse_epoch("2026-11-29T10:00:00-05:00"), "power_offs": [p]})
        f = diagnose.check_power_offs(x)
        self.assertIn("the UPS on wall power throughout", f["seen"][0])
        self.assertTrue(any("the wall and the UPS are cleared" in a for a in f["advice"]))
        # Diagnose's UPS check
        now = time.time()
        st = {"ups": {"maker": "CPS", "model": "M", "answering": True, "on_battery": False, "input_v": 120.0,
                      "output_v": 120.0, "load_pct": 20, "load_w": 200, "charge_pct": 100, "runtime_min": 30.0,
                      "battery_v": 26.4, "battery_nominal_v": 24.0, "test": "none run", "flags": ["fully charged"],
                      "transfer_low_v": 103, "transfer_high_v": 135}}
        x = diagnose.Inputs({"now": now, "status": st, "records": []})
        f = diagnose.check_ups(x)
        self.assertEqual((f["level"], f["summary"]), ("ok", "On wall power; no switch to battery in the last 7 days"))
        self.assertTrue(any("run the UPS's self-test" in a for a in f["advice"]))
        recs = [{"kind": "ups", "event": "on battery", "t": now - 3600, "input_v_before": 97.0},
                {"kind": "ups", "event": "back on wall power", "t": now - 3586, "on_battery_s": 14.0}]
        f = diagnose.check_ups(diagnose.Inputs({"now": now, "status": st, "records": recs}))
        self.assertEqual((f["level"], f["summary"]), ("info", "Switched to battery 1 time in the last 7 days "
                                                               "(the longest 14 s)"))
        st["ups"].update(on_battery=True, flags=["low battery"])
        f = diagnose.check_ups(diagnose.Inputs({"now": now, "status": st, "records": recs}))
        self.assertEqual(f["level"], "bad")
        self.assertIsNone(diagnose.check_ups(diagnose.Inputs({"now": now, "status": {}, "records": []})))
        with open(server.PAGE, encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("function upsCard(u, w)", page)                   # (1.5.0: w, the wall voltage's day)
        self.assertIn('"UPS: " + p.ups', page)

    def test_the_installer_waits_for_an_antivirus(self):
        # (tried for real on scratch folders with a file held open; here, that the script has it)
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "install.ps1"), encoding="ascii") as f:
            text = f.read()
        self.assertIn("function Rename-Patiently", text)
        self.assertIn("$why = Rename-Patiently $New (Split-Path $To -Leaf) $script:RenameWait", text)
        self.assertRegex(text, r"(?s)if \(-not \(Swap-Program .*?Start-Agent.*?exit 1")


class NewIn140RecordsTest(TempData):
    """1.4.0: a laptop's records (its charger, its waking up, Windows' error reports filed again) and how far the clock
    moved. Each test fails on 1.3.0."""

    def bare_service(self):
        """A Service with only what control(), thread_ages() and the supervisor use (no threads, no real parts)."""
        from hwblackbox import service
        from hwblackbox.agents import Agents
        svc = service.Service.__new__(service.Service)
        svc.jrnl = Recorder()
        svc.agents = Agents(svc.jrnl, restart=False)
        svc.beats, svc.sensors, svc.want_sensors, svc.deadman = {}, None, False, None
        svc.stuck_noted, svc.woke, svc.plugged, svc.clock_last = set(), None, True, None
        return svc

    def test_only_the_charger_coming_or_going_is_recorded(self):
        # (2026-12-01: a laptop wrote "on battery or AC changed" 9,058 times in a day, once every few seconds as its
        # battery's charge changed: 9 in 10 of its records)
        from unittest import mock
        from hwblackbox import service
        svc = self.bare_service()
        state = {"plugged": True, "pct": 81.4}
        battery = lambda: mock.Mock(power_plugged=state["plugged"], percent=state["pct"])    # noqa: E731
        with mock.patch.object(service.psutil, "sensors_battery", battery):
            for _ in range(50):
                svc.control("power", service.POWER_STATUS)          # (the charge changing, still on the charger)
            self.assertEqual(svc.jrnl.recs, [])
            state["plugged"] = False
            svc.control("power", service.POWER_STATUS)
            svc.control("power", service.POWER_STATUS)
            self.assertEqual(svc.jrnl.recs, [{"kind": "power", "event": "on battery", "battery_pct": 81}])
            with mock.patch.object(service.psutil, "sensors_battery", lambda: None):   # (a reading that fails)
                svc.control("power", service.POWER_STATUS)
            svc.control("power", service.POWER_STATUS)              # (still on battery: no "plugged in" from that)
            state["plugged"] = True
            svc.control("power", service.POWER_STATUS)
        self.assertEqual([r["event"] for r in svc.jrnl.recs], ["on battery", "plugged in"])
        from hwblackbox.dashboard.server import describe
        self.assertEqual(describe(svc.jrnl.recs[0], time.time())["text"], "The PC is on battery (battery 81 %)")

    def test_a_long_sleep_is_not_a_stuck_part(self):
        # (2026-11-23 and 11-30: the laptop woke after 2.7 and 4.8 days asleep and wrote "the sensors part hasn't
        # moved for 412594 s": on Python 3.12 time.monotonic() counts the sleep)
        from unittest import mock
        from hwblackbox import service
        svc = self.bare_service()
        clock = [1000.0]
        svc.beats = {"watcher": 995.0}

        class Stop:
            n = 0

            def wait(self, seconds):
                Stop.n += 1
                clock[0] += 400000.0 if Stop.n == 1 else 5.0      # (the first wait spans the sleep)
                return Stop.n > 1

        svc.stop = Stop()
        with mock.patch.object(service.time, "monotonic", lambda: clock[0]):
            svc._supervise()
            ages = svc.thread_ages()
        self.assertEqual(svc.jrnl.recs, [])
        self.assertLessEqual(ages["watcher"], 5.0)                  # (from the wake, not from before the sleep)
        self.assertGreater(svc.agents.woke_at, time.time() - 60)
        # Windows saying it woke does the same; a part that's really stuck after that still counts
        svc = self.bare_service()
        svc.beats = {"watcher": time.monotonic() - 3600}
        svc.control("power", 0x12)
        self.assertLess(svc.thread_ages()["watcher"], 5)
        svc.woke -= 120
        self.assertGreater(svc.thread_ages()["watcher"], svc.STUCK["watcher"])
        self.assertEqual(svc.jrnl.recs, [{"kind": "power", "event": "woke up"}])

    def test_no_agent_restart_just_after_a_wake(self):
        from hwblackbox.agents import Agents
        jr = Recorder()
        ag = Agents(jr, restart=True)
        now = time.time()
        ag.first_seen[1] = now - 3 * 86400
        ag.woke_at = now - 10
        ag.maybe_restart(1, "alice", "stale", 400000, now)     # (would look for its processes and restart it)
        self.assertEqual((jr.recs, ag.last_restart), ([], {}))

    def test_how_far_the_clock_moved(self):
        import ctypes
        from hwblackbox import winservice
        svc = self.bare_service()
        svc.control("timechange", 0.31)                  # (Windows' time sync: too small to matter)
        svc.control("timechange", -125.5)
        svc.control("timechange", -125.5)                # (the same change told twice in a millisecond)
        svc.control("timechange", None)                  # (not known)
        self.assertEqual(svc.jrnl.recs, [{"kind": "clock", "event": "the clock was changed", "moved_s": -125.5},
                                         {"kind": "clock", "event": "the clock was changed", "moved_s": None}])
        from hwblackbox.dashboard.server import describe
        d = describe(svc.jrnl.recs[0], time.time())
        self.assertEqual((d["text"], d["level"]), ("The clock was moved back by 2 min 05 s", "warn"))
        d = describe({"kind": "clock", "event": "the clock was changed", "moved_s": 2.5}, time.time())
        self.assertEqual((d["text"], d["level"]), ("The clock was moved forward by 2.5 s", "info"))
        self.assertEqual(describe({"kind": "clock", "event": "the clock was changed"}, time.time())["text"],
                         "The clock was changed")
        # what the service manager passes: SERVICE_TIMECHANGE_INFO, the new time then the old (FILETIMEs, 100 ns)
        got = []
        host = winservice.ServiceHost("x", type("App", (), {"control": lambda self, k, i: got.append((k, i))})())
        info = (ctypes.c_int64 * 2)(133_000_000_000_000_000 + 90 * 10_000_000, 133_000_000_000_000_000)
        host._handler_ex(winservice.CONTROL_TIMECHANGE, 0, ctypes.addressof(info), None)
        host._handler_ex(winservice.CONTROL_TIMECHANGE, 0, None, None)
        self.assertEqual(got, [("timechange", 90.0), ("timechange", None)])

    def test_an_error_report_filed_again_is_recorded_once(self):
        # (2026-12-01: ten driver reports, their dumps from January to November, filed 9 times each that day)
        from hwblackbox import events, watcher
        dmp = "\r\n\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20260105-1053.dmp\r\n" \
              "\\\\?\\C:\\WINDOWS\\SystemTemp\\WER-1721899890-0.sysdata.xml\r\n"

        def report(at, files=dmp, name="LiveKernelEvent"):
            return {"log": "Application", "source": "Windows Error Reporting", "id": 1001, "at": at,
                    "inserts": ["", "0", name, "Not available", "0", "141", "a", "b", "0", "c", "10_0_26200", "0_0",
                                "256_1", "", "", files], "level": "information"}
        key, when = events.wer_dump(report("2026-12-01T03:47:32-05:00"))
        self.assertEqual(when, dt.datetime(2026, 1, 5, 10, 53))
        self.assertIn("watchdog-20260105-1053.dmp", key)
        self.assertIsNone(events.wer_dump(report("x", files="\r\nC:\\ProgramData\\Microsoft\\Windows\\WER\\Temp\\"
                                                            "WER123.tmp.mdmp\r\n", name="APPCRASH")))
        self.assertIsNone(events.wer_dump({"source": "Application Error", "inserts": []}))
        self.assertEqual(events.old_report(report("2026-12-01T03:47:32-05:00"), when), "2026-01-05 10:53")
        self.assertIsNone(events.old_report(report("2026-01-05T11:00:02-05:00"), when))     # (a fresh one)

        class FakeAgents:
            def taskbar_pids(self):
                return set()
        jr = Recorder()
        w = watcher.Watcher(jr, {"watch": []}, None, FakeAgents())
        queue = [report("2026-12-01T03:47:32-05:00"), report("2026-12-01T06:12:40-05:00"),
                 report("2026-12-01T09:30:01-05:00", files=dmp.replace("20260105-1053", "20261201-0929"))]
        w.events.new_records = lambda: [queue.pop(0)] if queue else []
        for _ in range(3):
            w.check_events()
        got = [r for r in jr.recs if r["kind"] == "winevent"]
        self.assertEqual([r.get("report_from") for r in got], ["2026-01-05 10:53", None])
        # kept over a restart: a new service doesn't record it again
        w2 = watcher.Watcher(Recorder(), {"watch": []}, None, FakeAgents())
        self.assertTrue(w2.reports_seen.again(key))
        from hwblackbox.dashboard.server import describe
        d = describe(dict(got[0], t=time.time()), time.time())
        self.assertEqual(d["level"], "info")
        self.assertIn("an old report sent again, from 2026-01-05 10:53", d["text"])
        # one not filed again for half a year is forgotten
        seen = events.SeenReports(os.path.join(self.dir, "seen.json"))
        self.assertFalse(seen.again("a", now=1_000_000.0))
        self.assertTrue(seen.again("a", now=1_000_000.0 + 86400))
        self.assertFalse(seen.again("a", now=1_000_000.0 + 86400 + events.SeenReports.KEEP + 1))


class NewIn140Test(unittest.TestCase):
    """1.4.0: the release's Python is 3.14, named the same everywhere, and the shipped Python runs without the site
    module (which put the user's own site-packages on the path), with pywin32's setup done by the program."""
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def text(self, *rel):
        with open(os.path.join(self.ROOT, *rel), encoding="utf-8") as f:
            return f.read()

    def test_one_python_everywhere(self):
        import re
        sys.path.insert(0, os.path.join(self.ROOT, "tools"))
        try:
            import build
        finally:
            sys.path.pop(0)
        self.assertEqual((build.PY, build.PY_TAG), ((3, 14), "314"))
        self.assertIn("python314.dll", build.RUNTIME_FILES)
        self.assertIn("_cffi_backend.cp314-win_amd64.pyd", build.SITE_ALLOW)
        release = re.search(r'python-version: "([\d.]+)"', self.text(".github", "workflows", "release.yml")).group(1)
        tests = re.search(r'python-version: "([\d.]+)"', self.text(".github", "workflows", "tests.yml")).group(1)
        self.assertEqual((release.rsplit(".", 1)[0], tests), ("3.14", "3.14"))      # (the release: an exact 3.14.x)
        self.assertIn("Python 3.14, 64-bit Windows", self.text("requirements.txt"))
        self.assertIn("py -3.14 -m venv .venv", self.text("requirements.txt"))
        self.assertIn("'python\\python314._pth'", self.text("install.ps1"))
        self.assertIn("py -3.14 -m venv .venv", self.text("README.md"))

    def test_the_shipped_python_has_no_site(self):
        sys.path.insert(0, os.path.join(self.ROOT, "tools"))
        try:
            import build
        finally:
            sys.path.pop(0)
        lines = build.PTH.splitlines()
        self.assertNotIn("import site", lines)
        self.assertEqual(lines[lines.index("Lib\\site-packages"):],
                         ["Lib\\site-packages", "..\\app", "Lib\\site-packages\\win32",
                          "Lib\\site-packages\\win32\\lib"])
        self.assertRegex(self.text("hwblackbox", "__init__.py"), r"try:\s+import pywin32_bootstrap.*\s+except ImportError")
        self.assertIn("assert sys.flags.no_site", self.text("tools", "build.py"))


class NewIn150Test(TempData):
    """1.5.0: the wall voltage, as the UPS measures it (spells outside its range as records, a summary of each day, the
    dips on the chart, a Diagnose check), and the UPS's runtime at a full charge against its best."""
    NOW = 1764600000.0

    def setUp(self):
        super().setUp()
        from hwblackbox.dashboard import server
        server._cache.clear()
        server.UPS_CACHE.files.clear()

    def watch(self):
        import threading
        from hwblackbox import ups
        dev, rec, now = FakeUps(), Recorder(), [self.NOW]
        w = ups.UpsWatch(rec, 30, finder=lambda: dev, clock=lambda: now[0], portable=False)
        self.addCleanup(w.logger.close)
        w._connect(threading.Event())
        return w, dev, rec, now

    def write_ups_log(self, volts, start, step=5.0, on_battery=None):
        """A UPS log for the day of `start`: a row every `step` seconds with these input voltages."""
        from hwblackbox import ups
        from hwblackbox.util import iso_at
        name = "ups_%s.csv" % time.strftime("%Y%m%d", time.localtime(start))
        with open(os.path.join(paths.P.logs, name), "w", encoding="utf-8", newline="") as f:
            f.write(",".join(ups.COLUMNS) + "\n")
            for i, v in enumerate(volts):
                b = on_battery[i] if on_battery else 0
                f.write("%s,%d,%s,%s,20,200,100,30,26.4,\n" % (iso_at(start + i * step, ms=True), b, v, v))

    def test_the_range_and_a_summary(self):
        from hwblackbox import ups
        self.assertEqual(ups.wall_range(120), (110.0, 127.0))
        self.assertEqual(ups.wall_range(None, 231.0), (207.0, 253.0))           # (no nominal: from a reading)
        self.assertEqual(ups.wall_range(100), (91.7, 105.8))
        self.assertIsNone(ups.wall_range(None, None))
        t = [i * 5.0 for i in range(14)]
        v = [120, 121, 114, 113, 120, 120, 128, 120, 0, 120, 109, 120, 120, 119]
        batt = [0] * 8 + [1] + [0] * 5                                             # (on battery: left out)
        s = ups.wall_summary(t, v, batt)
        self.assertEqual((s["n"], s["median"], s["lowest"], s["highest"]), (13, 120.0, [109.0, 50.0], [128.0, 30.0]))
        self.assertEqual(s["dips"], [[10.0, 15.0, 2, 113.0, 114.0], [50.0, 50.0, 1, 109.0, 109.0]])
        self.assertEqual(s["rises"], [[30.0, 30.0, 1, 128.0, 128.0]])
        self.assertEqual(s["outside"], [[30.0, 30.0, 1, 128.0, 128.0], [50.0, 50.0, 1, 109.0, 109.0]])
        # a gap (the PC off) splits a run; nothing to go on is None
        s = ups.wall_summary([0, 5, 500, 505], [113, 113, 113, 113], nominal=120)
        self.assertEqual(s["outside"], [])
        self.assertEqual(len(ups.wall_summary([0, 5, 10, 15, 515, 520, 525], [120, 120, 113, 113, 113, 120, 120])["dips"]),
                         2)
        self.assertIsNone(ups.wall_summary([0, 5], [0.0, None]))

    def test_a_spell_outside_the_range_is_recorded(self):
        from hwblackbox import ups
        w, dev, rec, now = self.watch()
        events = lambda: [r["event"] for r in rec.recs if r["event"].startswith("wall")]   # noqa: E731
        for v in (108.0, 109.0, 110.0):                    # (110 is inside, but a spell ends 1 V in: 111)
            dev.v[("input", "Voltage")] = v
            now[0] += 1
            w.poll()
        self.assertEqual(events(), ["wall voltage low"])
        low = [r for r in rec.recs if r["event"] == "wall voltage low"][0]
        self.assertEqual((low["input_v"], low["range_v"]), (108.0, [110.0, 127.0]))
        self.assertEqual(w.view()["wall_spell"]["kind"], "low")
        self.assertEqual(w.view()["wall_range"], (110.0, 127.0))
        dev.v[("input", "Voltage")] = 111.0
        now[0] += 1
        w.poll()
        end = rec.recs[-1]
        self.assertEqual((end["event"], end["was"], end["lowest_v"], end["for_s"]), ("wall voltage normal", "low",
                                                                                     108.0, 3.0))
        self.assertIsNone(w.view()["wall_spell"])
        # high, then the wall power goes: the switch ends the spell, and its 0 V isn't a spell of its own
        dev.v[("input", "Voltage")] = 129.0
        now[0] += 1
        w.poll()
        dev.v.update(ACPresent=False, Discharging=True)
        dev.v[("input", "Voltage")] = 0.0
        now[0] += 1
        w.poll()
        self.assertEqual(events()[-2:], ["wall voltage high", "wall voltage normal"])
        self.assertEqual([r["event"] for r in rec.recs[-2:]], ["on battery", "wall voltage normal"])
        self.assertEqual((rec.recs[-1]["then"], rec.recs[-1]["highest_v"]), ("on battery", 129.0))
        self.assertIsNone(w.wall)
        dev.v.update(ACPresent=True, Discharging=False)
        dev.v[("input", "Voltage")] = 120.0
        now[0] += 1
        w.poll()
        self.assertEqual(events()[-1], "wall voltage normal")               # (no new spell)
        # the Events tab's lines
        from hwblackbox.dashboard.server import describe_ups
        self.assertEqual(describe_ups(dict(low, transfer_v=[103, 135])),
                         ("The wall voltage dropped to 108 V (outside 110 to 127 V; the UPS switches to battery below "
                          "103 V)", "warn"))
        self.assertEqual(describe_ups(end), ("The wall voltage is back in range: it was low for 3 s, 108 V at its "
                                             "lowest", "info"))
        self.assertEqual(describe_ups({"event": "wall voltage normal", "was": "high", "for_s": 1.0, "highest_v": 129,
                                       "then": "on battery"})[0],
                         "The wall voltage was high for 1 s (129 V at its highest), then the UPS switched to battery")

    def test_runtime_at_a_full_charge(self):
        from hwblackbox import ups
        day1 = self.NOW
        log = ups.RuntimeLog(paths.P.ups_runtime, "X0")
        full = {"on_battery": False, "charge_pct": 100, "load_w": 200, "runtime_min": 30.0}
        for i in range(ups.RuntimeLog.MIN_N - 1):
            log.add(full, day1 + i)
        self.assertIsNone(log.view(200))                                        # (not a day's worth yet)
        log.add(full, day1 + 200)
        log.add(dict(full, charge_pct=99, runtime_min=10), day1 + 201)           # (not full: not counted)
        log.add(dict(full, on_battery=True, runtime_min=10), day1 + 202)
        v = log.view(210)
        self.assertEqual((v["band_w"], v["pct"], v["now_day"] == v["best_day"]), ([200, 225], 100, True))
        self.assertEqual(v["now_min"], round(30.0 * 200 / 210, 1))               # (as minutes at the load now)
        day2 = day1 + 86400
        for i in range(ups.RuntimeLog.MIN_N):
            log.add(dict(full, runtime_min=24.0), day2 + i)
        v = log.view(200)
        self.assertEqual((v["now_min"], v["best_min"], v["pct"], v["days"]), (24.0, 30.0, 80, 2))
        self.assertIsNone(log.view(500))                                        # (no day at that load)
        log.save()
        again = ups.RuntimeLog(paths.P.ups_runtime, "X0")
        self.assertEqual(again.view(200), v)
        self.assertIsNone(ups.RuntimeLog(paths.P.ups_runtime, "X1").view(200))   # (another UPS: from scratch)
        # the watch counts its polls, and the status shows it
        w, dev, rec, now = self.watch()
        for _ in range(ups.RuntimeLog.MIN_N):
            now[0] += ups.POLL_S
            w.poll()
        self.assertEqual(w.view()["runtime"]["band_w"], [200, 225])
        self.assertEqual(w.view()["runtime"]["now_min"], 30.0)

    def test_the_chart_gets_the_dips_times_and_the_records(self):
        import json as _json
        from hwblackbox.dashboard import server
        from hwblackbox.util import iso_at
        b = server.bucketed([0, 1, 2, 3], {"a": [5, 3, 7, 6], "b": [1, 1, 1, 1]}, 0, 4, 1, when=["a"])
        self.assertEqual((b["series"]["a"]["min"], b["series"]["a"]["min_t"], b["series"]["a"]["max_t"]),
                         ([3], [1.0], [2.0]))
        self.assertNotIn("min_t", b["series"]["b"])
        start = time.time() - 1800
        volts = [120] * 100 + [112] + [120] * 100 + [121] * 50
        self.write_ups_log(volts, start)
        with open(os.path.join(paths.P.logs, "events_%s.jsonl" % time.strftime("%Y%m%d", time.localtime(start))),
                  "w", encoding="utf-8") as f:
            for i, ev in enumerate(("connected", "wall voltage low", "boost", "boost over")):
                f.write(_json.dumps({"ts": iso_at(start + 100 + i), "kind": "ups", "event": ev, "input_v": 108,
                                     "range_v": [110, 127]}) + "\n")
        out = server.api_history({"cols": "ups:input_v,ups:output_v,ups:load_w", "hours": "1", "points": "60"})
        self.assertEqual((out["cols"]["ups:input_v"]["chart"], out["cols"]["ups:input_v"]["dec"]), ("wall", 1))
        self.assertNotIn("chart", out["cols"]["ups:load_w"])
        s = out["series"]["ups:input_v"]
        i = s["min"].index(112.0)
        self.assertAlmostEqual(s["min_t"][i], start + 100 * 5, places=0)
        self.assertNotIn("min_t", out["series"]["ups:load_w"])
        w = out["wall"]
        self.assertEqual((w["median"], w["lowest"][0], w["dips_n"], len(w["dips"])), (120.0, 112.0, 1, 1))
        self.assertEqual([m["event"] for m in out["ups_marks"]], ["wall voltage low", "boost"])   # (not "connected")
        self.assertIn("dropped to 108 V", out["ups_marks"][0]["text"])
        # the Overview's card and Diagnose read the same log
        with open(paths.P.status, "w", encoding="utf-8") as f:
            _json.dump({"ups": {"nominal_input_v": 120}}, f)
        day = server.ups_wall_day()
        self.assertEqual((day["lowest"][0], day["dips_n"], day["range"]), (112.0, 1, (110.0, 127.0)))
        days = server.ups_wall_days()
        self.assertEqual(len(days), 7)
        self.assertEqual(days[0]["n"], len(volts))
        self.assertTrue(all(d is None for d in days[1:]))

    def inputs(self, days, status=None, records=()):
        return {"now": self.NOW, "status": {"ups": dict({"answering": True, "nominal_input_v": 120,
                                                          "transfer_low_v": 96, "transfer_high_v": 140},
                                                         **(status or {}))},
                "ups_wall_days": days, "records": list(records)}

    def day(self, volts):
        from hwblackbox import ups
        return ups.wall_summary([self.NOW - 80000 + i * 5 for i in range(len(volts))], volts, nominal=120)

    def test_the_wall_voltage_check(self):
        from hwblackbox import diagnose
        normal = self.day([120] * 500 + [114] + [120] * 500 + [119] * 200)
        x = diagnose.Inputs(self.inputs([normal, normal]))
        c = diagnose.check_wall(x)
        self.assertEqual((c["level"], c["summary"]), ("ok", "Normal: usually 119 to 120 V; lowest 114 V, 1 brief dip"))
        self.assertIn("1 brief dip of 5 V or more under that (the deepest: 114 V at", c["seen"][1])
        self.assertIn("one reading", c["seen"][1])
        self.assertIn("The 1 day before: 1.0 dips a day, lowest 114 V", c["seen"])
        self.assertIsNone(diagnose.check_wall(diagnose.Inputs(self.inputs([]))))       # (no UPS log)
        # running low; near the switch to battery; more dips than usual; spells outside the range
        low = self.day([112] * 1000)
        c = diagnose.check_wall(diagnose.Inputs(self.inputs([low])))
        self.assertEqual((c["level"], c["summary"]), ("warn", "The wall voltage runs low: usually 112 to 112 V (120 V "
                                                               "is normal)"))
        near = self.day([120] * 1000 + [100])
        c = diagnose.check_wall(diagnose.Inputs(self.inputs([near])))
        self.assertEqual((c["level"], c["summary"]),
                         ("warn", "The wall voltage came within 4 V of where the UPS switches to battery (below 96 V)"))
        dippy = self.day(([120] * 50 + [114]) * 12)
        c = diagnose.check_wall(diagnose.Inputs(self.inputs([dippy, normal, normal])))
        self.assertEqual((c["level"], c["summary"]), ("info", "More dips than usual: 12 in the last 24 hours (1.0 a "
                                                               "day before)"))
        recs = [{"kind": "ups", "event": "wall voltage low", "t": self.NOW - 3600 * k, "input_v": 108}
                for k in (1, 2)] + [{"kind": "ups", "event": "wall voltage normal", "t": self.NOW - 3500, "for_s": 90}]
        c = diagnose.check_wall(diagnose.Inputs(self.inputs([normal], records=recs)))
        self.assertEqual((c["level"], c["summary"]), ("warn", "The wall voltage went outside 110 to 127 V 2 times in "
                                                               "the last 7 days"))
        self.assertTrue(any("the wall voltage went down, to 108 V for 2 min" in s for s in c["seen"]))
        # the whole run has it, with the UPS check
        out = diagnose.run(self.inputs([normal]))
        self.assertEqual({c["id"] for c in out["checks"]} >= {"ups", "wall"}, True)
        self.assertFalse([c for c in out["checks"] if c["id"] == "error"])

    def test_the_runtime_in_the_ups_check(self):
        from hwblackbox import diagnose
        rt = {"band_w": [200, 225], "now_min": 22.5, "now_day": "2026-12-01", "best_min": 30.0,
              "best_day": "2026-11-20", "pct": 75, "days": 12}
        c = diagnose.check_ups(diagnose.Inputs(self.inputs([], {"runtime": rt, "flags": ["fully charged"],
                                                                "test": "passed"})))
        self.assertEqual((c["level"], c["summary"]),
                         ("warn", "The UPS's runtime at a full charge is down to 75 % of its best at this load"))
        self.assertIn("Runtime at a full charge: about 22.5 min at 200–225 W (75 % of its best at this load, 30 min "
                      "on 2026-11-20)", c["seen"])
        recent = dict(rt, best_day="2026-11-28")                     # (its best only days ago: not yet)
        c = diagnose.check_ups(diagnose.Inputs(self.inputs([], {"runtime": recent, "test": "passed"})))
        self.assertEqual(c["level"], "ok")
        best = dict(rt, best_day="2026-12-01", pct=100, now_min=30.0)
        c = diagnose.check_ups(diagnose.Inputs(self.inputs([], {"runtime": best, "test": "passed"})))
        self.assertIn("(its best at this load so far)", c["seen"][-1])

    def test_the_page(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "hwblackbox", "dashboard", "index.html"), encoding="utf-8") as f:
            page = f.read()
        for bit in ("function wallChart(series, marks)", 'out.name += " (the same as the input)"', "upsCard(sv.ups, "
                    "o.ups_wall)", 'R("Runtime at a full charge"', "const key = info.chart || meta.unit",
                    "function fmtVal(v, unit, dec = null)", 'at("min_t")'):
            self.assertIn(bit, page)


class NewIn160UpdatesTest(TempData):
    """1.6.0: Settings → Updates, with "Check for updates" (until then only a small "check now" on the Overview's
    Service card asked GitHub, and a release out that morning wasn't offered until the next day's look), and the
    header's version a link to it; and on a laptop, a UPS that goes away with the dock isn't a warning."""

    def test_a_laptops_ups_goes_away_with_the_dock_quietly(self):
        import threading
        from hwblackbox import diagnose, ups
        from hwblackbox.dashboard.server import describe_ups
        for laptop in (True, False):
            dev, rec, now = FakeUps(), Recorder(), [1764600000.0]
            w = ups.UpsWatch(rec, 30, finder=lambda: dev, clock=lambda: now[0], portable=laptop)
            self.addCleanup(w.logger.close)
            w._connect(threading.Event())
            dev.gone = True
            with self.assertRaises(ups.Gone):
                w.poll()
            now[0] += 60
            w._lost("the UPS stopped answering (1167)")
            lost = rec.recs[-1]
            self.assertEqual((lost["event"], lost.get("laptop")), ("not answering", True if laptop else None))
            v = w.view()
            self.assertEqual((v["laptop"], v["answering"]), (laptop, False))
            self.assertEqual(w.state_word(), "not connected" if laptop else "not answering")
            text, level = describe_ups(lost)
            self.assertEqual(level, "info" if laptop else "warn")
            self.assertIn("the laptop was undocked" if laptop else "stopped answering", text)
            c = diagnose.check_ups(diagnose.Inputs({"now": now[0], "status": {"ups": v}, "records": []}))
            if laptop:
                self.assertEqual((c["level"], c["summary"]), ("ok", "Not connected now: the laptop is undocked, or "
                                                                    "the UPS's USB cable came out"))
                self.assertTrue(c["seen"][0].startswith("Now: not connected since "))
            else:
                self.assertEqual((c["level"], c["summary"]), ("warn", "Example Model 1500 isn't being read: its USB "
                                                                      "cable is unplugged, or it's turned off"))
        # a laptop started undocked: the week's records, no UPS in this run
        c = diagnose.check_ups(diagnose.Inputs({"now": now[0], "status": {}, "records": [
            dict(lost, t=now[0] - 3600)]}))
        self.assertEqual((c["level"], c["summary"]), ("ok", "Not connected now; no switch to battery in the last 7 "
                                                            "days"))
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "hwblackbox", "dashboard", "index.html"), encoding="utf-8") as f:
            self.assertIn('(u.laptop ? ["dim", "not connected"', f.read())

    def test_the_settings_section_and_the_header_link(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "hwblackbox", "dashboard", "index.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn('<div class="set" id="st-upd"></div>', page)
        self.assertLess(page.index('id="st-upd"'), page.index('id="st-notify"'))          # (first in Settings)
        self.assertIn('<a class="ver" id="ver" href="#settings"></a>', page)
        self.assertIn('$("#ver").addEventListener("click", () => { updMsg = ""; updates(true); });', page)
        self.assertIn('if (e.target.closest("#st-upd-check")) { updMsg = ""; updates(true); }', page)
        self.assertIn('else if (e.target.closest("#st-upd-go")) startUpdate();', page)
        self.assertIn('$("#upd-go").addEventListener("click", startUpdate);', page)       # (one way to start it)
        self.assertEqual(page.count('fetch("/api/update/install"'), 1)
        # (drawn whenever the check's answer comes, and with the rest of Settings)
        updates = page[page.index("async function updates(check)"):page.index("function updLine()")]
        self.assertIn("renderUpd();", updates)
        self.assertIn(">Check for updates</button>", page)
        self.assertIn("Update to ${esc(off.version)}</button>", page)


class NewIn160Test(TempData):
    """1.6.0, from two weeks of 1.5.0's own logs (the 2026-12-16 review): a UPS that isn't read is a problem and is
    remembered; an almost-full drive, the other drives, the page file and who wrote; the PC at a crash; problems as
    records; the power-offs' pattern and the last change; the PC's setup; the user's own marks; the settings' window;
    the week's summary and the update told again; the light look."""

    def setUp(self):
        super().setUp()
        from hwblackbox.dashboard import server
        server._cache.clear()

    # the UPS ----------------------------------------------------------------------------------------------------

    def ups_watch(self, dev, now, **more):
        import threading
        from hwblackbox import ups
        rec = Recorder()
        more.setdefault("portable", False)
        more.setdefault("lister", lambda: False)
        w = ups.UpsWatch(rec, 30, finder=lambda: None if dev.gone else dev, clock=lambda: now[0],
                         seen_path=os.path.join(paths.P.state, "ups_seen.json"), **more)
        self.addCleanup(w.logger.close)
        w._connect(threading.Event())
        return w, rec

    def test_a_ups_that_isnt_read_is_a_problem(self):
        # 2026-12-12: 16 hours with its USB cable out, and only a line on the Events tab. A power-off then has no UPS
        # reading, which is what the UPS is read for.
        from hwblackbox import notify, ups
        dev, now = FakeUps(), [1765000000.0]
        w, rec = self.ups_watch(dev, now)
        self.assertEqual(w.problems(), [])
        dev.gone = True
        now[0] += 5
        w._lost("the UPS stopped answering (1167)")
        lost = rec.recs[-1]
        self.assertEqual((lost["event"], lost["listed"]), ("not answering", False))
        self.assertEqual(w.problems(), [])                        # (not at once: a cable moved to another port)
        now[0] += 600
        first = w.problems()
        since = dt.datetime.fromtimestamp(1765000005.0).strftime("%d %b %H:%M").lstrip("0")
        self.assertEqual(first, ["The UPS isn't being read: its USB cable is unplugged, or it's turned off (since %s). "
                                 "A power-off now would have no UPS reading" % since])
        now[0] += 3 * 86400
        self.assertEqual(notify.problem_key(first[0]), notify.problem_key(w.problems()[0]))    # (told once)
        self.assertFalse(w.view()["listed"])
        # the next run (the service restarted with the cable still out) takes it up again
        now2 = [now[0] + 60]
        w2, rec2 = self.ups_watch(dev, now2)
        self.assertIsNone(w2.state_word())
        w2._still_lost(now2[0] - 30)                              # (too soon after the start: it may yet be found)
        self.assertIsNone(w2.state_word())
        w2._still_lost(now2[0] - ups.REMEMBER_AFTER)
        self.assertEqual(w2.state_word(), "not answering")
        self.assertEqual(w2.lost_at, 1765000005.0)                  # (lost when the last run lost it)
        self.assertEqual(w2.view()["model"], "Model 1500")
        self.assertIn("isn't being read", w2.problems()[0])
        # plugged back in: connected, with how long it was away, and no problem
        dev.gone = False
        import threading
        w2._connect(threading.Event())
        self.assertEqual(rec2.recs[-1]["event"], "connected")
        self.assertGreater(rec2.recs[-1]["after_s"], 3 * 3600)
        self.assertEqual(w2.problems(), [])
        # gone for a week: no longer expected
        dev.gone = True
        w2._lost("the UPS stopped answering (1167)")
        now2[0] += ups.FORGET_S + 1
        w2._still_lost(0)
        self.assertEqual(rec2.recs[-1]["event"], "forgotten")
        self.assertIsNone(w2.state_word())
        self.assertFalse(os.path.exists(os.path.join(paths.P.state, "ups_seen.json")))

    def test_a_ups_listed_but_silent_a_laptops_and_the_setting(self):
        dev, now = FakeUps(), [1765000000.0]
        w, rec = self.ups_watch(dev, now, lister=lambda: True)
        dev.gone = True
        w._lost("the UPS stopped answering (31)")
        now[0] += 700
        self.assertIn("it's connected, but doesn't answer", w.problems()[0])
        from hwblackbox.dashboard.server import describe_ups
        self.assertEqual(describe_ups(rec.recs[-1])[0], "The UPS stopped answering over USB, though it's still connected")
        for more in ({"portable": True}, {"lost_problem_s": 0}):
            dev2 = FakeUps()
            w2, _rec = self.ups_watch(dev2, now, **more)
            dev2.gone = True
            w2._lost("the UPS stopped answering (1167)")
            now[0] += 5000
            self.assertEqual(w2.problems(), [], more)

    def test_one_missed_report_isnt_the_ups_gone(self):
        from unittest import mock
        from hwblackbox import ups
        d = ups.Device.__new__(ups.Device)
        d.h, d.length = 1, {ups.HIDP_FEATURE: 8}
        calls = []

        class Hid:
            @staticmethod
            def HidD_GetFeature(h, buf, n):
                calls.append(1)
                return len(calls) >= 3                              # (the third ask is answered)
        with mock.patch.object(ups, "_lib", return_value=Hid), mock.patch.object(ups.time, "sleep"), \
                mock.patch.object(ups.ctypes, "get_last_error", return_value=1167):
            self.assertIsNotNone(d.get_feature(15))
            self.assertEqual(len(calls), 3)
            calls.clear()
            Hid.HidD_GetFeature = staticmethod(lambda h, buf, n: calls.append(1) and False)
            with self.assertRaises(ups.Gone) as gone:
                d.get_feature(15)
            self.assertEqual((len(calls), gone.exception.report, gone.exception.code), (ups.READ_TRIES, 15, 1167))

    def test_diagnose_counts_the_times_the_ups_wasnt_read(self):
        from hwblackbox import diagnose
        now = 1765000000.0
        recs = [{"kind": "ups", "event": "not answering", "t": now - 5 * DAY},
                {"kind": "ups", "event": "connected", "t": now - 5 * DAY + 3 * 3600},
                {"kind": "ups", "event": "not answering", "t": now - 2 * DAY},
                {"kind": "ups", "event": "connected", "t": now - 2 * DAY + 16 * 3600},
                {"kind": "ups", "event": "not answering", "laptop": True, "t": now - DAY}]
        x = diagnose.Inputs({"now": now, "status": {"ups": {"answering": True, "model": "Model 1500"}}, "records": recs})
        c = diagnose.check_ups(x)
        self.assertEqual((c["level"], c["summary"]), ("info", "On wall power, but not read for 19 h of the last 7 days"))
        line = [s for s in c["seen"] if s.startswith("Not read for")][0]
        self.assertIn("Not read for 19 h in the last 7 days, 2 times (the longest: 16 h", line)
        self.assertIn("the UPS not read for 19 h", diagnose.week_lines(x))
        # now: which of the two it is
        x = diagnose.Inputs({"now": now, "status": {"ups": {"answering": False, "model": "Model 1500", "listed": True}}})
        self.assertEqual(diagnose.check_ups(x)["summary"], "Model 1500 isn't being read: it's connected, but doesn't "
                                                           "answer")

    # the drives ---------------------------------------------------------------------------------------------------

    def test_almost_full_the_other_drives_and_what_filled_it(self):
        from hwblackbox import disks, notify
        w = disks.DiskWatch(Recorder(), 183)
        sysd, now = disks.system_drive(), time.time()
        cfg = {"disk_warn_gb": 10, "disk_drop_gb": 10, "disk_full_gb": 2, "disk_warn_other_gb": 5}

        def look(now_, history=(), at=now):
            w.now = now_
            w.history.clear()
            w.history.extend(history)
            return w.problems(cfg, at)
        low = look({sysd: (9.5, 465.0)})
        full = look({sysd: (0.2, 465.0)})
        self.assertEqual(low, ["%s has only 9.5 GB free" % sysd])
        self.assertEqual(full, ["%s is almost full: 0.2 GB free. Programs fail when it runs out" % sysd])
        self.assertNotEqual(notify.problem_key(low[0]), notify.problem_key(full[0]))     # (so it's told again)
        # another drive with nothing left; a small one (a recovery partition) isn't judged; 0 turns it off
        self.assertEqual(look({sysd: (50.0, 465.0), "X:": (2.7, 931.5), "Y:": (0.1, 0.5)}), ["X: has only 2.7 GB free"])
        cfg["disk_warn_other_gb"] = 0
        self.assertEqual(look({sysd: (50.0, 465.0), "X:": (2.7, 931.5)}), [])
        # filling up fast: the page file grew (Windows' own, when programs ask for more memory than there is)
        w.page_gb = 30.0
        fast = look({sysd: (31.8, 465.0)}, [(now - 3000, 46.0, 20.0), (now, 31.8, 30.0)])
        self.assertTrue(fast[0].endswith("The page file grew by 10.0 GB: programs are asking for more memory than the "
                                         "PC has"), fast)
        # ... or the program that wrote the most; said once per spell, whoever leads later (a problem is its words)
        w.fast = w.cause = None
        w.page_gb = 20.0
        w.writers = lambda seconds, n, least: [("builder.exe", 12400.0)]
        fast = look({sysd: (31.8, 465.0)}, [(now - 3000, 46.0, 20.0), (now, 31.8, 20.0)])
        self.assertTrue(fast[0].endswith(". builder.exe wrote the most: 12.1 GB"), fast)
        w.writers = lambda seconds, n, least: [("other.exe", 99000.0)]
        again = look({sysd: (30.8, 465.0)}, [(now - 3000, 46.0, 20.0), (now, 30.8, 20.0)])
        self.assertIn("builder.exe wrote the most", again[0])
        self.assertEqual(notify.problem_key(fast[0]), notify.problem_key(again[0]))
        # the log's fifth column, and logs from before it
        w.drives, w.listed = [sysd], time.time()
        w.sample()
        rows = disks.read_rows(disks.path_for(dt.date.today()), page=True)
        self.assertEqual(len(rows[-1]), 5)
        self.assertIsInstance(rows[-1][4], float)
        self.assertEqual(len(disks.read_rows(disks.path_for(dt.date.today()))[-1]), 4)
        old = os.path.join(paths.P.logs, "disks_20261201.csv")
        with open(old, "w", encoding="utf-8") as f:
            f.write("timestamp,drive,free_gb,total_gb\n2026-12-01T10:00:00-05:00,%s,40.0,465.0\n" % sysd)
        self.assertEqual(disks.read_rows(old, page=True)[0][2:], (40.0, 465.0, None))

    def test_diagnose_looks_at_the_week_of_the_drive(self):
        # 2026-12-12: the Windows drive at 0.2 GB free, two programs crashed in that second; four days later Diagnose
        # read "34 GB free", and listed the two crashes with no word of the drive
        from hwblackbox import diagnose
        now = 1765000000.0
        low_t = now - 4 * DAY
        ts = [now - 5 * DAY + 60 * i for i in range(0, 7200, 5)]
        vals = [0.2 if abs(t - low_t) < 150 else 6.0 if abs(t - low_t) < 6 * 3600 else 34.0 for t in ts]
        self.assertEqual(diagnose.disk_spells([1, 2, 3], [20, 20, 20], 10), [])
        spells = diagnose.disk_spells(ts, vals, 10)
        self.assertEqual(len(spells), 1)
        self.assertEqual(spells[0]["lowest"], 0.2)
        self.assertAlmostEqual(spells[0]["under_s"], 12 * 3600, delta=900)
        spells[0].update(page_grew=18.3, writers=[("builder.exe", 5000)])
        d = {"now": now, "system_drive": "C:", "cfg": {"disk_warn_gb": 10},
             "status": {"pc": {"disks": [{"mount": "C:\\", "free_gb": 34.0, "total_gb": 465.0}]}},
             "disk_week": {"C:": (ts, vals), "X:": ([now - DAY, now], [2.7, 50.0])}, "disk_spells": spells,
             "records": [{"kind": "winevent", "source": "Application Error", "t": low_t + 20, "app": "guard.exe",
                          "inserts": ["guard.exe"]},
                         {"kind": "exit", "meaning": "crash (access violation)", "app": "Editor", "t": now - DAY,
                          "then": {"free_gb": 30.0, "commit_pct": 99.0, "ram_pct": 97}},
                         {"kind": "exit", "meaning": "crash (access violation)", "app": "Viewer", "t": now - 2 * DAY,
                          "then": {"free_gb": 30.0, "commit_pct": 40.0, "ram_pct": 50}}]}
        x = diagnose.Inputs(d)
        c = diagnose.check_disk(x)
        self.assertEqual(c["level"], "bad")
        self.assertTrue(c["summary"].startswith("C: ran out of space "), c["summary"])
        self.assertTrue(c["summary"].endswith("(0.2 GB free); 34 GB free now"))
        self.assertTrue(any("the page file grew by 18.3 GB then" in s for s in c["seen"]))
        self.assertTrue(any(s.startswith("X: was down to 2.7 GB free") for s in c["seen"]))
        self.assertTrue(any("page file grows" in a for a in c["advice"]))
        cr = diagnose.check_crashes(x)
        drive = [s for s in cr["seen"] if "almost full" in s][0]
        self.assertTrue(drive.startswith("1 of them came with the Windows drive almost full"), drive)
        self.assertIn("0.2 GB free: guard.exe", drive)                 # (from the disks log: recorded before 1.6.0)
        memory = [s for s in cr["seen"] if "out of memory to give" in s][0]
        self.assertIn("99 % of the memory and page file asked for: Editor", memory)
        self.assertNotIn("Viewer", drive + memory)
        self.assertIn("C: down to 0.2 GB free", " ".join(diagnose.week_lines(x)))
        # a drive that only ran low is a warning, though it has room now
        spells[0].update(lowest=6.0, page_grew=None, writers=[("builder.exe", 5000)])
        c = diagnose.check_disk(diagnose.Inputs(d))
        self.assertEqual((c["level"], c["summary"][:27]), ("warn", "C: was down to 6.0 GB free "))
        self.assertTrue(any("wrote the most then: builder.exe (4.9 GB)" in s for s in c["seen"]))

    # what each program wrote, and the PC at a crash ------------------------------------------------------------------

    def test_what_each_program_wrote(self):
        from unittest import mock
        from hwblackbox import programs, winapi
        from hwblackbox.winapi import Proc
        self.assertEqual(Proc("a.exe", 1, 1, 0.0, 0, 0).written, 0)       # (snapshots made before 1.6.0's field)
        t0 = time.time()
        old = t0 - 3600
        snap = lambda a, b: {10: Proc("builder.exe", 1, 1, old, 0, 300 * MB, a * MB),         # noqa: E731
                             11: Proc("builder.exe", 1, 1, old, 0, 300 * MB, b * MB),
                             20: Proc("quiet.exe", 1, 1, old, 0, 300 * MB, 5 * MB)}
        log = programs.ProgramLog(183)
        with mock.patch.object(programs, "interrupt_seconds", return_value=0.0):
            log.look(snap(1000, 50), now=0, wall=t0)
            log.look(snap(4000, 550), now=60, wall=t0 + 60)
            self.assertEqual(log.writers(180.0, 3), [("builder.exe", 3500.0)])       # (the minute under way)
            rows = {r[0]: r for r in log.minute()}
        self.assertEqual(rows["builder.exe"][9], 3500.0)
        self.assertEqual(rows["quiet.exe"][9], 0.0)
        self.assertEqual(rows[programs.ALL][9], 3500.0)
        self.assertEqual(log.writers(180.0, 3), [("builder.exe", 3500.0)])
        on_disk = {r[2]: r for r in programs.read_rows(programs.path_for(dt.date.today()))}
        self.assertEqual((len(on_disk["builder.exe"]), on_disk["builder.exe"][11]), (14, 3500.0))
        # the real snapshot carries it, and the memory's facts are there
        me = winapi.process_snapshot()[os.getpid()]
        self.assertGreaterEqual(me.written, 0)
        m = winapi.memory_now()
        self.assertTrue(0 < m["ram_pct"] <= 100 and 0 < m["commit_pct"] <= 100 and m["page_gb"] >= 0, m)
        from hwblackbox.dashboard import server
        self.assertEqual(server.METRICS["write"], (11, "MB"))

    def test_the_pc_at_a_crash(self):
        from hwblackbox.watcher import Watcher
        c = Watcher.conditions()
        self.assertEqual(sorted(c), ["commit_pct", "free_gb", "ram_pct"])
        self.assertEqual(Watcher.conditions_text({"free_gb": 0.2, "ram_pct": 97, "commit_pct": 99.4}),
                         "the Windows drive had 0.2 GB free; 97 % of the memory was in use; programs had asked for 99 "
                         "% of what Windows can give (the memory and the page file)")
        self.assertEqual(Watcher.conditions_text(None), "")

    # problems as records --------------------------------------------------------------------------------------------

    def test_problems_are_records(self):
        import types
        from hwblackbox import service
        from hwblackbox.dashboard.server import describe
        svc = types.SimpleNamespace(jrnl=Recorder(), problem_since={}, problem_text={})
        note = lambda problems, at: service.Service.note_problems(svc, problems, now=at)       # noqa: E731
        note(["C: has only 9.5 GB free"], 1000.0)
        note(["C: has only 3.8 GB free"], 1060.0)                      # (the same problem, a minute on)
        note(["C: has only 3.8 GB free", "The port check failed: x"], 1120.0)
        note(["The port check failed: x"], 5000.0)
        note([], 5060.0)
        got = [(r["event"], r["text"], r.get("for_s")) for r in svc.jrnl.recs]
        self.assertEqual(got, [("started", "C: has only 9.5 GB free", None),
                               ("started", "The port check failed: x", None),
                               ("over", "C: has only 3.8 GB free", 4000),
                               ("over", "The port check failed: x", 3940)])
        e = describe(svc.jrnl.recs[0], 1000.0)
        self.assertEqual((e["text"], e["level"], e["group"]), ("Problem: C: has only 9.5 GB free", "bad", "monitor"))
        self.assertEqual(describe(svc.jrnl.recs[2], 5000.0)["text"],
                         "Problem over after 1 h 7 min: C: has only 3.8 GB free")

    # the power-offs' pattern --------------------------------------------------------------------------------------

    def test_did_the_change_stop_the_power_offs(self):
        import math
        from hwblackbox import diagnose
        from hwblackbox.util import iso_at
        now = 1765000000.0
        gaps = [1, 10, 26, 11, 2, 9, 16, 33, 3, 16]                    # (days: a desktop's, Aug to Dec 2026)
        times = [now - 150 * DAY]
        for g in gaps:
            times.append(times[-1] + g * DAY)
        offs = [{"went_down": iso_at(t), "gap_s": 11.0} for t in times]
        offs[2]["gap_s"] = 67000.0                                      # (one stayed off overnight)
        self.assertIsNone(diagnose.power_stats([], [], now))
        st = diagnose.power_stats(offs, [], now)
        self.assertEqual((st["n"], st["back_fast"], st["change"]), (11, 10, None))
        self.assertEqual([round(g / DAY) for g in st["gaps_s"]], [1, 10, 33])
        # a change the power-offs went on after: it didn't stop them
        mark = {"at": iso_at(times[6] + DAY), "text": "A BIOS setting"}
        st = diagnose.power_stats(offs, [mark, {"at": iso_at(now + DAY), "text": "not yet"}], now)
        self.assertEqual((st["change"]["text"], st["change"]["after"]), ("A BIOS setting", 4))
        self.assertIn("4 more, the first after 15 days. It didn't stop them", diagnose.power_lines(st, now)[1])
        # none since the last change, 28 days on: at their usual 12.7 days apart that's luck 1 time in 9
        later = times[-1] + 28 * DAY
        st = diagnose.power_stats(offs, [dict(mark, at=iso_at(times[-1] + 60), text="The memory's profile off",
                                              auto=True)], later)
        ch = st["change"]
        self.assertAlmostEqual(ch["mean_gap_s"] / DAY, 12.7, places=1)
        self.assertAlmostEqual(ch["luck"], math.exp(-28 / 12.7), places=2)
        self.assertAlmostEqual((ch["sure_at"] - ch["at"]) / DAY, 12.7 * math.log(20), places=0)
        line = diagnose.power_lines(st, later)[1]
        self.assertIn("28 days without one", line)
        self.assertIn("would happen by luck about 1 time in 9: not long enough to tell yet. By ", line)
        st = diagnose.power_stats(offs, [dict(mark, at=iso_at(times[-1] + 60))], times[-1] + 60 * DAY)
        self.assertIn("it looks like it worked", diagnose.power_lines(st, times[-1] + 60 * DAY)[1])
        # Diagnose: seconds are seconds (it said "off for 1 min" of a PC back in 11 s), with the pattern under them
        self.assertEqual((diagnose.short(11), diagnose.short(19.4), diagnose.short(600)), ("11 s", "19 s", "10 min"))
        setup_now = {"now": {"memory": {"speed": 3600, "type": "DDR4", "over_standard": True},
                             "bios": {"version": "F2", "date": "2021-07-13"}}}
        c = diagnose.check_power_offs(diagnose.Inputs({"now": now, "power_offs": offs, "milestones": [mark],
                                                       "setup": setup_now, "status": {"sensors": {}}}))
        self.assertTrue(any(s.endswith(": off for 11 s") for s in c["seen"]), c["seen"])
        self.assertTrue(any("from 1 day to 33 days apart, 10 days in the middle" in s for s in c["seen"]), c["seen"])
        self.assertTrue(any(s.startswith("11 since ") for s in c["seen"]))
        self.assertTrue(any("memory runs at 3600 MHz" in a for a in c["advice"]))
        self.assertTrue(any("BIOS is F2, from 2021" in a for a in c["advice"]))

    # the PC's setup -------------------------------------------------------------------------------------------------

    @staticmethod
    def smbios_table(speed=3600, configured=3600, kind=0x1A, size_mb=16384):
        import struct
        body = bytearray(0x22)
        body[0], body[1] = 17, 0x22
        struct.pack_into("<H", body, 0x0C, size_mb)
        body[0x12] = kind
        struct.pack_into("<H", body, 0x15, speed)
        body[0x17], body[0x1A] = 1, 2
        struct.pack_into("<H", body, 0x20, configured)
        empty = bytearray(0x22)
        empty[0], empty[1] = 17, 0x22                                   # (an empty slot: size 0)
        return (bytes([0, 5, 0, 0, 1]) + b"Vendor\0\0" + bytes(body) + b"Maker\0PART-3600\0\0" + bytes(empty) + b"\0\0" +
                bytes(body) + b"Maker\0PART-3600\0\0" + bytes([127, 4, 0, 0]) + b"\0\0")

    def test_the_pcs_setup_and_its_changes(self):
        from hwblackbox import diagnose, setup
        mods = setup.parse_smbios(self.smbios_table())
        self.assertEqual(mods, [{"gb": 16.0, "speed": 3600, "configured": 3600, "type": "DDR4", "maker": "Maker",
                                 "part": "PART-3600"}] * 2)
        m = setup.memory(mods)
        self.assertEqual((m["total_gb"], m["speed"], m["over_standard"]), (32.0, 3600, True))
        self.assertEqual(setup.memory_text(m), "2 x 16 GB DDR4 at 3600 MHz")
        self.assertFalse(setup.memory(setup.parse_smbios(self.smbios_table(3600, 2133)))["over_standard"])
        self.assertIsNone(setup.memory(setup.parse_smbios(self.smbios_table(6000, 6000, 0x22)))["over_standard"])
        self.assertEqual(setup.parse_smbios(b"\x11\x03"), [])              # (a damaged table reads as nothing)
        self.assertIsNone(setup.memory([]))
        # this PC's own reads without failing (whatever it has)
        self.assertEqual(sorted(setup.read()), ["bios", "graphics", "memory", "windows"])
        first = {"bios": {"version": "F2", "date": "2021-07-13", "board": "Example B550"}, "memory": m,
                 "graphics": [{"name": "Example GPU", "driver": "32.0.1"}], "windows": "build 28120.3722"}
        rec, path = Recorder(), os.path.join(paths.P.state, "setup.json")
        self.assertEqual(setup.check(rec, path, reader=lambda: first, now="2026-12-01T10:00:00-05:00"), [])
        self.assertEqual([r["event"] for r in rec.recs], ["recorded"])
        self.assertEqual(setup.check(rec, path, reader=lambda: first), [])                   # (nothing changed)
        second = dict(first, bios={"version": "F5h", "date": "2026-10-02", "board": "Example B550"},
                      memory=setup.memory(setup.parse_smbios(self.smbios_table(3600, 2133))),
                      graphics=[{"name": "Example GPU", "driver": "32.0.2"}], windows=None)   # (one unreadable now)
        found = setup.check(rec, path, reader=lambda: second, now="2026-12-16T09:00:00-05:00")
        self.assertEqual([c[0] for c in found], ["bios", "memory", "graphics driver"])
        self.assertEqual(rec.recs[-3]["text"], "The BIOS changed: F5h (2026-10-02), was F2 (2021-07-13)")
        self.assertEqual(rec.recs[-2]["text"], "The memory's setup changed: 2 x 16 GB DDR4 at 2133 MHz, was 2 x 16 GB "
                                               "DDR4 at 3600 MHz")
        self.assertEqual(setup.load(path)["now"]["windows"], "build 28120.3722")              # (kept: not a change)
        marks = setup.marks(path)
        self.assertEqual([(k["at"], k["auto"]) for k in marks], [("2026-12-16T09:00:00-05:00", True)] * 2)   # (not the driver)
        lines = setup.summary(setup.load(path)["now"])
        self.assertEqual(lines[0], "BIOS F5h (2026-10-02), Example B550")
        self.assertEqual(lines[1], "Memory: 2 x 16 GB DDR4 at 2133 MHz: a standard speed")
        from hwblackbox.dashboard.server import describe
        e = describe(rec.recs[-3], 0)
        self.assertEqual((e["level"], e["group"]), ("warn", "hardware"))
        # Diagnose: the setup, with a change of the last 30 days
        now = parse_epoch("2026-12-17T09:00:00-05:00")
        c = diagnose.check_setup(diagnose.Inputs({"now": now, "setup": setup.load(path)}))
        self.assertEqual((c["level"], c["summary"][:30]), ("info", "3 changes in the last 30 days:"))
        c = diagnose.check_setup(diagnose.Inputs({"now": now + 40 * DAY, "setup": setup.load(path)}))
        self.assertEqual((c["level"], c["summary"]), ("ok", "BIOS F5h (2026-10-02); memory 2 x 16 GB DDR4 at 2133 MHz"))
        self.assertIsNone(diagnose.check_setup(diagnose.Inputs({"now": now})))

    # the user's own marks, and the page ---------------------------------------------------------------------------

    def test_marking_a_change_from_the_page(self):
        from unittest import mock
        from hwblackbox import setup
        from hwblackbox.dashboard import server
        from hwblackbox.util import write_json
        mine = os.path.join(paths.P.sessions, "S-1-5-21-1-2-3-1001")
        os.makedirs(mine)
        write_json(paths.P.config, {"dashboard": {"milestones": [{"at": "2026-10-08T19:03:00", "text": "By hand"}]}})
        write_json(paths.P.setup, {"now": {}, "changes": [
            {"at": "2026-11-01T08:00:00-05:00", "what": "bios", "text": "The BIOS changed: F5h, was F2"},
            {"at": "2026-11-02T08:00:00-05:00", "what": "windows", "text": "Windows was updated"}]})
        with mock.patch.object(server, "my_folder", return_value=mine):
            self.assertEqual(server.post_milestone({"text": "  "}), {"error": "Say what changed"})
            self.assertIn("error", server.post_milestone({"text": "x", "at": time.time() + 86400}))
            self.assertIn("error", server.post_milestone({"text": "x", "at": "yesterday"}))
            got = server.post_milestone({"text": "The  memory's profile\noff " + "x" * 300,
                                         "at": parse_epoch("2026-12-16T09:00:00-05:00")})
            marks = got["milestones"]
            self.assertEqual([m["text"][:24] for m in marks], ["By hand", "The BIOS changed: F5h, w",
                                                               "The memory's profile off"])
            self.assertEqual((marks[1].get("auto"), len(marks[2]["text"]), bool(marks[2]["mine"])), (True, 140, True))
            self.assertEqual(server.api_overview({})["milestones"], marks)
            self.assertIn("error", server.post_milestone_remove({"id": "nope"}))
            left = server.post_milestone_remove({"id": marks[2]["mine"]})["milestones"]
            self.assertEqual(len(left), 2)
        with mock.patch.object(server, "my_folder", return_value=None):
            self.assertIn("error", server.post_milestone({"text": "x"}))
        for path in ("/api/milestones/add", "/api/milestones/remove", "/api/settings/change"):
            self.assertIn(path, server.POSTS)
        from hwblackbox import update
        self.assertEqual(update.ELEVATED["settings"], "settings")       # (a fixed command: nothing from the page)
        self.assertEqual(setup.MILESTONE, ("bios", "memory"))

    def test_a_port_open_briefly_is_one_line(self):
        from hwblackbox.dashboard import server
        ev = lambda t, event, port, pid=7: server.describe(                                         # noqa: E731
            {"kind": "port", "event": event, "addr": "127.0.0.1:%d" % port, "exe": "node.exe", "pid": pid}, t)
        events = [ev(100, "open", 8000), ev(110, "open", 9000), ev(145, "closed", 8000),
                  ev(5000, "closed", 9000), ev(6000, "closed", 7000)]
        out = server.merge_brief_ports(events)
        self.assertEqual([e["text"] for e in out], ["Port 127.0.0.1:9000 open: node.exe",
                                                    "Port 127.0.0.1:8000 was open for 45 s: node.exe",
                                                    "Port 127.0.0.1:9000 closed: node.exe",
                                                    "Port 127.0.0.1:7000 closed: node.exe"])

    def test_the_update_told_again_and_the_weeks_summary(self):
        from unittest import mock
        from hwblackbox import notify
        folder = os.path.join(paths.P.sessions, "me")
        os.makedirs(folder)
        sent, t = [], [1765000000.0]
        with mock.patch.object(notify.time, "time", side_effect=lambda: t[0]):
            n = notify.Notifier(folder, 9070, send=lambda *a: sent.append(a), clock=lambda: t[0])
            st = {"problems": [], "attributes": {}}
            self.assertEqual(n.check(st), [])                             # (the first look)
            self.assertFalse(n.weekly_due())                              # (the first week starts now)
            offer = {"version": "9.9.9"}
            t[0] += 60
            self.assertEqual(n.check(st, offer=offer), ["HW Blackbox 9.9.9 is out"])
            t[0] += 6 * 86400
            self.assertEqual(n.check(st, offer=offer), [])
            t[0] += 86400 + 60
            self.assertEqual(n.check(st, offer=offer), ["HW Blackbox 9.9.9 is still waiting"])
            t[0] += 3600
            self.assertEqual(n.check(st, offer=offer), [])                # (and not again for a week)
            # the week's summary: due after a week, shown when there's something in it
            self.assertTrue(n.weekly_due())
            t[0] += 700                                                   # (past the ration's ten minutes)
            self.assertEqual(n.weekly(["1 power-off (the last Mon 14 Dec 07:56)", "6 program crashes (a.exe)"]),
                             ["HW Blackbox: the last 7 days"])
            self.assertEqual(sent[-1][1], "1 power-off (the last Mon 14 Dec 07:56); 6 program crashes (a.exe)")
            self.assertFalse(n.weekly_due())
            t[0] += 7 * 86400 + 1
            self.assertTrue(n.weekly_due())
            self.assertEqual(n.weekly([]), [])                            # (a quiet week: nothing shown)
            self.assertFalse(n.weekly_due())
        self.assertIn("weekly", notify.KINDS)
        # what survives a restart of the agent
        n2 = notify.Notifier(folder, 9070, send=lambda *a: sent.append(a), clock=lambda: t[0])
        self.assertEqual(n2.seen.get("update"), "9.9.9")
        self.assertIsInstance(n2.seen.get("weekly_at"), float)

    def test_the_settings_window(self):
        from hwblackbox import settingsmenu
        from hwblackbox.util import read_json, write_json
        write_json(paths.P.config, {"disk_warn_gb": 10, "home_assistant": {"enabled": True}})
        said, restarted = [], []

        def run(*typed):
            keys = iter(typed)
            return settingsmenu.menu(read=lambda prompt: next(keys), say=said.append, path=paths.P.config,
                                     restart=lambda: restarted.append(1))
        self.assertEqual(run("1", "15", ""), 0)                            # (a drive limit: live, no restart)
        cfg = read_json(paths.P.config)
        self.assertEqual((cfg["disk_warn_gb"], cfg["home_assistant"]), (15, {"enabled": True}))
        self.assertEqual((said[-1], restarted), ("The service takes them within a minute.", []))
        run("1", "lots", "99", "")
        self.assertTrue(any(s.startswith("Not changed: ") for s in said))
        self.assertIn("That isn't one of the numbers.", said)
        self.assertEqual(read_json(paths.P.config)["disk_warn_gb"], 15)
        run("5", "30", "", "y")                                            # (the UPS's limit: the service restarts)
        self.assertEqual((read_json(paths.P.config)["ups"]["lost_problem_min"], restarted), (30, [1]))
        run("9", "a", "notepad.exe", "", "", "n")                          # (the watch list: an app added)
        watch = read_json(paths.P.config)["watch"]
        self.assertEqual(watch[-1], {"exe": "notepad.exe", "label": "notepad.exe"})
        self.assertEqual(len(watch), 3)
        run("9", "a", "C:\\evil\\x.exe", "")
        run("9", "2", "")                                                  # (HW Blackbox's own agent stays)
        self.assertEqual(len(read_json(paths.P.config)["watch"]), 3)
        self.assertEqual(restarted, [1])
        run("")
        self.assertEqual(said[-1], "Nothing was changed.")
        view = settingsmenu.view(config.load())
        self.assertEqual([r["value"] for r in view["rows"][:5]], [15, 2, 10, 5, 30])
        self.assertEqual(view["watch"][-1], "notepad.exe")
        self.assertEqual(config.defaults()["disk_full_gb"], 2)
        for key in ("disk_full_gb", "disk_warn_other_gb"):
            self.assertIn(key, config.LIVE)

    def test_the_page(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "hwblackbox", "dashboard", "index.html"), encoding="utf-8") as f:
            page = f.read()
        # the look is set before anything is drawn, dark unless chosen; the light one has every colour of its own
        self.assertLess(page.index('localStorage.getItem("theme")'), page.index("<style>"))
        self.assertIn(':root[data-theme="light"] {', page)
        self.assertIn('lsSet("theme", pick.dataset.themePick); location.reload();', page)
        dark = page[page.index("const COLORS = ["):page.index("].map(tc);")]
        light = page[page.index("const LIGHT = {"):page.index("const tc = ")]
        for color in dark[dark.index("[") + 1:].replace('"', "").split(","):
            self.assertIn('"%s":' % color.strip(), light)
        # the Power tab's mark, Processes' "Written", Settings' window
        for piece in ('markChange("/api/milestones/add"', '"/api/milestones/remove"', 'post("/api/settings/change")',
                      '<button data-m="write">Written</button>', "overview.power_pattern", 'data-unmark="'):
            self.assertIn(piece, page)


class NewIn161Test(TempData):
    """1.6.1, from the 2026-12-27 review of 1.6.0's own logs: a PC that went to sleep and never woke isn't a power-off;
    "I did this"; warnings the ration swallowed; more processes aren't a leak; who wrote it, by script; ports that
    pushed everything else off the Events tab."""

    # Windows' record of 2026-12-26 (the button's time made up), and of an ordinary power-off
    SLEPT = {"BugcheckCode": "0", "SleepInProgress": "4", "LongPowerButtonPressDetected": "false"}

    def setUp(self):
        super().setUp()
        from hwblackbox.dashboard import server
        server._cache.clear()
        server.WHY_41.clear()

    @staticmethod
    def filetime(t):
        return str(int((t + 11644473600) * 1e7))

    # how it went off --------------------------------------------------------------------------------------------------

    def test_a_short_press_that_put_it_to_sleep_isnt_a_forced_power_off(self):
        from hwblackbox.poweroff import why_41
        t = dt.datetime(2026, 12, 26, 14, 31, 3).timestamp()
        self.assertEqual(why_41(dict(self.SLEPT, PowerButtonTimestamp=self.filetime(t))),
                         "it had gone to sleep (the power button was pressed at 14:31:03) and didn't come back from it")
        self.assertEqual(why_41(dict(self.SLEPT, PowerButtonTimestamp="0")),
                         "it had gone to sleep and didn't come back from it")
        # held down: when Windows says so, asleep or not; a press without a word on how long; Windows without the field
        self.assertEqual(why_41(dict(self.SLEPT, LongPowerButtonPressDetected="true")),
                         "the power button was held down (a forced power-off)")
        self.assertEqual(why_41({"PowerButtonTimestamp": self.filetime(t), "LongPowerButtonPressDetected": "false"}),
                         "the power button was pressed at 14:31:03, just before: held down, most likely (a forced "
                         "power-off)")
        self.assertEqual(why_41({"PowerButtonTimestamp": self.filetime(t)}),
                         "the power button was held down (a forced power-off)")

    def slept_report(self, data41):
        """The report of a PC that went to sleep at 14:31:05 and started again 35 minutes later."""
        from unittest import mock
        from hwblackbox import events, poweroff, ups
        from hwblackbox.util import iso_at
        boot = dt.datetime.now().replace(microsecond=0)
        b = boot.timestamp()
        down = b - 2100
        day = lambda t: time.strftime("%Y%m%d", time.localtime(t))                                # noqa: E731
        with open(os.path.join(paths.P.logs, "flight_%s.csv" % day(down)), "w", encoding="utf-8") as f:
            f.write("timestamp,a\n" + "".join("%s,1\n" % iso_at(down - s) for s in (15, 10, 5, 0)))
        with open(os.path.join(paths.P.logs, "events_%s.jsonl" % day(down)), "w", encoding="utf-8") as f:
            for t, rec in ((down - 7, {"kind": "power", "event": "going to sleep"}), (down - 6, {"kind": "mem"}),
                           (down - 6, {"kind": "port", "event": "closed"})):
                f.write(json.dumps(dict({"ts": iso_at(t, ms=True)}, **rec)) + "\n")
        now41 = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(b + 2))
        said = []

        def ups_report(before, last, boot_, **kw):
            said.append(kw.get("why"))
            return "", ""
        with mock.patch.object(events, "newest_event", lambda log, q: (now41, data41)), \
                mock.patch.object(ups, "report", ups_report), \
                mock.patch.object(poweroff, "_wevtutil", lambda q, n: "Event[0]\n"):
            name = poweroff.check(boot=boot, now=boot + dt.timedelta(seconds=20)).rpartition("->")[2].strip()
        with open(os.path.join(paths.P.incidents, name), encoding="utf-8") as f:
            return name, f.read(), said

    def test_the_report_knows_it_was_asleep(self):
        from hwblackbox.dashboard import server
        from hwblackbox.util import read_json
        # Windows' 41 record says nothing: the service's own record of the sleep does (it came before a memory line)
        name, text, said = self.slept_report({"BugcheckCode": "0"})
        self.assertRegex(text, r"Last record:  \S+ \S+ power \(it was going to sleep\)")
        self.assertIn("Why:          it had gone to sleep and didn't come back from it  (Windows' own notice as it went)",
                      text)
        self.assertEqual(said, ["it had gone to sleep and didn't come back from it"])
        self.assertIn("gone to sleep", read_json(paths.P.last_incident)["why"])
        p = server.power_offs()[0]
        self.assertEqual((p["report"], p["cause"], p["counts"], p["mine"]), (name, "sleep", False, False))

    def test_an_old_reports_held_down_is_asked_again(self):
        from unittest import mock
        from hwblackbox import poweroff
        from hwblackbox.dashboard import server
        from hwblackbox.ups import LOST_INSIDE
        name = "incident_20261226_150603.txt"
        with open(os.path.join(paths.P.incidents, name), "w", encoding="utf-8") as f:
            f.write("HW Blackbox: power-off report\n\nBooted at:    2026-12-26 15:06:03-05:00, after a shutdown\n"
                    "Went down:    2026-12-26 14:31:12.741-05:00  (the last)\nWhy:          the power button was held down "
                    "(a forced power-off)  (Windows' Kernel-Power 41 record)\n"
                    "UPS:          on wall power: its battery read 100 %, fully charged" + LOST_INSIDE + "\n")
        slept = "it had gone to sleep and didn't come back from it"
        with mock.patch.object(poweroff, "why_near", return_value=slept) as near:
            p = server.power_offs()[0]
            server.power_offs()
        self.assertEqual((p["why"], p["cause"], near.call_count), (slept, "sleep", 1))
        self.assertTrue(p["ups"].endswith("fully charged: it didn't run on battery"), p["ups"])   # (nothing blamed)
        server.WHY_41.clear()
        with mock.patch.object(poweroff, "why_near", return_value=""):            # (Windows no longer has the record)
            self.assertEqual(server.power_offs()[0]["cause"], "button")
        # an older report, named by a record written minutes after the boot: Windows' own is looked for further back
        os.remove(os.path.join(paths.P.incidents, name))
        with open(os.path.join(paths.P.incidents, "incident_20260821_182019.txt"), "w", encoding="utf-8") as f:
            f.write("an old report\n")
        with mock.patch.object(poweroff, "why_near", return_value=slept) as near:
            server.power_offs()
        self.assertEqual(near.call_args.kwargs, {"early": 15})

    def test_what_the_ups_says_when_the_cause_is_known_or_it_was_long(self):
        from hwblackbox import ups
        rows = [{"t": 1000.0, "timestamp": "2026-12-26T14:31:05.212-05:00", "on_battery": "0", "input_v": "119.0",
                 "output_v": "119.0", "load_pct": "20"}]
        full = {"charge_pct": 100, "flags": {"fully charged": True}}
        self.assertTrue(ups.verdict(rows, [], 1004.0, full, gap=15).endswith(ups.LOST_INSIDE))
        self.assertTrue(ups.verdict(rows, [], 1004.0, full, gap=15, why="Windows crashed: x").endswith(ups.LOST_INSIDE))
        self.assertTrue(ups.verdict(rows, [], 1004.0, full, gap=15, why="it had gone to sleep").endswith(
            "fully charged: it didn't run on battery"))
        self.assertTrue(ups.verdict(rows, [], 1004.0, full, gap=2090).endswith(
            "fully charged, but with the PC off for 34 min 50 s it had time to charge again"))

    # the pattern, "I did this", and Diagnose ----------------------------------------------------------------------------

    def offs(self, now):
        from hwblackbox.util import iso_at
        slept = "it had gone to sleep (the power button was pressed at 14:31:03) and didn't come back from it"
        made = [(60, 11, None, False), (47, 12, None, False), (33, 9, None, False), (20, 19, None, False),
                (18, 3600, None, True), (12, 40, "the power button was held down (a forced power-off)", False),
                (1, 2090, slept, False)]
        return [{"went_down": iso_at(now - d * DAY), "gap_s": g, "why": why, "mine": mine} for d, g, why, mine in made]

    def test_what_counts(self):
        from hwblackbox import diagnose
        now = 1766000000.0
        offs = self.offs(now)
        self.assertEqual([diagnose.cause_of(p) for p in offs], ["none"] * 5 + ["button", "sleep"])
        st = diagnose.power_stats(offs, [], now)
        self.assertEqual((st["n"], st["back_fast"], round(st["since_last_s"] / DAY)), (4, 4, 20))
        self.assertEqual(st["left_out"], {"mine": 1, "button": 1, "sleep": 1})
        self.assertEqual(diagnose.power_lines(st, now)[-1],
                         "Not counted: 1 that had gone to sleep and didn't come back, 1 with the power button held down, "
                         "1 you marked as your own doing")
        x = diagnose.Inputs({"now": now, "power_offs": offs, "status": {"sensors": {}}, "setup": {"now": {
            "memory": {"speed": 3600, "type": "DDR4", "over_standard": True}}}})
        c = diagnose.check_power_offs(x)
        self.assertEqual((c["level"], c["summary"]), ("warn", "2 in the last 30 days"))      # (none this week)
        self.assertTrue(any("Held down on the power button" in a for a in c["advice"]))
        w = diagnose.check_wake(x)
        self.assertEqual(w["level"], "warn")
        self.assertTrue(w["summary"].startswith("It went to sleep and didn't come back "))
        self.assertIn("back on after 35 min", w["seen"][0])
        self.assertTrue(any("puts this PC to sleep" in a for a in w["advice"]))
        self.assertTrue(any("on a profile now (3600 MHz)" in a for a in w["advice"]))
        self.assertEqual(diagnose.week_lines(x), ["it didn't wake from sleep once"])
        self.assertIn("wake", [k["id"] for k in diagnose.run({"now": now, "power_offs": offs})["checks"]])
        # marked as the user's own: gone from both; and long ago: nothing to say
        offs[-1]["mine"] = True
        self.assertIsNone(diagnose.check_wake(diagnose.Inputs({"now": now, "power_offs": offs})))
        offs[-1]["mine"] = False
        self.assertIsNone(diagnose.check_wake(diagnose.Inputs({"now": now + 40 * DAY, "power_offs": offs})))

    def test_i_did_this(self):
        from unittest import mock
        from hwblackbox.dashboard import server
        name = "incident_20261214_075645.txt"
        report = os.path.join(paths.P.incidents, name)
        with open(report, "w", encoding="utf-8") as f:
            f.write("Booted at:    2026-12-14 07:56:45-05:00, after\nWent down:    2026-12-14 07:56:26.301-05:00  (x)\n")
        with open(report, "rb") as f:
            before = f.read()
        mine = os.path.join(paths.P.sessions, "S-1-5-21-1-2-3-1001")
        os.makedirs(mine)
        with mock.patch.object(server, "my_folder", return_value=mine), \
                mock.patch.object(server.poweroff, "why_near", return_value=""):
            for bad in ({"report": "../config.json", "on": True}, {"report": "incident_20200101_000000.txt", "on": True},
                        {"report": name, "on": "yes"}, {"report": name + "\n", "on": True}, {}):
                self.assertIn("error", server.post_power_off_mine(bad), bad)
            self.assertTrue(server.power_offs()[0]["counts"])
            self.assertEqual(server.post_power_off_mine({"report": name, "on": True}), {"ok": True})
            p = server.power_offs()[0]
            self.assertEqual((p["mine"], p["counts"]), (True, False))
            self.assertEqual(server.post_power_off_mine({"report": name, "on": False}), {"ok": True})
            self.assertTrue(server.power_offs()[0]["counts"])
        with mock.patch.object(server, "my_folder", return_value=None):
            self.assertIn("error", server.post_power_off_mine({"report": name, "on": True}))
        with open(report, "rb") as f:
            self.assertEqual(f.read(), before)                               # (the report itself isn't touched)
        self.assertIn("/api/poweroffs/mine", server.POSTS)

    # the notifications ------------------------------------------------------------------------------------------------

    def notifier(self, now, sent):
        from hwblackbox import notify
        folder = os.path.join(paths.P.sessions, "n%d" % len(os.listdir(paths.P.sessions)))
        os.makedirs(folder)
        n = notify.Notifier(folder, 9070, send=lambda t, b, link: sent.append((t, b)), clock=lambda: now[0])
        n.check({"problems": []})
        return n

    def test_almost_full_isnt_swallowed_by_the_ration(self):
        # 2026-12-23, as it was: the second warning came a minute after the first, and was never told
        now, sent = [1766000000.0], []
        n = self.notifier(now, sent)
        fast = "C: is filling up fast: 12.0 GB gone in 59 min; at that rate it's under 10 GB free in about 2 min"
        full = "C: is almost full: 0.2 GB free. Programs fail when it runs out"
        for text, looks in ((fast, 4), (full, 4)):
            for _ in range(looks):
                n.check({"problems": [text]})
                now[0] += 30
        self.assertEqual([b for _t, b in sent], [fast, full])

    def test_what_the_ration_held_back_is_told_later(self):
        now, sent = [1766000000.0], []
        n = self.notifier(now, sent)
        both = {"problems": ["The port check failed: x", "The sensors aren't logging (last sample 3 min ago)"]}
        for _ in range(4):
            n.check(both)
            now[0] += 30
        self.assertEqual(len(sent), 1)                                        # (one of a kind every 10 minutes)
        now[0] += 600
        n.check(both)
        self.assertEqual([b for _t, b in sent], both["problems"])
        now[0] += 700
        self.assertEqual(n.check(both), [])                                   # (each told once)
        # the UPS: back on wall power within the minute is still told; and only its newest news
        ups = lambda i, title: {"problems": [], "ups": {"notice": {"n": i, "at": "x", "title": title, "body": ""}}}  # noqa: E731
        self.assertEqual(n.check(ups(1, "The UPS is on battery")), ["The UPS is on battery"])
        now[0] += 20
        self.assertEqual(n.check(ups(2, "The wall power is back")), [])
        now[0] += 45
        self.assertEqual(n.check(ups(2, "The wall power is back")), ["The wall power is back"])
        now[0] += 700
        self.assertEqual(n.check(ups(2, "The wall power is back")), [])

    def test_an_unread_ups_is_told_again_each_day(self):
        from hwblackbox import notify
        now, sent = [1766000000.0], []
        n = self.notifier(now, sent)
        st = {"problems": ["The UPS isn't being read: its USB cable is unplugged, or it's turned off (since 22 Dec 18:32). "
                           "A power-off now would have no UPS reading", "The port check failed: x"]}
        for _ in range(int(3 * 86400 / 600)):
            n.check(st)
            now[0] += 600
        titles = [t for t, b in sent if "UPS" in b]
        self.assertEqual(titles, ["HW Blackbox: a problem"] + ["HW Blackbox: still a problem"] * 2)
        self.assertEqual(len([1 for t, b in sent if "port check" in b]), 1)         # (the others: once)
        # a restart of the agent keeps count of the day
        n2 = notify.Notifier(n.folder, 9070, send=lambda t, b, link: sent.append((t, b)), clock=lambda: now[0])
        k = len(sent)
        for _ in range(4):
            n2.check(st)
            now[0] += 60
        self.assertEqual(len(sent), k)

    def test_a_length_of_time_is_one_measurement(self):
        from hwblackbox.notify import problem_key as key
        t = "C: is filling up fast: %s GB gone in %s; at that rate it's under 10 GB free in about %s. python.exe wrote the most"
        self.assertEqual(key(t % ("10.2", "57 min", "56 min")), key(t % ("10.4", "1 h 00 min", "1 h 05 min")))
        self.assertEqual(key("(last sample 45 s ago)"), key("(last sample 3 min ago)"))
        self.assertEqual(key("waiting 1 day"), key("waiting 2 days"))
        self.assertEqual(key(key(t % ("1", "57 min", "5 min"))), key(t % ("1", "57 min", "5 min")))    # (kept keys)
        self.assertEqual(key("gone in # h # min"), key("gone in 57 min"))                            # (1.6.0's)
        for a, b in (("Port 8080 is held", "Port 8081 is held"), ("disk 1 failed", "disk 2 failed")):
            self.assertNotEqual(key(a), key(b))
        self.assertEqual(key("5 small things in 10 sensors"), "5 small things in 10 sensors")         # (not units)

    def test_it_didnt_wake_says_so(self):
        now, sent = [1766000000.0], []
        n = self.notifier(now, sent)
        n.check({"problems": [], "last_dirty_shutdown": {"incident": "incident_20261226_150603.txt",
                                                         "why": "it had gone to sleep and didn't come back from it"}})
        self.assertEqual(sent[0][0], "The PC didn't come back from sleep")

    # programs ---------------------------------------------------------------------------------------------------------

    def growth(self, rows):
        from hwblackbox import diagnose
        now = 1766000000.0
        t0 = now - 20 * 3600
        made = []
        for i in range(0, 1200, 5):
            mem, n, big = rows(i / 1200.0)
            made.append((t0 + i * 60, 60.0, "app.exe", 1.0, mem, 0.0, 0.0, n, 7, big, "x" if big else None, 0.0, None, None))
        x = diagnose.Inputs({"now": now, "programs": made})
        return [c["id"] for c in diagnose.check_memory(x) if c["level"] != "ok"]

    def test_more_of_them_open_isnt_a_leak(self):
        self.assertEqual(self.growth(lambda f: (1600 + 2600 * f, round(8 + 13 * f), None)), [])     # (as on 12-27)
        self.assertEqual(self.growth(lambda f: (1600 + 2600 * f, 8, None)), ["memory:app.exe"])     # (the same 8)
        self.assertEqual(self.growth(lambda f: (900 + 9000 * f, round(8 + 4 * f), None)), ["memory:app.exe"])
        # more of them, and one alone holds a GB or more: it may be that one
        self.assertEqual(self.growth(lambda f: (900 + 1900 * f, round(4 + 20 * f), 77 if f > .5 else None)),
                         ["memory:app.exe"])

    def test_a_local_ai_model_fills_the_card_on_purpose(self):
        from hwblackbox import diagnose
        now = 1766000000.0
        ts = [now - 7200 + 5 * i for i in range(1440)]

        def check(prog):
            row = lambda name, vram: (ts[0], 60.0, name, 1.0, 500.0, vram, 5.0, 1, 7, None, None, 0.0, None, None)  # noqa: E731
            return diagnose.check_vram(diagnose.Inputs({
                "now": now, "flight_t": ts, "flight": {"gpu_vram_mb": [11800.0] * len(ts)},
                "sensors": [{"id": "Nvml/gpu_vram_total_mb", "value": 12288.0}],
                "programs": [row(prog, 9900.0), row("dwm.exe", 800.0)]}))
        c = check("llama-server.exe")
        self.assertEqual(c["level"], "info")
        self.assertTrue(c["summary"].endswith(": mostly a local AI model"))
        self.assertEqual(check("Game.exe")["level"], "warn")

    def test_the_script_that_wrote_it(self):
        from unittest import mock
        from hwblackbox import programs
        from hwblackbox.programs import named, script_of
        from hwblackbox.winapi import Proc
        for cmd, want in ((r"C:\work\build.py --all", "build.py"), (r'"C:\my work\run it.js" x', "it.js"),
                          ("-m pytest tests", "-m pytest"), (r"-I app.py (in C:\work)", "app.py"),
                          ("--config=a.json", None), ("", None), (None, None)):
            self.assertEqual(script_of(cmd), want, cmd)
        self.assertEqual((named("python.exe", r"C:\w\build.py"), named("a.exe", None)), ("python.exe (build.py)", "a.exe"))
        t0 = time.time()
        old = t0 - 3600
        snap = lambda a, b: {10: Proc("python.exe", 1, 1, old, 0, 50 * MB, a * MB),              # noqa: E731
                             11: Proc("python.exe", 1, 1, old, 0, 50 * MB, b * MB),
                             20: Proc("quiet.exe", 1, 1, old, 0, 300 * MB, 5 * MB)}
        log = programs.ProgramLog(183)
        with mock.patch.object(programs, "interrupt_seconds", return_value=0.0), \
                mock.patch.object(programs, "command_of", side_effect=lambda pid: r"C:\w\job%d.py" % pid) as cmd_of:
            log.look(snap(0, 0), now=0, wall=t0)
            log.look(snap(150, 3000), now=30, wall=t0 + 30)
            self.assertEqual(log.writers(180.0, 1), [("python.exe (job11.py)", 3150.0)])         # (the minute under way)
            log.look(snap(190, 6000), now=60, wall=t0 + 60)
            rows = {r[0]: r for r in log.minute()}
        self.assertEqual([c.args[0] for c in cmd_of.call_args_list], [11])            # (once, and only the big writer)
        self.assertEqual(rows["python.exe"][9:], (6190.0, 11, r"C:\w\job11.py"))
        self.assertEqual(rows["quiet.exe"][10:], (None, None))
        self.assertEqual(log.writers(180.0, 1), [("python.exe (job11.py)", 6190.0)])
        path = programs.path_for(dt.date.today())
        with open(path, "a", encoding="utf-8") as f:                                  # (a row of 1.6.0's)
            f.write("%s,60.0,old.exe,1.0,250.0,,,1,42,,,77.5\n" % dt.datetime.now().isoformat(timespec="seconds"))
        disk = {r[2]: r for r in programs.read_rows(path)}
        self.assertEqual(disk["python.exe"][11:], (6190.0, 11, r"C:\w\job11.py"))
        self.assertEqual(disk["old.exe"][11:], (77.5, None, None))

    def test_the_watched_apps_memory_is_written_when_it_changes(self):
        import types
        from unittest import mock
        from hwblackbox import watcher
        jr = Recorder()
        w = watcher.Watcher(jr, {"watch": []}, None, None)
        app = types.SimpleNamespace(exe="a.exe", pid=5, main=True, mem=500 * MB)
        w.tracked = {5: app}
        t = [1000.0]
        said = lambda: [r["private_mb"].get("a.exe/5") for r in jr.recs if r["kind"] == "mem"]            # noqa: E731
        with mock.patch.object(watcher.time, "monotonic", side_effect=lambda: t[0]), \
                mock.patch.object(watcher.psutil, "Process", side_effect=OSError):
            for mb in (500, 510, 520, 545, 560, 565):                          # (a tenth, and 32 MB, from the last said)
                app.mem = mb * MB
                w.sample_memory()
                t[0] += 60
            self.assertEqual(said(), [500, 560])
            t[0] += watcher.MEM_EVERY
            w.sample_memory()
            self.assertEqual(said(), [500, 560, 565])
            w.tracked = {5: app, 6: types.SimpleNamespace(exe="b.exe", pid=6, main=True, mem=9 * MB)}
            w.sample_memory()
            self.assertEqual(len(said()), 4)                                       # (another app: at once)

    # the Events tab and the page ----------------------------------------------------------------------------------------

    def test_ports_dont_push_the_rest_out(self):
        from hwblackbox.dashboard import server
        from hwblackbox.util import iso_at
        now = time.time()
        recs = [{"ts": iso_at(now - 50000 + i * 60), "kind": "port", "event": "closed", "addr": "127.0.0.1:%d" % (50000 + i),
                 "exe": "ai.exe", "pid": i} for i in range(300)]
        recs.insert(0, {"ts": iso_at(now - 60000), "kind": "setup", "event": "changed", "text": "The BIOS changed"})
        recs.insert(5, dict(recs[5], event="problem", problem="8080 is held by two"))
        for r in recs:
            day = r["ts"][:10].replace("-", "")
            with open(os.path.join(paths.P.logs, "events_%s.jsonl" % day), "a", encoding="utf-8") as f:
                f.write(json.dumps(r) + "\n")
        got = server.api_events({"hours": "24", "limit": "50"})
        texts = [e["text"] for e in got["events"]]
        self.assertEqual((len(texts), got["total"], got["ports_left_out"]), (50, 302, 252))
        self.assertEqual(texts[0], "The BIOS changed")
        self.assertTrue(any(t.startswith("Port problem: ") for t in texts))
        ports = server.api_events({"hours": "24", "limit": "50", "group": "ports"})
        self.assertEqual((len(ports["events"]), ports["total"]), (50, 301))
        self.assertEqual({e["group"] for e in ports["events"]}, {"ports"})

    def test_the_page(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "hwblackbox", "dashboard", "index.html"), encoding="utf-8") as f:
            page = f.read()
        for piece in ('post("/api/poweroffs/mine", {report: own.dataset.mine, on: !!own.dataset.on})', ">${p.mine ?",
                      'eGroup === "ports" ? "&group=ports" : ""', "eData.ports_left_out", "${esc(p.script)}",
                      "allPo.filter(p => p.counts !== false)"):
            self.assertIn(piece, page)


def parse_epoch(text):
    from hwblackbox.util import parse_iso
    return round(parse_iso(text), 3)


if __name__ == "__main__":
    unittest.main()
