r"""The Diagnose tab: checks over what HW Blackbox has recorded, each saying what it found and, when something is
wrong, what to do about it.

run(inputs) takes what the dashboard's server gathers (diagnose_inputs there: the status, the last day of the
5-second log and of the programs log, the last week of records, the power-offs, the screen changes) and returns
{"checks": [...], "counts": {...}}. A check is

  {"id", "title", "level": "ok" | "info" | "warn" | "bad", "summary": one line, "window": what it looked at,
   "seen": [what it found, line by line], "advice": [what to do], "link": "#a-tab" or None}

Nothing here reads files or asks Windows: it judges what it's given, so every rule can be tested with made-up data.
The thresholds are deliberately plain (a CPU at 95 °C, a rail 5 % off, a program a core flat out for half an hour),
so a finding can be checked by eye on the charts it links to."""
import bisect
import collections
import datetime as dt
import math
import re
import statistics

from .util import parse_iso

ORDER = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
DAY = 86400.0

# Windows' own programs, what they are, and what to do when one is busy or keeps growing. "busy_min": the minutes a
# core flat out in a day before it counts (Windows' programs should be close to idle; a scan or an update isn't).
FRESH_START = "Sign out and back in, or restart the PC: that starts it fresh."
RESTART_EXPLORER = ("Restart it: Task Manager → Processes → Windows Explorer → Restart. Open folder windows close; "
                    "nothing else is lost.")
GRAPHICS_DRIVER = ("If it comes back, update the graphics driver from NVIDIA's, AMD's or Intel's own site (not through "
                   "Windows Update).")
DRIVERS = "Update the chipset, network, storage, USB and audio drivers (from the PC's or the motherboard maker's site)."
KNOWN = {
    "dwm.exe": {"what": "Windows' Desktop Window Manager, which draws every window on the screen",
                "busy": [FRESH_START, GRAPHICS_DRIVER,
                         "It often follows a change of screens: a remote session starting or ending, a monitor "
                         "switched off or unplugged, a change of resolution or scaling."],
                "memory": [FRESH_START, GRAPHICS_DRIVER]},
    "explorer.exe": {"what": "Windows Explorer: the taskbar, Start, the desktop and folder windows",
                     "busy": [RESTART_EXPLORER, "Add-ons to Explorer (right-click menu entries, cloud-storage icons) "
                              "are a common cause: ShellExView (NirSoft, free) can turn them off one at a time."],
                     "memory": [RESTART_EXPLORER, "Add-ons to Explorer (right-click menu entries, cloud-storage "
                                "icons) are a common cause: ShellExView (NirSoft, free) can turn them off one at a "
                                "time."]},
    "System interrupts": {"what": "the processors' time on answering devices (interrupts and DPCs), which Windows "
                                  "charges to no program",
                          "busy": ["A driver or a device is the cause. " + DRIVERS,
                                   "Unplug USB devices one at a time to see if one of them is it.",
                                   "LatencyMon (free) names the driver."]},
    "System": {"what": "Windows' kernel and its drivers",
               "busy": ["Usually a driver. " + DRIVERS, "Process Explorer (Microsoft, free) shows which driver: "
                        "System → Properties → Threads, sorted by CPU."],
               "memory": ["Usually a driver. " + DRIVERS, "PoolMon (in the Windows Driver Kit) names the driver "
                          "holding the memory."]},
    "MsMpEng.exe": {"what": "Microsoft Defender, scanning files", "busy_min": 120,
                    "busy": ["Normal during a scan. If it's busy for hours every day, exclude folders whose files "
                             "change all the time (build output, virtual machine disks, game caches): Windows "
                             "Security → Virus & threat protection → Manage settings → Exclusions."]},
    "SearchIndexer.exe": {"what": "Windows Search, indexing files", "busy_min": 120,
                          "busy": ["Normal after many files change. If it never settles, rebuild the index: Control "
                                   "Panel → Indexing Options → Advanced → Rebuild."]},
    "svchost.exe": {"what": "a host for Windows services (many run inside it)",
                    "busy": ["Task Manager → Details → right-click svchost.exe with the pid above → Go to service(s): "
                             "that's the service.", "Restart the PC; if it comes back, look for a Windows update."]},
    "WmiPrvSE.exe": {"what": "WMI, which answers programs asking for information about the PC",
                     "busy": ["A program is asking over and over. Event Viewer → Applications and Services Logs → "
                              "Microsoft → Windows → WMI-Activity → Operational names it (ClientProcessId)."]},
    "TiWorker.exe": {"what": "Windows Update, installing updates", "busy_min": 180,
                     "busy": ["Normal while updates install: let it finish, then restart."]},
    "TrustedInstaller.exe": {"what": "Windows Update, installing updates", "busy_min": 180,
                             "busy": ["Normal while updates install: let it finish, then restart."]},
    "audiodg.exe": {"what": "Windows' audio engine",
                    "busy": ["Turn off audio enhancements (Settings → System → Sound → the device → Audio "
                             "enhancements: Off) and update the audio driver."]},
}
for _n in ("csrss.exe", "RuntimeBroker.exe", "ShellExperienceHost.exe", "StartMenuExperienceHost.exe", "SearchHost.exe",
           "ctfmon.exe", "sihost.exe", "taskhostw.exe", "fontdrvhost.exe", "WUDFHost.exe", "spoolsv.exe", "lsass.exe",
           "services.exe", "wininit.exe", "winlogon.exe", "smss.exe", "Registry", "Memory Compression",
           "SecurityHealthService.exe", "conhost.exe", "dllhost.exe"):
    KNOWN.setdefault(_n, {"what": "a part of Windows", "busy": [FRESH_START, "If it comes back, look for a Windows "
                                                                "update, and update the drivers."]})
BUSY_MIN = 30                   # minutes a core flat out in a day: a Windows program
BUSY_MIN_APP = 360              # ... any other program (a game, a render or a build is meant to: an evening's game
                                # isn't worth a note, six hours at full tilt might be)
GROWN_MB = 1024                 # a program's memory up by this much in a day, and at least doubled, and still there


# formatting -----------------------------------------------------------------------------------------------------------

def when(t, now):
    d = dt.datetime.fromtimestamp(t)
    return d.strftime("%H:%M") if 0 <= now - t < 20 * 3600 else "%s %d %s" % (d.strftime("%a"), d.day,
                                                                             d.strftime("%b %H:%M"))


def day_of(t):
    """A day, for a time ahead: "Fri 23 Jan"."""
    d = dt.datetime.fromtimestamp(t)
    return "%s %d %s" % (d.strftime("%a"), d.day, d.strftime("%b"))


def span(seconds):
    m = int(round(seconds / 60.0))
    if m < 60:
        return "%d min" % max(1, m)
    if m < 48 * 60:
        return "%d h" % (m // 60) + (" %d min" % (m % 60) if m % 60 else "")
    return "%d days" % round(m / 1440.0)


def short(seconds):
    """A length of time that may be seconds: "19 s", "4 min", "3 h 5 min". (span() says "1 min" for anything under
    90 s: until 1.6.0 a PC that came back by itself in 11 seconds read "off for 1 min".)"""
    return "%d s" % round(seconds) if seconds < 90 else span(seconds)


def mb(v):
    return "%.1f GB" % (v / 1024) if v >= 1024 else "%d MB" % round(v)


def disk_spells(ts, vals, limit, gap=900):
    """The stretches a drive's free space was under `limit`, from its log's times and values: [{"start", "end",
    "lowest", "lowest_t", "under_s"}]. Two stretches less than `gap` seconds apart are one."""
    out, cur = [], None
    for t, v in zip(ts, vals):
        if v < limit:
            if cur and t - cur["end"] <= gap:
                cur["end"] = t
            else:
                cur = {"start": t, "end": t, "lowest": v, "lowest_t": t}
                out.append(cur)
            if v < cur["lowest"]:
                cur["lowest"], cur["lowest_t"] = v, t
    for s in out:
        s["under_s"] = s["end"] - s["start"]
    return out


def cause_of(p):
    """How a power-off (a dict of the server's power_offs) went, in a word: "crash" (a blue screen), "sleep" (it had
    gone to sleep and never woke), "button" (the power button held down), "flat" (a laptop's battery), "none" (no
    reason recorded: the ones to chase)."""
    why = p.get("why") or ""
    if why.startswith("Windows crashed"):
        return "crash"
    if "sleep" in why:
        return "sleep"
    if "power button" in why:
        return "button"
    return "flat" if FLAT.match(p.get("battery") or "") else "none"


COUNTED = ("none", "crash")     # what the pattern counts: the rest have a cause of their own


def counts(p):
    """Is this power-off one of the pattern's: no cause known (or a blue screen), and not the user's own doing."""
    return not p.get("mine") and cause_of(p) in COUNTED


LUCK_GAPS = 10          # the power-offs' usual spacing: from this many of the latest gaps before a change


def power_stats(power_offs, milestones, now):
    """The power-offs as a pattern (1.6.0), and whether the last change stopped them:
      {"n", "first", "last", "since_last_s", "gaps_s": [shortest, middle, longest], "back_fast": how many came back
       within two minutes by themselves, "change": {...} for the newest milestone already passed}
    change: {"at", "text", "auto", "after": power-offs since it, "first_after_s", "mean_gap_s": their usual spacing
    before it (the last LUCK_GAPS gaps), and with none since: "clean_s", "luck": the chance of going this long without
    one if nothing had changed (power-offs that come at random, at that spacing: e ** -(clean / spacing)), and
    "sure_at" / "very_sure_at": when that chance falls to 1 in 20 and 1 in 100}. None without a power-off.
    From 1.6.1 only those with no cause known (and blue screens) count: one the user did, one with the button held, a
    flat battery and a sleep the PC never woke from say nothing about the others, and "left_out" has how many of each
    ({"mine", "button", "flat", "sleep"})."""
    offs, left = [], collections.Counter()
    for p in power_offs:
        t = parse_iso(p.get("went_down") or "") or parse_iso(p.get("boot") or "")
        if t and counts(p):
            offs.append((t, p.get("gap_s")))
        elif t:
            left["mine" if p.get("mine") else cause_of(p)] += 1
    if not offs:
        return None
    offs.sort()
    times = [t for t, _g in offs]
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    out = {"n": len(times), "first": times[0], "last": times[-1], "since_last_s": now - times[-1],
           "gaps_s": [gaps[0], statistics.median(gaps), gaps[-1]] if gaps else None,
           "back_fast": sum(1 for _t, g in offs if g is not None and g <= 120), "change": None, "left_out": dict(left)}
    marks = []
    for m in milestones or []:
        t = parse_iso(str(m.get("at") or "")) if isinstance(m, dict) else None
        if t and t <= now:
            marks.append((t, m))
    if not marks:
        return out
    at, m = max(marks, key=lambda x: x[0])
    before, after = [t for t in times if t <= at], [t for t in times if t > at]
    ch = out["change"] = {"at": at, "text": str(m.get("text") or "a change"), "auto": bool(m.get("auto")),
                          "after": len(after), "first_after_s": after[0] - at if after else None}
    spacing = [b - a for a, b in zip(before, before[1:])][-LUCK_GAPS:]
    if len(spacing) >= 2:
        mean = sum(spacing) / len(spacing)
        ch["mean_gap_s"] = mean
        if not after and mean > 0:
            clean = now - at
            ch.update({"clean_s": clean, "luck": math.exp(-clean / mean), "sure_at": at + mean * math.log(20),
                       "very_sure_at": at + mean * math.log(100)})
    elif not after:
        ch["clean_s"] = now - at
    return out


def luck_text(p):
    """A chance as "about 1 time in 9" ("more often than not" from a half up)."""
    if p >= 0.5:
        return "more often than not"
    return "about 1 time in %d" % max(2, round(1 / p))


def power_lines(st, now):
    """power_stats in sentences, for Diagnose and the Power tab: [the pattern, the last change]."""
    if not st:
        return []
    def days(s):                                     # ("11 days", "1 day", "5 h", "40 min")
        if s >= 0.95 * DAY:
            return "%d day%s" % (round(s / DAY), "" if round(s / DAY) == 1 else "s")
        return "%d h" % round(s / 3600) if s >= 2 * 3600 else span(s)
    lines = []
    if st["n"] >= 2 and st.get("gaps_s"):
        lo, mid, hi = st["gaps_s"]
        lines.append("%d since %s: from %s to %s apart, %s in the middle%s" % (
            st["n"], when(st["first"], now), days(lo), days(hi), days(mid),
            "; %d of them back on by themselves within two minutes" % st["back_fast"] if st["back_fast"] else ""))
    ch = st.get("change")
    if ch:
        what = "%s (%s)" % (ch["text"], when(ch["at"], now))
        if ch["after"]:
            lines.append("Since the last change, %s: %d more, the first after %s. It didn't stop them" % (
                what, ch["after"], days(ch["first_after_s"])))
        elif ch.get("luck") is not None:
            sure = ch["luck"] <= 0.05
            lines.append("Since the last change, %s: %s without one. Before it they came every %s or so, so this long "
                         "without one would happen by luck %s%s" % (
                             what, days(ch["clean_s"]), days(ch["mean_gap_s"]), luck_text(ch["luck"]),
                             ": it looks like it worked" if sure else
                             ": not long enough to tell yet. By %s it would be 1 in 20" % day_of(ch["sure_at"])))
        elif ch.get("clean_s") is not None:
            lines.append("Since the last change, %s: %s without one (too few before it to say how long is long enough)"
                         % (what, days(ch["clean_s"])))
    left = st.get("left_out") or {}
    if left:
        lines.append("Not counted: " + ", ".join("%d %s" % (left[k], words) for k, words in LEFT_WORDS if left.get(k)))
    return lines


LEFT_WORDS = (("sleep", "that had gone to sleep and didn't come back"), ("button", "with the power button held down"),
              ("flat", "with an empty battery"), ("mine", "you marked as your own doing"))


def finding(cid, title, level, summary, window, seen=(), advice=(), link=None):
    return {"id": cid, "title": title, "level": level, "summary": summary, "window": window, "seen": list(seen),
            "advice": list(advice), "link": link}


# the inputs, as the checks want them ---------------------------------------------------------------------------------

class Inputs:
    def __init__(self, d):
        self.now = d.get("now")
        self.status = d.get("status") or {}
        self.status_age = d.get("status_age")
        self.cfg = d.get("cfg") or {}
        self.sensors = d.get("sensors") or []
        self.flight_t = d.get("flight_t") or []
        self.flight = d.get("flight") or {}
        self.programs = d.get("programs") or []          # (epoch, seconds, program, cpu, mem, vram, gpu, n, pid,
        #                                                   mem_pid, mem_cmd): programs.read_rows
        self.power_offs = d.get("power_offs") or []
        self.records = d.get("records") or []            # the service's exits and Windows' records, with "t"
        self.displays = sorted(d.get("displays") or [])  # when the screens changed
        self.watched_mem = {k: sorted(v) for k, v in (d.get("watched_mem") or {}).items()}  # exe -> [(t, MB)]
        self.drives = d.get("drives") or {}               # state\drives.json: {"drives": [...], "error"}
        self.drive_rows = d.get("drive_rows") or []      # [(t, disk, {column: value})], the last 30 days
        self.sleep_battery = d.get("sleep_battery") or []  # [(slept, woke, (t, %, on AC) before, (t, %, on AC) after)]
        self.ups_wall_days = d.get("ups_wall_days") or []  # ups.wall_summary of each of the last 24-hour stretches,
        #                                                    newest first (None for one without readings): 1.5.0
        # (1.6.0) the last week of each drive's free space {drive: ([t], [GB])}; the Windows drive's low spells
        # (disk_spells, with what filled each: "writers", "page_grew"); the PC's setup (setup.load()); the milestones
        # (config.json's, this user's and the setup's changes); the Windows drive's letter
        self.disk_week = d.get("disk_week") or {}
        self.disk_spells = d.get("disk_spells") or []
        self.setup = d.get("setup") or {}
        self.milestones = d.get("milestones") or []
        self.system_drive = d.get("system_drive")
        self._step = None
        self.by_program = collections.defaultdict(list)
        self.minutes = {}                                 # minute's epoch -> its rows
        for r in self.programs:
            self.by_program[r[2]].append(r)
            self.minutes.setdefault(r[0], []).append(r)
        self.minute_times = sorted(self.minutes)

    def free_at(self, t, within=180):
        """The Windows drive's free GB at time t, from the disks log (a row within `within` seconds), else None."""
        ts, vals = self.disk_week.get(self.system_drive) or ([], [])
        i = bisect.bisect_left(ts, t)
        near = [(abs(ts[k] - t), vals[k]) for k in (i - 1, i) if 0 <= k < len(ts)]
        best = min(near) if near else None
        return best[1] if best and best[0] <= within else None

    def series(self, col):
        """[(t, value)] of a 5-second log column, blanks left out."""
        vals = self.flight.get(col) or []
        return [(t, v) for t, v in zip(self.flight_t, vals) if v is not None and v == v]

    def seconds(self, s, test):
        """How long a series (series()) met `test`: each row counts for the time to the next row (60 s at most: a gap
        is the PC off or asleep), the last one for the log's usual spacing. Until 1.2.0 every row counted as 5 s, wrong
        with sensors.interval_s set otherwise."""
        total = 0.0
        step = self.row_step()
        for i, (t, v) in enumerate(s):
            if test(v):
                total += min(60.0, s[i + 1][0] - t) if i + 1 < len(s) else step
        return total

    def row_step(self):
        """The 5-second log's usual spacing (the median gap between its rows), in seconds."""
        if self._step is None:
            gaps = sorted(b - a for a, b in zip(self.flight_t, self.flight_t[1:]) if 0 < b - a <= 60)
            self._step = gaps[len(gaps) // 2] if gaps else 5.0
        return self._step

    def sensor(self, sid):
        for s in self.sensors:
            if isinstance(s, dict) and s.get("id") == sid:
                return s.get("value")
        return None

    def minute_at(self, t):
        """The programs' rows for the minute that covers time t (None if there's none within two minutes)."""
        i = bisect.bisect_left(self.minute_times, t)
        for j in (i, i - 1):
            if 0 <= j < len(self.minute_times) and abs(self.minute_times[j] - t) <= 120:
                return self.minutes[self.minute_times[j]]
        return None

    def leaders_at(self, t, col, n=3, unit=""):
        rows = [r for r in (self.minute_at(t) or []) if r[2] not in ("(all)",) and r[col] is not None]
        if col == 3:
            rows = [r for r in rows if r[1] > 0]
            key = lambda r: r[3] / r[1]                   # noqa: E731
            fmt = lambda r: "%s (%s)" % (r[2], cores(r[3] / r[1]))                 # noqa: E731
        else:
            key = lambda r: r[col]                        # noqa: E731
            fmt = lambda r: "%s (%s)" % (r[2], mb(r[col]) if unit == "MB" else "%.0f %%" % r[col])  # noqa: E731
        return [fmt(r) for r in sorted(rows, key=key, reverse=True)[:n] if key(r) > 0]

    def big_processes_at(self, t, n=2):
        """For the biggest programs at time t that the log names a process for (1.1.4 on, programs of 1 GB or more):
        "python.exe's biggest process: pid 34964, app.py (in C:\\...)". All of Python's scripts are one program."""
        rows = [r for r in (self.minute_at(t) or []) if len(r) > 10 and r[10] and r[4] is not None]
        return [process_line(r) for r in sorted(rows, key=lambda r: -r[4])[:n]]


def process_line(r):
    return "%s's biggest process: pid %s, %s" % (r[2], r[9] if r[9] is not None else "?", r[10])


def cores(c):
    return ("%.1f cores" % c) if c >= 1.5 else "a core flat out" if c >= 0.9 else "%d %% of a core" % round(100 * c)


# the checks ----------------------------------------------------------------------------------------------------------

PROBLEM_ADVICE = [
    (r"The PawnIO driver isn't",
     ["Run Setup.exe again (from the folder you installed from) and answer yes when it offers to install PawnIO: it "
      "installs the driver, then starts HW Blackbox again with the settings and history kept. PawnIO is the signed "
      "driver LibreHardwareMonitor reads the CPU's and the board's sensors through.",
      "Or install it yourself, in a terminal run as admin: winget install namazso.PawnIO (or its installer from "
      "github.com/namazso/PawnIO.Setup/releases), then restart the PC, or only HW Blackbox's service (as admin: "
      "Restart-Service HWBlackbox)."]),
    (r"didn't answer when the service started",
     ["Restart the service, as admin: Restart-Service HWBlackbox (or restart the PC).",
      "If it stays missing, another monitoring program may be holding the chip: close it and restart the service."]),
    (r"aren't logging|haven't started|No rail voltages|No CPU temperature|PawnIO",
     ["Check the PawnIO driver is installed (it reads the CPU and board sensors): winget install namazso.PawnIO.",
      "Restart the service, as admin: Restart-Service HWBlackbox (or restart the PC)."]),
    (r"No CPU readings for",
     ["Another program keeping a core busy at a higher priority holds the CPU's sensors up: see the busy-program "
      "findings here.", "If no program is busy, restart the service, as admin: Restart-Service HWBlackbox."]),
    (r"session agent isn't running",
     ["Open HW Blackbox from the Start menu, or sign out and back in: the agent starts at sign-in."]),
    (r"[Pp]ort", ["The Ports tab shows which program holds the port, and since when."]),
    (r"stuck", ["The service ends itself and Windows starts it again within 3 minutes. If it keeps happening, crash.log "
                "in C:\\ProgramData\\HWBlackbox says where."]),
    (r"config\.json", ["Fix the setting it names in config.json; until then that setting has its default."]),
    (r"event logs", ["Restart the service, as admin: Restart-Service HWBlackbox. If it stays, check that the Windows "
                     "Event Log service is running (services.msc)."]),
]
DISK_PROBLEM = re.compile(r"is filling up fast|has only [\d.]+ GB free|is almost full")


def check_problems(x):
    if x.status_age is None or x.status_age > 180:
        return finding("problems", "HW Blackbox's service", "bad", "The service isn't reporting", "now",
                       ["Its status file is %s." % ("missing" if x.status_age is None else
                                                    "%s old" % span(x.status_age))],
                       ["Start it: Services (services.msc) → HW Blackbox → Start, or restart the PC.",
                        "If it won't stay running, run Setup.exe again: it repairs the install and keeps the data."],
                       "#overview")
    probs = [p for p in x.status.get("problems") or [] if not DISK_PROBLEM.search(p)]
    if not probs:
        return finding("problems", "Problems right now", "ok", "None: every part of HW Blackbox is working", "now")
    advice = []
    for p in probs:
        for pat, adv in PROBLEM_ADVICE:
            if re.search(pat, p):
                advice.extend(a for a in adv if a not in advice)
                break
    return finding("problems", "Problems right now", "bad", probs[0] if len(probs) == 1 else
                   "%d problems" % len(probs), "now", probs, advice, "#overview")


def check_power_offs(x):
    rows = []
    for p in x.power_offs:
        t = parse_iso(p.get("went_down") or "") or parse_iso(p.get("boot") or "")
        if t:
            rows.append((t, p))
    # (1.6.1: a sleep it never woke from is a check of its own, check_wake, and one the user did isn't a problem)
    rows = [r for r in rows if not r[1].get("mine") and cause_of(r[1]) != "sleep"]
    month = [r for r in rows if x.now - r[0] <= 30 * DAY]
    week = [r for r in month if x.now - r[0] <= 7 * DAY]
    stats = power_stats(x.power_offs, x.milestones, x.now)
    pattern = power_lines(stats, x.now)
    if not month:
        last = max(rows)[0] if rows else None
        return finding("power", "Power-offs", "ok", "None in the last 30 days" + (
            " (the last: %s)" % when(last, x.now) if last else ""), "the last 30 days", pattern[1:], link="#power")
    seen, whys, upses = [], set(), set()
    for t, p in sorted(month, key=lambda r: r[0]):
        r = p.get("last_rails") or {}
        why, cause = p.get("why") or "", cause_of(p)
        whys.add(cause)
        said, ups = ups_said(p.get("ups"))
        if said and cause == "none":                     # (the UPS says where to look only when nothing else does)
            upses.add(said)
        bits = [why or None,
                "off for %s" % short(p["gap_s"]) if p.get("gap_s") else None,
                "battery %s" % p["battery"] if p.get("battery") else None,
                ups,
                "+12 V %.3f" % r["v12_v"] if r.get("v12_v") else None,
                "CPU %.0f W" % r["cpu_power_w"] if r.get("cpu_power_w") else None]
        seen.append("%s: %s" % (when(t, x.now), ", ".join(b for b in bits if b) or "no readings before it"))
    portable = (x.status.get("sensors") or {}).get("portable")
    advice = []
    if "crash" in whys:
        advice += ["A blue screen: look up its stop code (Microsoft's \"Bug check code reference\"). Update the graphics, "
                   "chipset and storage drivers and the BIOS; if they keep coming, test the memory (run mdsched.exe) "
                   "and undo any overclock (XMP / EXPO off)."]
    if "button" in whys:
        advice += ["Held down on the power button: if the PC had frozen first, the freeze is what to chase (the "
                   "report's last readings, and the Events tab just before it). If it was only a quick way off, there's "
                   "nothing wrong."]
    if "flat" in whys:
        advice += ["The battery ran out: Windows should hibernate before that. If it doesn't, the battery's gauge is "
                   "off (it's worn): see its wear in powercfg /batteryreport, and set the critical battery action to "
                   "hibernate in the power options."]
    if "none" in whys and portable:
        advice += ["Windows recorded no reason, which on a laptop is a battery that ran out, a hard freeze, or a power "
                   "cut it couldn't ride out (a worn battery that can't hold the load). The report's last readings say "
                   "which: the battery's charge and whether it was plugged in, the CPU's power and temperature."]
    elif "none" in whys and upses:
        # (a UPS on USB said what it saw: 1.3.0)
        if "battery" in upses:
            advice += ["The UPS switched to battery (or its battery had run, by its charge after the boot) and the PC "
                       "went off anyway: the wall power dipped and the UPS couldn't hold the PC up. Its battery is the "
                       "first suspect: run the UPS's self-test with your work saved, and replace the battery if it "
                       "fails or the PC goes off during it."]
        if "wall" in upses:
            advice += ["The UPS stayed on wall power, and its battery read full and resting after the boot: the wall "
                       "and the UPS are cleared. The power was lost inside the PC: the power supply first (it can cut "
                       "out within milliseconds, faster than the rails are read), then the board. Check its cables "
                       "inside, then try another power supply; undo any overclock (XMP / EXPO) and BIOS changes too."]
            advice += setup_advice(x)
        if "unknown" in upses:
            advice += ["The UPS was on wall power at its last reading, but its battery wasn't read after the boot (or "
                       "only once it had had time to charge again), so a switch too short to report can't be ruled out."]
    elif "none" in whys:
        advice += ["Windows recorded no reason: the power was cut, or the PC froze too hard to record anything. Check "
                   "the power cables at both ends, and anything between the wall and the PC (a power strip, a UPS and "
                   "its battery).",
                   "A power supply that trips under load cuts out within milliseconds, so steady rails up to the last "
                   "reading don't clear it. If it went off under heavy load (a game, a render), the supply is the "
                   "first suspect; if it went off while idle, the wall power, the UPS, and anything changed in the "
                   "BIOS.",
                   "A UPS with a USB cable: plug it into the PC, and HW Blackbox reads it (from 1.3.0), so the next "
                   "report says whether the wall power or the UPS was the cause."]
    if "none" in whys and not upses and not portable:
        advice += setup_advice(x)
    advice.append("Each one has a report on the Incidents tab, with the last readings before it.")
    if stats and (stats.get("change") or {}).get("after") == 0:
        advice.append("One change at a time, then wait: the Power tab counts the days since the last change, and says "
                      "when that's long enough to mean something.")
    elif stats and stats["n"] >= 2:
        advice.append("When you change something to stop them (a BIOS setting, the memory's profile, a part), mark it "
                      "on the Power tab: HW Blackbox then counts the days without one, and says when that's long enough "
                      "to mean something. A new BIOS or a different memory speed is marked by itself.")
    return finding("power", "Power-offs", "bad" if len(week) >= 2 else "warn",
                   "%d in the last 30 days%s" % (len(month), " (%d this week)" % len(week) if week else ""),
                   "the last 30 days", seen + pattern, advice, "#power")


def check_wake(x):
    """1.6.1: the times the PC went to sleep and never woke (it started from scratch), in the last 30 days. None
    without one."""
    rows = sorted((t, p) for t, p in ((parse_iso(p.get("went_down") or "") or parse_iso(p.get("boot") or ""), p)
                                      for p in x.power_offs if not p.get("mine") and cause_of(p) == "sleep") if t)
    if not rows or x.now - rows[-1][0] > 30 * DAY:
        return None
    seen = ["%s: %s%s" % (when(t, x.now), p.get("why"), ", back on after %s" % short(p["gap_s"]) if p.get("gap_s") else "")
            for t, p in rows[-5:]]
    advice = ["If you cut its power while it slept (its switch, a power strip, the UPS), there's nothing wrong: click "
              "\"I did this\" beside it on the Power tab, and it's left out.",
              "If it wouldn't wake: update the BIOS and the chipset and graphics drivers. Waking up sets the memory up "
              "again, so a memory profile (XMP, DOCP, EXPO) can make it fail: turn it off to see."]
    m = ((x.setup or {}).get("now") or {}).get("memory") or {}
    if m.get("over_standard"):
        advice.append("This PC's memory is on a profile now (%d MHz)." % m["speed"])
    if any("power button was pressed" in (p.get("why") or "") for _t, p in rows):
        advice.append("The power button puts this PC to sleep. To have it shut down instead: Control Panel → Power "
                      "Options → Choose what the power buttons do.")
    n = len(rows)
    return finding("wake", "Waking from sleep", "warn", "It went to sleep and didn't come back %s%s" % (
        when(rows[-1][0], x.now), " (%d times in all)" % n if n > 1 else ""), "the last 30 days", seen, advice, "#power")


def setup_advice(x):
    """What this PC's own setup (setup.py) suggests for power-offs with no cause found: its memory on a profile, an
    old BIOS."""
    now = (x.setup or {}).get("now") or {}
    out = []
    m, b = now.get("memory") or {}, now.get("bios") or {}
    if m.get("over_standard"):
        out.append("This PC's memory runs at %d MHz, which isn't one of %s's standard speeds: a memory profile (XMP, "
                   "DOCP or EXPO) is on. That's an overclock, and a common cause of a PC that goes off or restarts with "
                   "nothing recorded. Turn the profile off in the BIOS as a test: the memory then runs at its standard "
                   "speed, a little slower, and HW Blackbox marks the change by itself." % (m["speed"], m.get("type")))
    date = parse_iso((b.get("date") or "") + "T00:00:00") if b.get("date") else None
    if date and x.now - date > 2 * 365 * DAY:
        out.append("This PC's BIOS is %s, from %s: see whether the board's maker has a newer one (they fix power and "
                   "memory faults). A BIOS update puts its settings back to their defaults: note yours first." % (
                       b.get("version"), b["date"][:4]))
    return out


def check_setup(x):
    """1.6.0: the PC's setup as last read (setup.py), and what changed in it in the last 30 days."""
    from . import setup
    now = (x.setup or {}).get("now") or {}
    lines = setup.summary(now)
    if not lines:
        return None
    recent = []
    for c in (x.setup or {}).get("changes") or []:
        t = parse_iso(str(c.get("at") or ""))
        if t and x.now - t <= 30 * DAY:
            recent.append((t, c.get("text") or c.get("what")))
    seen = lines + ["%s: %s" % (when(t, x.now), text) for t, text in sorted(recent)]
    m = now.get("memory") or {}
    bits = [b for b in ("BIOS %s" % setup.bios_text(now["bios"]) if now.get("bios") else None,
                        "memory %s%s" % (setup.memory_text(m), " (a profile is on)" if m.get("over_standard") else "")
                        if m else None) if b]
    if recent:
        return finding("setup", "The PC's setup", "info", "%d change%s in the last 30 days: %s" % (
            len(recent), "" if len(recent) == 1 else "s", max(recent)[1]), "now, and the last 30 days' changes", seen,
            ["A change here is marked on the charts and the Power tab, so what came after it can be told from what "
             "came before."], "#power")
    return finding("setup", "The PC's setup", "ok", "; ".join(bits) or lines[0], "now, and the last 30 days' changes",
                   seen)


FLAT = re.compile(r"[0-5](?:\.\d+)? %, on battery")       # (the last sample before it: 5 % or less, unplugged)


def ups_said(text):
    """A power-off report's "UPS:" line (ups.verdict) as (what it points at: "battery", "wall" or "unknown"; a few
    words for the list), or (None, None) without one."""
    text = text or ""
    if not text:
        return None, None
    if text.startswith("on battery from") or "ran out" in text:
        return "battery", "the UPS on battery"
    if "most likely ran on battery" in text:
        return "battery", "the UPS's battery had run"
    if "didn't run on battery" in text:
        return "wall", "the UPS on wall power throughout"
    if text.startswith("on wall power"):
        return "unknown", "the UPS on wall power"
    return None, "UPS: " + text[:60]


def check_ups(x):
    """A UPS on USB (1.3.0): on battery now, its warnings, its last self-test, and its switches to battery in the last
    7 days. None when there's no UPS."""
    u = x.status.get("ups") or {}
    recs = sorted((r for r in x.records if r.get("kind") == "ups" and x.now - r["t"] <= 7 * DAY), key=lambda r: r["t"])
    if not u and not recs:
        return None
    name = " ".join(v for v in (u.get("maker"), u.get("model")) if v) or "The UPS"
    flags = set(u.get("flags") or [])
    seen, advice = [], []
    if u:
        from .ups import describe_state
        seen.append("Now: %s" % (describe_state(u) if u.get("answering") else "not connected%s" % (
            " since %s" % when(parse_iso(u["lost_at"]), x.now) if u.get("lost_at") and parse_iso(u["lost_at"])
            else "") if u.get("laptop") else "not answering over USB"))
        if u.get("battery_v") is not None:
            seen.append("Its battery: %g V%s; last self-test: %s" % (
                u["battery_v"], " (%g V nominal)" % u["battery_nominal_v"] if u.get("battery_nominal_v") else "",
                {"none run": "none since it was last plugged in or turned on", None: "not reported"}.get(
                    u.get("test"), u.get("test"))))
        if u.get("transfer_low_v") and u.get("transfer_high_v"):
            seen.append("It switches to battery below %d V or above %d V" % (u["transfer_low_v"], u["transfer_high_v"]))
    from .ups import fmt_secs
    switches = []
    for r in recs:
        if r.get("event") == "on battery":
            back = next((b for b in recs if b.get("event") == "back on wall power" and b["t"] >= r["t"]), None)
            switches.append((r, back))
            seen.append("%s: on battery%s%s" % (
                when(r["t"], x.now), " for %s" % fmt_secs(back.get("on_battery_s") or back["t"] - r["t"]) if back
                else "",
                ", %g V in just before" % r["input_v_before"] if isinstance(r.get("input_v_before"), (int, float))
                else ""))
    for r in recs:
        if r.get("event") == "self-test" and r.get("result") in ("warning", "error"):
            seen.append("%s: its self-test %s" % (when(r["t"], x.now), "failed" if r["result"] == "error" else
                                                  "found the battery weak"))
    # (1.6.0) the times it wasn't read: a power-off then has no UPS reading. Not on a laptop, where it's an undock.
    gaps = []
    for r in recs:
        if r.get("event") == "not answering" and not r.get("laptop"):
            back = next((b for b in recs if b.get("event") in ("connected", "forgotten") and b["t"] >= r["t"]), None)
            gaps.append((r["t"], back["t"] if back else x.now))
    if gaps:
        total = sum(b - a for a, b in gaps)
        a, b = max(gaps, key=lambda g: g[1] - g[0])
        seen.append("Not read for %s in the last 7 days, %d time%s (the longest: %s, from %s): a power-off then would "
                    "have had no UPS reading" % (span(total), len(gaps), "" if len(gaps) == 1 else "s", span(b - a),
                                                 when(a, x.now)))
        advice.append("Leave the UPS's USB cable in. From 1.6.0 HW Blackbox says so when it hasn't been read for 10 "
                      "minutes (ups.lost_problem_min in the settings).")
    level, summary = "ok", "On wall power; no switch to battery in the last 7 days"
    if not u:                                     # (records from earlier in the week, but not in this run)
        summary = "Not connected now; no switch to battery in the last 7 days"
    elif gaps and sum(b - a for a, b in gaps) >= 3600:              # (1.6.1: 26 hours unread read "ok")
        level = "info"
        summary = "On wall power, but not read for %s of the last 7 days" % span(sum(b - a for a, b in gaps))
    if switches:
        longest = max((b.get("on_battery_s") or 0) if b else 0 for _r, b in switches)
        level, summary = "info", "Switched to battery %d time%s in the last 7 days%s" % (
            len(switches), "" if len(switches) == 1 else "s", " (the longest %s)" % fmt_secs(longest) if longest else "")
        advice.append("A switch is the UPS doing its job: the wall power dipped or went. Frequent short ones mean the "
                      "wall power sags (a big appliance starting on the same circuit, or the wiring): the Events tab "
                      "has each, with the wall voltage just before it.")
    if u and not u.get("answering") and u.get("laptop"):
        # (1.6.0: a laptop's UPS is on its dock, and goes away at every undock: not a fault)
        summary = "Not connected now: the laptop is undocked, or the UPS's USB cable came out"
    elif u and not u.get("answering"):
        level, summary = "warn", "%s isn't being read: %s" % (name, "it's connected, but doesn't answer" if u.get("listed")
                                                               else "its USB cable is unplugged, or it's turned off")
        advice.append("Check the USB cable between the UPS and the PC, and that the UPS is on." if not u.get("listed")
                      else "Windows still lists the UPS, but it doesn't answer: unplug its USB cable and plug it back "
                           "in. If that keeps happening, try another USB port or cable.")
    if u.get("test") == "warning":
        level, summary = "warn", "%s's last self-test found its battery weak" % name
    if u.get("on_battery"):
        level, summary = "bad", "On battery now%s" % (
            ": about %d min left" % u["runtime_min"] if u.get("runtime_min") is not None else "")
        advice.insert(0, "Save your work: HW Blackbox doesn't shut the PC down, and the PC goes off when the UPS's "
                         "battery runs out.")
    bad = flags & {"overload", "replace battery", "low battery", "shutdown imminent", "internal failure", "too hot"}
    if bad or u.get("test") == "error":
        level = "bad"
        summary = "%s: %s" % (name, ", ".join(sorted(bad)) if bad else "its last self-test failed")
    if "overload" in flags:
        advice.append("Move something off the UPS's battery outlets (a printer, a heater): the battery side should "
                      "carry only the PC and what must stay on with it.")
    if "replace battery" in flags or u.get("test") in ("warning", "error"):
        advice.append("Replace the UPS's battery (its maker sells the pack for this model), then run its self-test.")
    elif u and u.get("test") in (None, "none run"):
        advice.append("A battery's wear only shows under load: run the UPS's self-test (its manual says how; it runs "
                      "on battery for a few seconds). Save your work first: if the PC goes off during it, the battery "
                      "is worn.")
    # (1.5.0) the runtime it gives at a full charge, against the best it gave at the same load
    rt = u.get("runtime") if u.get("answering") else None
    if rt:
        seen.append("Runtime at a full charge: about %g min at %d–%d W%s" % (
            rt["now_min"], rt["band_w"][0], rt["band_w"][1],
            " (%d %% of its best at this load, %g min on %s)" % (rt["pct"], rt["best_min"], rt["best_day"])
            if rt["best_day"] != rt["now_day"] else " (its best at this load so far)"))
        old = (dt.date.fromisoformat(rt["now_day"]) - dt.date.fromisoformat(rt["best_day"])).days
        if rt["pct"] <= RUNTIME_LOW_PCT and old >= 7 and level in ("ok", "info"):
            level, summary = "warn", "%s's runtime at a full charge is down to %d %% of its best at this load" % (
                name, rt["pct"])
            advice.append("A battery holds less as it ages (3 to 5 years is usual for a UPS's). Run the UPS's "
                          "self-test, which also makes it measure its battery again: if the test fails, or the "
                          "runtime keeps falling, replace the battery.")
    return finding("ups", "UPS", level, summary, "now and the last 7 days", seen, advice, "#events")


RUNTIME_LOW_PCT = 80            # the UPS's runtime at a full charge, as a share of its best at the same load
WALL_CHART = "#charts:24:ups:input_v,ups:output_v"


def _run_text(r, now, low=True):
    """A run of wall_summary's ([first t, last t, readings, lowest, highest]) in a few words."""
    return "%g V at %s%s" % (r[3] if low else r[4], when(r[0], now),
                             ", one reading" if r[2] == 1 else ", %d s" % max(1, round(r[1] - r[0])))


def check_wall(x):
    """1.5.0: the wall voltage, as the UPS measures it: its usual level, its dips, spells outside its range (110 to
    127 V for a 120 V supply), and how near it came to the UPS's switch to battery. None without a UPS log."""
    from .ups import WALL_DIP_V
    days = x.ups_wall_days
    today = days[0] if days else None
    if not today:
        return None
    u = x.status.get("ups") or {}
    med, (ulo, uhi) = today["median"], today["usual"]
    (lv, lt), (hv, ht) = today["lowest"], today["highest"]
    nominal = u.get("nominal_input_v") or (230 if med > 170 else 120)
    rng = today.get("range") or [None, None]
    seen = ["Last 24 hours: usually %g to %g V (the middle: %g V); lowest %g V at %s, highest %g V at %s" % (
        ulo, uhi, med, lv, when(lt, x.now), hv, when(ht, x.now))]
    advice = []
    dips = today.get("dips_n", len(today["dips"]))
    if dips:
        deep = sorted(today["dips"], key=lambda r: (r[3], r[0]))[:3]
        seen.append("%d brief dip%s of %g V or more under that (the deepest: %s)" % (
            dips, "" if dips == 1 else "s", WALL_DIP_V, "; ".join(_run_text(r, x.now) for r in deep)))
    rises = today.get("rises_n", len(today["rises"]))
    if rises:
        seen.append("%d rise%s of %g V or more over it (the highest: %s)" % (
            rises, "" if rises == 1 else "s", WALL_DIP_V, _run_text(max(today["rises"], key=lambda r: r[4]), x.now,
                                                                     low=False)))
    before = [d for d in days[1:] if d]
    usual_dips = sum(d.get("dips_n", len(d["dips"])) for d in before) / len(before) if before else None
    if before:
        seen.append("The %d day%s before: %.1f dips a day, lowest %g V" % (
            len(before), "" if len(before) == 1 else "s", usual_dips, min(d["lowest"][0] for d in before)))
    spells = sorted((r for r in x.records if r.get("kind") == "ups" and x.now - r["t"] <= 7 * DAY and
                     r.get("event") in ("wall voltage low", "wall voltage high")), key=lambda r: r["t"])
    ends = [r for r in x.records if r.get("kind") == "ups" and r.get("event") == "wall voltage normal"]
    long_ones = 0
    for r in spells[-5:]:
        end = next((e for e in sorted(ends, key=lambda e: e["t"]) if e["t"] >= r["t"]), None)
        secs = end.get("for_s") if end else None
        long_ones += bool(secs and secs >= 60)
        seen.append("%s: the wall voltage went %s, to %s V%s" % (
            when(r["t"], x.now), "down" if r["event"].endswith("low") else "up", r.get("input_v", "?"),
            " for %s" % (span(secs) if secs >= 60 else "%d s" % round(secs)) if secs is not None else ""))
    # (a check that looks fine shows only this line: the lowest and the dips in it too)
    level, summary = "ok", "Normal: usually %g to %g V; lowest %g V%s" % (
        ulo, uhi, lv, ", %d brief dip%s" % (dips, "" if dips == 1 else "s") if dips else "")
    if dips and usual_dips is not None and dips >= max(10, 3 * usual_dips):
        level, summary = "info", "More dips than usual: %d in the last 24 hours (%.1f a day before)" % (dips, usual_dips)
        advice.append("Dips that come more often, or get deeper, over days or weeks can be a connection working "
                      "loose: in an outlet, a power strip, the panel or the service. If they keep growing, have an "
                      "electrician look.")
    if spells:
        level = "warn" if len(spells) >= 3 or long_ones else "info"
        summary = "The wall voltage went outside %s %d time%s in the last 7 days" % (
            "%g to %g V" % tuple(rng) if all(rng) else "its range", len(spells), "" if len(spells) == 1 else "s")
        advice.append("%s is the widest range the supply is meant to stay in. Brief trips outside it when something "
                      "big starts are usually harmless; long or frequent ones are for the utility (or the building's "
                      "electrician): the Events tab has each, with how long and how far." %
                      ("%g to %g V" % tuple(rng) if all(rng) else "The range"))
    if med < nominal * 0.95 or med > nominal * 1.05:
        low = med < nominal * 0.95
        level, summary = "warn", "The wall voltage runs %s: usually %g to %g V (%g V is normal)" % (
            "low" if low else "high", ulo, uhi, nominal)
        advice.append("A voltage that stays %s is the supply's: the utility can check it (their transformer or the "
                      "service to the building). If it's only this outlet, and it drops further when something on "
                      "the same circuit runs, the circuit is long or loaded: try the UPS on another circuit." %
                      ("low" if low else "high"))
    tlo, thi = u.get("transfer_low_v"), u.get("transfer_high_v")
    near = [(lv - tlo, "below", tlo)] if tlo and lv - tlo <= 5 else []
    near += [(thi - hv, "above", thi)] if thi and thi - hv <= 5 else []
    if near:
        gap, side, at = min(near)
        level = "warn"
        summary = "The wall voltage came within %g V of where the UPS switches to battery (%s %g V)" % (
            max(0, gap), side, at)
        advice.append("Each switch to battery wears the battery a little, and the UPS can't hold the PC for long "
                      "if the wall stays there. Frequent or long ones are for the utility or an electrician.")
    if level == "ok" and dips:
        advice.append("Brief dips when something big starts (a heat pump, a water heater, a kettle or a microwave on "
                      "the same circuit) are normal, and the UPS passes them through: it steps in only below %s." %
                      ("%g V" % tlo if tlo else "its switch point"))
    return finding("wall", "Wall voltage", level, summary, "the last 24 hours, against the 6 days before", seen,
                   advice, WALL_CHART)


FULL_DRIVE_GB = 1.0         # a crash with the Windows drive under this is the drive's doing
OUT_OF_MEMORY_PCT = 97      # ... and one with the commit at this share of its limit, the memory's


def check_crashes(x):
    week = [r for r in x.records if r.get("t") and x.now - r["t"] <= 7 * DAY]
    crashes = collections.defaultdict(list)
    memory_like = set()
    exits = [(r["t"], (r.get("exe") or "").lower()) for r in week
             if r.get("kind") == "exit" and "crash" in (r.get("meaning") or "")]
    starved = {"drive": [], "memory": []}     # (1.6.0) crashes that came with the drive full or the memory gone
    def conditions(r, app):                                                     # noqa: E306
        then = r.get("then") or {}
        free = then.get("free_gb") if then.get("free_gb") is not None else x.free_at(r["t"])
        if free is not None and free < FULL_DRIVE_GB:
            starved["drive"].append((r["t"], app, free))
        elif (then.get("commit_pct") or 0) >= OUT_OF_MEMORY_PCT:
            starved["memory"].append((r["t"], app, then["commit_pct"]))
    for r in week:
        if r.get("kind") == "exit" and "crash" in (r.get("meaning") or ""):
            app = r.get("app") or r.get("exe") or "?"
            crashes[app].append((r["t"], r.get("meaning")))
            conditions(r, app)
            if (r.get("code") or "").upper() in ("0XC0000005", "0XC0000374"):
                memory_like.add(app.lower())
        elif r.get("kind") == "winevent" and r.get("source") == "Application Error":
            ins = r.get("inserts") or []
            exe = str(ins[0] if ins else "").lower()
            if any(e == exe and abs(t - r["t"]) <= 120 for t, e in exits):
                continue                     # (a watched app's crash: its exit record already counted it)
            app = r.get("app") or (ins[0] if ins else "?")
            # which program's exe it was (a python.exe can be anyone's: QGIS's, a game's, a tool's), and the part of
            # it that crashed when that's another file (gdal313.dll)
            prog = r.get("program")
            if prog and prog.lower() not in app.lower():
                app = "%s (%s)" % (app, prog)
            module = str(ins[3]) if len(ins) > 3 else ""
            # (the exception code: Application Error's 7th field, "c0000005" without the 0x on most Windows builds)
            code = next((i for i in ins if re.fullmatch(r"0x[0-9a-fA-F]{8}", str(i))), "")
            if not code and len(ins) > 6 and re.fullmatch(r"[0-9a-fA-F]{8}", str(ins[6])):
                code = "0x" + str(ins[6]).lower()
            crashes[app].append((r["t"], "Windows recorded a crash" +
                                 (" in %s" % module if module and module.lower() not in (exe, "unknown") else "") +
                                 (" (%s)" % code if code else "")))
            conditions(r, app)
            if code.lower() in ("0xc0000005", "0xc0000374"):
                memory_like.add(app.lower())
    if not crashes:
        return finding("crashes", "Programs crashing", "ok", "No crashes in the last 7 days", "the last 7 days",
                       link="#events")
    seen = ["%s: %d (the last %s, %s)" % (app, len(v), when(max(v)[0], x.now), max(v)[1])
            for app, v in sorted(crashes.items(), key=lambda kv: -len(kv[1]))]
    advice = ["Update the program that crashes, or reinstall it.",
              "Its report on the Incidents tab has the exit code and what else was happening."]
    level = "warn" if any(len(v) >= 2 for v in crashes.values()) else "info"
    if starved["drive"]:
        s = sorted(starved["drive"])
        seen.append("%d of them came with the Windows drive almost full (%s, %.1f GB free: %s)" % (
            len(s), when(s[0][0], x.now), min(f for _t, _a, f in s), ", ".join(sorted({a for _t, a, _f in s}))))
        advice.insert(0, "A drive with no room left makes programs fail: they can't write their files, and Windows "
                         "can't grow its page file. Those crashes are the full drive's, not the programs': see Space "
                         "on the Windows drive, below.")
    if starved["memory"]:
        s = sorted(starved["memory"])
        seen.append("%d of them came with Windows out of memory to give (%s, %d %% of the memory and page file asked "
                    "for: %s)" % (len(s), when(s[0][0], x.now), max(c for _t, _a, c in s),
                                  ", ".join(sorted({a for _t, a, _c in s}))))
        advice.insert(0, "With nothing left to give, Windows refuses programs' requests for memory, and they fail. "
                         "See Memory (RAM) for what held it.")
    if len(memory_like) >= 3:
        level = "warn"
        advice.insert(0, "Several different programs crashing the same way points at the PC rather than at one "
                         "program: test the memory (Windows Memory Diagnostic: run mdsched.exe; or MemTest86), and "
                         "put the memory and CPU back to stock speeds (XMP / EXPO off, no overclock) to see if it "
                         "stops.")
    n = sum(len(v) for v in crashes.values())
    return finding("crashes", "Programs crashing", level, "%d crash%s in the last 7 days, %d program%s" % (
        n, "" if n == 1 else "es", len(crashes), "" if len(crashes) == 1 else "s"), "the last 7 days", seen, advice,
        "#events")


HW_ADVICE = {
    "CPU": ["Put the CPU back to its stock settings: undo any overclock or undervolt (PBO and Curve Optimizer on AMD, "
            "XTU or ThrottleStop on Intel), then see if the errors stop.",
            "Update the BIOS: many CPU errors are fixed by the microcode in a newer one.",
            "Check the CPU's temperature (below) and that its cooler sits firmly."],
    "memory": ["Test the memory: Windows Memory Diagnostic (run mdsched.exe) or MemTest86 (free, from a USB stick).",
               "Turn XMP / EXPO off in the BIOS (the memory at its standard speed) and see if the errors stop. If they "
               "do, the memory's rated speed isn't stable on this board: a slower profile, or a little more voltage, "
               "is the usual fix."],
    "PCI Express": ["Power off, unplug, and reseat the graphics card and the NVMe drives; check the card's power cables "
                    "are firmly in at both ends.",
                    "Update the BIOS and the chipset driver.",
                    "If they keep coming from one slot, setting that slot one PCIe generation lower in the BIOS (Gen 4 "
                    "to Gen 3) often stops them, at no cost you'd notice."],
    None: ["Update the BIOS and the chipset driver, and put the CPU and memory back to stock (no overclock, XMP / EXPO "
           "off) to see if they stop."],
}


def check_hardware(x):
    """The hardware's own error reports (WHEA): a corrected error did no harm but is a sign of a part (or a setting)
    on the edge; a fatal one took Windows down (a blue screen, stop code 0x124)."""
    from .events import WHEA, WHEA_SHORT, hardware_error
    # (by time only: two records of the same second and part would otherwise be compared as dicts, a TypeError, and
    # the check failed exactly when errors came in bursts: the 2026-11-14 review's H5)
    recs = sorted(((r["t"], hardware_error(r), r) for r in x.records if r.get("kind") == "winevent" and
                   r.get("source") == WHEA and r.get("t") and x.now - r["t"] <= 7 * DAY), key=lambda x3: x3[0])
    if not recs:
        return finding("hardware", "Hardware errors", "ok", "None in the last 7 days", "the last 7 days",
                       link="#events")
    parts = collections.OrderedDict()
    for t, (part, fatal), r in recs:
        p = parts.setdefault(part, {"fatal": 0, "corrected": 0, "last": t})
        p["fatal" if fatal else "corrected"] += 1 + int(r.get("skipped_before") or 0)
        p["last"] = t
    fatal = sum(p["fatal"] for p in parts.values())
    seen = ["%s: %s (the last %s)" % (WHEA_SHORT[part][0].upper() + WHEA_SHORT[part][1:], ", ".join(
        "%d %s" % (p[k], k) for k in ("fatal", "corrected") if p[k]), when(p["last"], x.now))
        for part, p in parts.items()]
    advice = []
    for part in parts:
        advice.extend(a for a in HW_ADVICE.get(part, HW_ADVICE[None]) if a not in advice)
    advice.append("A corrected error did no harm, but a part that keeps needing it is on the edge; a fatal one crashes "
                  "Windows. Each one is on the Events tab (Hardware), with Windows' own record of it.")
    n = sum(p["fatal"] + p["corrected"] for p in parts.values())
    return finding("hardware", "Hardware errors", "bad" if fatal else "warn",
                   "%d hardware error%s in the last 7 days%s" % (n, "" if n == 1 else "s",
                                                                 ", %d fatal" % fatal if fatal else ""),
                   "the last 7 days", seen, advice, "#events")


def check_drives(x):
    """The drives: what Windows thinks of each, its wear, its temperature, the errors it has counted (and whether
    they grew this month), and the drives' error records of the last week."""
    from .events import disk_error
    drives = [d for d in (x.drives.get("drives") or []) if isinstance(d, dict)]
    model = {d.get("disk"): d.get("model") for d in drives}
    errs = []
    for r in x.records:
        if r.get("kind") == "winevent" and r.get("t") and x.now - r["t"] <= 7 * DAY:
            got = disk_error(r)
            if got:
                errs.append((r["t"], got, int(r.get("skipped_before") or 0)))
    if not drives and not errs:
        return None
    level, seen, advice = "ok", [], []
    rank = lambda lv: ORDER[lv]                                           # noqa: E731

    def worse(lv):
        nonlocal level
        if rank(lv) < rank(level):
            level = lv

    def add(*tips):
        advice.extend(t for t in tips if t not in advice)
    BACKUP = "Back up what's on it now (copy what matters to another drive or the cloud)."
    first = {}                                        # disk -> its oldest row of the month (the counters then)
    for t, disk, vals in sorted(x.drive_rows, key=lambda row: row[0]):      # (by time: rows hold dicts)
        first.setdefault(disk, vals)
    for d in drives:
        disk, bits = d.get("disk"), [d.get("health") or "unknown"]
        name = "Disk %s (%s)" % (disk, d.get("model") or "?")
        hot = 70 if d.get("media") != "HDD" else 55
        if d.get("temp_c"):
            bits.append("%d °C" % d["temp_c"])
        if d.get("wear_pct") is not None:
            bits.append("%d %% worn" % d["wear_pct"])
        if d.get("power_on_h"):
            bits.append("%s on" % span(d["power_on_h"] * 3600))
        unc = (d.get("read_err_unc") or 0) + (d.get("write_err_unc") or 0)
        before = first.get(disk) or {}
        grew = unc - ((before.get("read_err_unc") or 0) + (before.get("write_err_unc") or 0)) if before else 0
        if unc:
            bits.append("%d errors it couldn't correct%s" % (unc, " (+%d this month)" % grew if grew > 0 else ""))
        seen.append("%s: %s" % (name, ", ".join(bits)))
        if d.get("health") == "unhealthy":
            worse("bad")
            add(BACKUP, "Then replace it: Windows itself says it's failing (its own health check, from the drive's "
                        "SMART data).")
        elif d.get("health") == "warning":
            worse("warn")
            add(BACKUP, "Windows says it needs a look: see its maker's tool (Samsung Magician, WD Dashboard, Crucial "
                        "Storage Executive, SeaTools...) for what it reports.")
        if grew > 0:
            worse("bad")
            add(BACKUP, "Its count of errors it couldn't correct is growing: replace it.")
        elif unc:
            worse("info")
        if d.get("wear_pct") is not None and d["wear_pct"] >= 100:
            worse("warn")
            add(BACKUP, "It has written all it was rated for: it may go on for a long time, but keep its data backed "
                        "up and plan to replace it.")
        elif d.get("wear_pct") is not None and d["wear_pct"] >= 80:
            worse("info")
            add("It's used most of the writes it's rated for: plan to replace it in time.")
        if d.get("temp_c") and d["temp_c"] >= hot:
            worse("warn")
            add("It runs hot: give it airflow (an NVMe drive's heatsink, a case fan over it), and keep it away from "
                "the graphics card's exhaust.")
    by_disk = collections.defaultdict(list)
    for t, (what, lv, disk), more in errs:
        by_disk[disk].append((t, what, lv, more))
    for disk, rows in by_disk.items():
        n = sum(1 + more for _t, _w, _lv, more in rows)
        bad = [r for r in rows if r[2] == "bad"]
        t, what, _lv, _m = max(rows)
        name = "Disk %s (%s)" % (disk, model.get(disk) or "?") if disk is not None else "A drive"
        seen.append("%s: %d error record%s this week; the last, %s: %s" % (name, n, "" if n == 1 else "s",
                                                                          when(t, x.now), what))
        worse("bad" if bad else "warn" if n >= 3 else "info")
        if bad:
            add(BACKUP, "Then check it: in a terminal run as admin, chkdsk C: /scan (with the drive's letter), and its "
                        "maker's tool for its SMART health.")
        else:
            add("Retries and resets come from the drive, its cable or its port: reseat it (a SATA drive: another cable "
                "and port), and update its firmware with its maker's tool and the storage or chipset driver.")
    worst = next((s for s in seen if "unhealthy" in s or "couldn't correct" in s), None)
    healthy = sum(1 for d in drives if d.get("health") == "healthy")
    summary = ("%d drive%s, all healthy" % (len(drives), "" if len(drives) == 1 else "s") if level == "ok" else
               worst or ("%d error record%s from the drives this week" % (
                   sum(1 + m for _t, _g, m in errs), "" if len(errs) == 1 else "s") if errs else
                   "%d of %d drives healthy" % (healthy, len(drives))))
    if x.drives.get("error") and not any(d.get("temp_c") or d.get("wear_pct") is not None for d in drives):
        seen.append("Their temperature and wear couldn't be read: %s" % x.drives["error"])
    return finding("drives", "Drives", level, summary, "now, and the last 7 days' records", seen, advice, "#events")


def check_display_resets(x):
    resets = sorted(r["t"] for r in x.records if r.get("kind") == "winevent" and r.get("source") == "Display" and
                    r.get("id") == 4101 and r.get("t") and x.now - r["t"] <= 7 * DAY)
    if not resets:
        return finding("display", "The graphics driver", "ok", "No driver resets in the last 7 days", "the last 7 days")
    return finding("display", "The graphics driver", "bad" if len(resets) >= 3 else "warn",
                   "It stopped responding and was reset %d time%s" % (len(resets), "" if len(resets) == 1 else "s"),
                   "the last 7 days", ["%s: Windows reset the display driver (Display 4101)" % when(t, x.now)
                                       for t in resets[-6:]],
                   ["Update the graphics driver. If it started after an update, go back to the one before (a clean "
                    "install: DDU, in safe mode).",
                    "Check the GPU's temperature (below) and its power cables (firmly in at both ends).",
                    "Undo any GPU overclock or undervolt."], "#events")


def check_temperature(x, col, part, warn, bad, prog_col, advice):
    s = x.series(col)
    if not s:
        return None
    t_hot, hot = max(s, key=lambda p: p[1])
    over = x.seconds(s, lambda v: v >= warn)
    level = "bad" if hot >= bad else "warn" if over >= 300 else "ok"
    summary = "Hottest %.0f °C at %s" % (hot, when(t_hot, x.now))
    if level == "ok":
        return finding(col, "%s temperature" % part, "ok", summary, "the last 24 hours",
                       link="#charts:24:%s" % col)
    seen = [summary + (" (the busiest then: %s)" % ", ".join(x.leaders_at(t_hot, prog_col, 2, "%"))
                       if x.leaders_at(t_hot, prog_col, 2, "%") else ""),
            "%s at %d °C or more" % (span(over), warn) if over else "Only briefly above %d °C" % warn]
    return finding(col, "%s temperature" % part, level, summary, "the last 24 hours", seen, advice,
                   "#charts:24:%s" % col)


CPU_HEAT = ["Clean the dust out of the CPU cooler and the case's filters.",
            "Check the CPU fan spins, and its fan curve in the BIOS.",
            "If the cooler was fitted or moved recently: its mounting and the thermal paste.",
            "Brief peaks under full load are normal for modern CPUs; hot while idle is the worry."]
GPU_HEAT = ["Clean the GPU's fans and heatsink, and make sure the case draws air through.",
            "Check the GPU's fan curve (the maker's app, or MSI Afterburner).",
            "Cap the frame rate in games (or turn on V-Sync): it cuts the heat a lot."]


def check_rails(x):
    nominal = {"v12_v": ("+12 V", 12.0), "v5_v": ("+5 V", 5.0), "v33_v": ("+3.3 V", 3.3)}
    seen, level, have = [], "ok", False
    for col, (name, nom) in nominal.items():
        s = [v for _t, v in x.series(col)]
        if not s:
            continue
        have = True
        lo, hi = min(s), max(s)
        off = max(abs(lo - nom), abs(hi - nom)) / nom * 100
        line = "%s: %.3f to %.3f V (%.1f %% off at most)" % (name, lo, hi, off)
        if off > 5:
            level = "bad"
            seen.append(line + ": outside the ATX limit of 5 %")
        elif (hi - lo) / nom * 100 > 4 and level != "bad":
            level = "warn"
            seen.append(line + ": it moves a lot")
        else:
            seen.append(line)
    if not have:
        return None
    if level == "ok":
        return finding("rails", "Power supply rails", "ok", "All within the ATX limits (5 %)", "the last 24 hours",
                       link="#power")
    return finding("rails", "Power supply rails", level, "A rail outside the limits" if level == "bad" else
                   "A rail that moves a lot", "the last 24 hours", seen,
                   ["The board's sensors can be a few percent off: measure the rail with a multimeter (a spare SATA "
                    "or Molex plug) before replacing anything.",
                    "If the multimeter agrees, the power supply is out of spec: replace it.",
                    "Reseat the 24-pin and the CPU's 8-pin power plugs."], "#power")


def check_busy(x):
    out = []
    for prog, rows in x.by_program.items():
        if prog == "(all)":
            continue
        busy = [r for r in rows if r[1] > 0 and r[3] / r[1] >= 0.9]
        known = KNOWN.get(prog)
        need = (known.get("busy_min", BUSY_MIN) if known else BUSY_MIN_APP)
        mins = sum(r[1] for r in busy) / 60.0
        if mins < need:
            continue
        # the longest stretch (minutes no more than 3 apart)
        runs, cur = [], []
        for r in sorted(busy, key=lambda r: r[0]):     # (by time only: whole rows can hold None, which won't compare)
            if cur and r[0] - cur[-1][0] > 180:
                runs.append(cur)
                cur = []
            cur.append(r)
        runs.append(cur)
        best = max(runs, key=len)
        seen = ["A core flat out (or more) for %s in the last 24 hours" % span(mins * 60),
                "The longest stretch: %s to %s" % (when(best[0][0] - best[0][1], x.now), when(best[-1][0], x.now))]
        peak = max(rows, key=lambda r: r[3] / r[1] if r[1] else 0)
        if peak[1]:
            seen.append("At its busiest: %s (pid %s)" % (cores(peak[3] / peak[1]), peak[8] or "?"))
        if known:
            seen.insert(0, "%s is %s." % (prog, known["what"]))
            advice = known.get("busy") or [FRESH_START]
            level = "warn"
        else:
            advice = ["Expected if it was working (a game, a render, a build). If it should have been idle, close it, "
                      "or end it in Task Manager.", "If it keeps happening, look for an update to it."]
            level = "info"
        out.append(finding("busy:" + prog, "%s kept the CPU busy" % prog, level,
                           "A core flat out for %s" % span(mins * 60), "the last 24 hours", seen, advice,
                           "#processes:cpu"))
    if not out:
        return [finding("busy", "Programs keeping the CPU busy", "ok", "None: no program held a core for long" if
                        x.programs else "Not enough history yet (it's logged every minute)", "the last 24 hours",
                        link="#processes:cpu")]
    return out


def check_memory(x):
    out = []
    ends = [x.minute_times[-1]] if x.minute_times else []
    ends += [s[-1][0] for s in x.watched_mem.values() if s]
    latest = max(ends) if ends else None
    for prog in set(x.by_program) | set(x.watched_mem):
        if prog in ("(all)", "System interrupts"):
            continue
        s = [(r[0], r[4]) for r in x.by_program.get(prog, []) if r[4] is not None]
        # The watched apps' own minute records go further back (before the programs log began, say). They count only
        # the app's main process, though, where the programs log counts all of its processes: joined only where the
        # two agree (an app of one process, like Explorer), or a browser's other processes would look like a leak.
        w = x.watched_mem.get(prog) or []
        if w and s:
            before = [p for p in w if p[0] < s[0][0] - 30]
            if before and abs(before[-1][1] - s[0][1]) <= max(64.0, 0.1 * s[0][1]):
                s = before + s
        elif w:
            s = w
        if len(s) < 30 or latest is None or s[-1][0] < latest - 180:
            continue
        early = [v for t, v in s if t <= s[0][0] + 3600]
        start = statistics.median(early) if early else s[0][1]
        now = s[-1][1]
        top = max(v for _t, v in s)
        if not (now - start >= GROWN_MB and now >= 2 * start and now >= 0.9 * top):
            continue
        # (1.6.1) More of them open isn't a leak: on 2026-12-27 "claude.exe keeps growing" was 8 processes turned into
        # 21, each the size it had been. So it's judged at the number it began with, unless one process alone is big
        # (BIG_MB: the log names it then).
        by = x.by_program.get(prog) or []
        n0 = statistics.median([r[7] for r in by if r[0] <= s[0][0] + 3600] or [0])
        n1 = by[-1][7] if by else 0
        if n0 and n1 > n0 and not (len(by[-1]) > 9 and by[-1][9]):
            same = now * n0 / n1
            if same - start < GROWN_MB or same < 2 * start:
                continue
        jumps = [(s[i][0], s[i][1] - s[i - 1][1]) for i in range(1, len(s)) if s[i][1] - s[i - 1][1] >= 300]
        seen = ["From %s to %s since %s" % (mb(start), mb(now), when(s[0][0], x.now))]
        if jumps:
            seen.append("It grew in jumps: " + ", ".join("%s (+%s)" % (when(t, x.now), mb(d))
                                                         for t, d in sorted(jumps, key=lambda j: -j[1])[:4]))
            screens = [t for t, _d in jumps if any(0 <= t - s_t <= 180 for s_t in x.displays)]
            if screens:
                seen.append("%s right after the screens changed (a remote session, a monitor, the resolution or "
                            "scaling)" % ("Each jump came" if len(screens) == len(jumps) else
                                          "%d of the jumps came" % len(screens)))
        last = (x.by_program.get(prog) or [None])[-1]
        if last is not None and len(last) > 10 and last[10]:
            seen.append(process_line(last))
        known = KNOWN.get(prog)
        if known:
            seen.insert(0, "%s is %s." % (prog, known["what"]))
        advice = (known or {}).get("memory") or [
            "Close and reopen it to get the memory back.",
            "If it grows again, it's leaking: look for an update to it, or tell its maker."]
        level = "warn" if known or now - start >= 2 * GROWN_MB else "info"
        out.append(finding("memory:" + prog, "%s keeps growing" % prog, level,
                           "Its memory went from %s to %s" % (mb(start), mb(now)), "the last 24 hours", seen, advice,
                           "#processes:mem"))
    if not out:
        return [finding("memory", "Programs' memory", "ok", "No program's memory kept growing" if x.programs else
                        "Not enough history yet (it's logged every minute)", "the last 24 hours", link="#processes:mem")]
    return out


def check_ram(x):
    s = x.series("ram_pct")
    low = sorted(r["t"] for r in x.records if r.get("kind") == "winevent" and
                 r.get("source") == "Microsoft-Windows-Resource-Exhaustion-Detector" and r.get("t") and
                 x.now - r["t"] <= 7 * DAY)
    if not s and not low:
        return None
    total = x.sensor("Psutil/ram_total_gb")
    t_hi, hi = max(s, key=lambda p: p[1]) if s else (None, None)
    over = x.seconds(s, lambda v: v >= 90)
    level = "bad" if low or x.seconds(s, lambda v: v >= 95) >= 300 else "warn" if over >= 900 else "ok"
    summary = "Highest %.0f %%%s" % (hi, " of %.1f GB" % total if total else "") if hi is not None else \
        "Windows ran low on memory"
    if level == "ok":
        return finding("ram", "Memory (RAM)", "ok", summary, "the last 24 hours", link="#charts:24:ram_pct")
    seen = []
    if hi is not None:
        seen.append("%s at %s; %s at 90 %% or more" % (summary, when(t_hi, x.now), span(over) if over else "none"))
        big = x.leaders_at(t_hi, 4, 4, "MB")
        if big:
            seen.append("The biggest then: " + ", ".join(big))
            seen.extend(x.big_processes_at(t_hi))
    seen.extend("%s: Windows ran low on memory (Resource-Exhaustion-Detector 2004)" % when(t, x.now) for t in low[-4:])
    return finding("ram", "Memory (RAM)", level, summary, "the last 24 hours (7 days for low-memory warnings)", seen,
                   ["Close what you don't need: the biggest programs are listed above, and on the Processes tab.",
                    "If one program keeps growing, see its finding here: restarting it gets the memory back.",
                    "Leave the page file to Windows: Settings → System → About → Advanced system settings → "
                    "Performance → Settings → Advanced → Virtual memory → Automatically manage.",
                    "If it's just normal use, more RAM is the fix."], "#charts:24:ram_pct")


# programs that load an AI model into the graphics card: they fill it by design (as many of its layers as fit)
MODEL_SERVERS = {"llama-server.exe", "ollama.exe", "ollama_llama_server.exe", "jan-llama-worker.exe", "lm studio.exe",
                 "koboldcpp.exe", "lmstudio.exe", "llamafile.exe"}


def check_vram(x):
    s = x.series("gpu_vram_mb")
    total = x.sensor("Nvml/gpu_vram_total_mb")
    if not s or not total:
        return None
    t_hi, hi = max(s, key=lambda p: p[1])
    over = x.seconds(s, lambda v: v >= 0.9 * total)
    summary = "Highest %s of %s (%.0f %%)" % (mb(hi), mb(total), 100 * hi / total)
    if over < 600:
        return finding("vram", "Graphics memory", "ok", summary, "the last 24 hours", link="#charts:24:gpu_vram_mb")
    seen = ["%s at 90 %% or more" % span(over)]
    big = x.leaders_at(t_hi, 5, 4, "MB")
    if big:
        seen.append("The biggest users then: " + ", ".join(big))
    held = sum(r[5] or 0 for r in x.minute_at(t_hi) or [] if r[2].lower() in MODEL_SERVERS)
    if held >= 0.5 * total:                                     # (1.6.1)
        return finding("vram", "Graphics memory", "info", summary + ": mostly a local AI model", "the last 24 hours", seen,
                       ["A local AI model fills the card on purpose: as much of it as fits. Nothing's wrong, but a game "
                        "or a video editor has little left while it's loaded: close or unload it first."],
                       "#processes:vram")
    return finding("vram", "Graphics memory", "warn", summary, "the last 24 hours", seen,
                   ["Lower the game's texture quality or resolution.",
                    "Close programs holding graphics memory in the background (a browser playing video, Discord, OBS): "
                    "GPU memory on the Processes tab lists them."], "#processes:vram")


def check_throttle(x):
    """The firmware holding the CPU's speed down: Windows' Kernel-Processor-Power 37 ("the speed of processor N is
    being limited by system firmware"), recorded since 1.2.0. A limit of the board's or the CPU's own: heat, power or
    current. Normal on a laptop on battery; plugged in, or on a desktop, it's why a PC is slower than it should be."""
    from .events import THROTTLE, throttled_seconds
    recs = sorted((r for r in x.records if r.get("kind") == "winevent" and (r.get("source"), r.get("id")) == THROTTLE
                   and r.get("t") and x.now - r["t"] <= 7 * DAY), key=lambda r: r["t"])
    if not recs:
        return finding("throttle", "Slowed down by the firmware", "ok", "No slow-downs recorded", "the last 7 days")
    n = sum(1 + int(r.get("skipped_before") or 0) for r in recs)
    held = [s for s in (throttled_seconds(r) for r in recs) if s is not None]
    days = len({dt.date.fromtimestamp(r["t"]) for r in recs})
    seen = ["Windows recorded it %d time%s on %d day%s, the last at %s" % (n, "" if n == 1 else "s", days,
                                                                        "" if days == 1 else "s",
                                                                        when(recs[-1]["t"], x.now))]
    if held:
        seen.append("Held down for %s in all, as the records say (each of the CPU's threads reports its own)" %
                    span(sum(held)))
    if recs[-1].get("message"):
        seen.append("Windows' words: %s" % recs[-1]["message"][:240])
    hot = x.series("cpu_temp_c")
    hottest = max(v for _t, v in hot) if hot else None
    if hottest is not None:
        seen.append("The CPU's hottest in the last 24 hours: %.0f °C" % hottest)
    ac = dict(x.series("on_ac"))
    on_battery = bool(ac) and all(ac.get(min(ac, key=lambda t: abs(t - r["t"]))) == 0 for r in recs
                                  if x.now - r["t"] <= DAY)
    level = "warn" if hottest is not None and hottest >= 90 else "info"
    advice = ["It's the board or the CPU keeping to a limit (heat, power or current): no fault by itself, but a reason "
              "the PC is slower than it should be.",
              "If the CPU runs hot (above), clean the dust out of the cooler and the vents; a laptop needs its vents "
              "clear (a hard surface, not a bed or a lap).",
              "Check the power plan's maximum processor state is 100 % (Control Panel → Power Options → Change plan "
              "settings → Change advanced power settings → Processor power management), and update the BIOS."]
    if on_battery:
        advice.insert(0, "It came on battery: a laptop holds the CPU back on battery to last longer. Plugged in, it "
                         "should stop.")
    return finding("throttle", "Slowed down by the firmware", level, "The firmware held the CPU's speed down %d time%s"
                   % (n, "" if n == 1 else "s"), "the last 7 days", seen, advice, "#events")


def sleep_spans(records):
    """The sleeps in the records, as [(went to sleep, woke)] epoch seconds, oldest first: Power-Troubleshooter 1 (back
    from sleep, with both times), Modern Standby's Kernel-Power 506 to 507, and the service's own "going to sleep" to
    "woke up". One sleep can be in more than one: overlapping spans are one."""
    from .events import sleep_span
    spans, start_ms, start_s = [], None, None
    for r in sorted(records, key=lambda r: r.get("t") or 0):
        t = r.get("t")
        got = sleep_span(r) if r.get("kind") == "winevent" else None
        if got:
            spans.append(got)
        elif r.get("kind") == "winevent" and r.get("source") == "Microsoft-Windows-Kernel-Power" and t:
            if r.get("id") == 506:
                start_ms = t
            elif r.get("id") == 507 and start_ms is not None:
                spans.append((start_ms, t))
                start_ms = None
        elif r.get("kind") == "power" and t:
            ev = str(r.get("event") or "")
            if ev == "going to sleep":
                start_s = t
            elif ev.startswith("woke up") and start_s is not None:
                spans.append((start_s, t))
                start_s = None
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


SLEEP_MIN = 1800                  # seconds: shorter sleeps say little about the drain


def check_sleep(x):
    """A laptop's battery while asleep (each sleep on battery of half an hour or more, the last 7 days): what it lost.
    A laptop asleep should lose a few percent overnight; one that loses much more is woken again and again, or never
    really sleeps (Modern Standby stays connected)."""
    spans = []
    for slept, woke, before, after in x.sleep_battery:
        if woke - slept < SLEEP_MIN or not before or not after or before[2] != 0 or after[2] != 0:
            continue                       # (plugged in at either end, or no reading of the charge)
        spans.append((slept, woke, max(0.0, before[1] - after[1])))
    if not spans:
        return None
    rate = lambda s: s[2] / ((s[1] - s[0]) / 3600.0)        # noqa: E731
    worst = max(spans, key=rate)
    level = "warn" if rate(worst) >= 3 and worst[2] >= 10 else "ok"
    summary = "The most it lost: %.0f %% in %s asleep (%.1f %% an hour)" % (worst[2], span(worst[1] - worst[0]),
                                                                           rate(worst))
    seen = ["%s: lost %.0f %% in %s asleep (%.1f %% an hour)" % (when(s[0], x.now), s[2], span(s[1] - s[0]), rate(s))
            for s in spans[-6:]]
    advice = [] if level == "ok" else [
        "Asleep, a laptop should lose a few percent overnight. More means something keeps waking it, or it doesn't "
        "really sleep.",
        "Run powercfg /sleepstudy in a terminal: it writes sleepstudy-report.html, with what used the battery in each "
        "sleep.",
        "What can wake it: powercfg /waketimers, and powercfg /devicequery wake_armed. In Device Manager, the mouse's "
        "or the network adapter's Power Management tab turns off \"Allow this device to wake the computer\".",
        "To lose nothing overnight: hibernate instead of sleeping (Power Options → Choose what closing the lid does)."]
    return finding("sleep", "Battery while asleep", level, summary, "the last 7 days", seen, advice, "#events")


def battery_sensor(x, name):
    """A laptop battery's reading from LibreHardwareMonitor ("Designed Capacity", "Fully-Charged Capacity" in mWh,
    "Degradation Level" in %), or None."""
    for s in x.sensors:
        if isinstance(s, dict) and str(s.get("id", "")).split("/")[0].split("#")[0] == "Battery" and \
                s.get("name") == name and isinstance(s.get("value"), (int, float)):
            return s["value"]
    return None


def battery_use(x):
    """The last day on battery, from the 5-second log: (hours on battery, %/hour drained, (t, lowest %) or None).
    A stretch on battery is unbroken rows unplugged (a gap over a minute, a sleep, ends it); the drain counts the
    stretches of 10 minutes or more."""
    ac = dict(x.series("on_ac"))
    rows = [(t, v) for t, v in x.series("battery_pct") if ac.get(t) == 0]
    hours = drop = drop_h = 0.0
    low = None
    run = []
    for t, v in rows + [(None, None)]:
        if run and (t is None or t - run[-1][0] > 60):
            length = run[-1][0] - run[0][0]
            hours += length / 3600
            if length >= 600 and run[0][1] > run[-1][1]:
                drop += run[0][1] - run[-1][1]
                drop_h += length / 3600
            run = []
        if t is not None:
            run.append((t, v))
            if low is None or v < low[1]:
                low = (t, v)
    return hours, (drop / drop_h if drop_h >= 0.25 else None), low


def check_battery(x):
    """A laptop's battery: how much of its charge it still holds (its wear), how fast it drained on battery over the
    last day, and how low it ran. Desktops have none: no finding."""
    designed, full = battery_sensor(x, "Designed Capacity"), battery_sensor(x, "Fully-Charged Capacity")
    wear = None
    if designed and full and designed > 0 and 0 < full <= designed * 1.2:
        wear = max(0.0, 100.0 * (1 - full / designed))
    elif battery_sensor(x, "Degradation Level") is not None:
        wear = max(0.0, float(battery_sensor(x, "Degradation Level")))
    pct = x.series("battery_pct")
    if wear is None and not pct:
        return None
    hours, rate, low = battery_use(x)
    seen, advice, level = [], [], "ok"
    if wear is not None:
        seen.append(("Holds %.0f Wh of the %.0f Wh it was made for: %.0f %% worn" % (full / 1000, designed / 1000, wear))
                    if designed and full and designed > 0 and 0 < full <= designed * 1.2 else "%.0f %% worn" % wear)
        summary = "Holds %.0f %% of the charge it held new" % (100 - wear)
        if wear >= 40:
            level = "warn"
            advice += ["It holds well under what it was made for: plan to replace it (the maker's own part, or one made "
                       "for this exact model).",
                       "Until then, keep it plugged in for long work: a worn battery can cut out suddenly near empty, "
                       "before Windows' low-battery warning."]
        elif wear >= 20:
            level = "info"
            advice += ["Normal for a battery a few years old. To slow it down: if the laptop's BIOS or its maker's app "
                       "has a charge limit (\"battery charge limit\", \"conservation mode\"), set it to about 80 %, and "
                       "keep the laptop out of the heat."]
    else:
        summary = "Its charge is logged; it doesn't report its wear"
    if hours >= 0.1:
        line = "On battery for %s in the last 24 hours" % span(hours * 3600)
        if rate:
            line += ", draining about %.0f %% an hour: a full charge would last about %s at that rate" % (
                rate, span(max(600, round(100 / rate * 6) * 600)))           # (an estimate: to 10 minutes)
        seen.append(line)
    if low and low[1] <= 5:
        seen.append("Ran down to %.0f %% on battery at %s" % (low[1], when(low[0], x.now)))
        if level == "ok":
            level = "info"
        advice.append("It ran nearly empty: set what Windows does at its critical level to Hibernate (Control Panel → "
                      "Power Options → Change plan settings → Change advanced power settings → Battery → Critical "
                      "battery action), so running out never loses work.")
    if pct:
        ac = dict(x.series("on_ac"))
        t, v = pct[-1]
        state = {1: "plugged in", 0: "on battery"}.get(ac.get(t))
        seen.append("Now %.0f %%" % v + (", " + state if state else ""))
    if level != "ok":
        advice.append("Its whole history: run powercfg /batteryreport in a terminal; it writes battery-report.html, with "
                      "the capacity it held over the months.")
    return finding("battery", "Battery", level, summary, "now and the last 24 hours", seen, advice,
                   "#charts:24:battery_pct")


def check_disk(x):
    from .disks import system_drive
    pc = x.status.get("pc") or {}
    warn = x.cfg.get("disk_warn_gb") or 10
    # (the drive Windows is on: until 1.1.4 this looked for C:, and a PC with Windows on another drive had no check)
    drive = system_drive()
    sysd = [d for d in pc.get("disks") or [] if str(d.get("mount", "")).upper().startswith(drive)]
    if not sysd:
        return None
    d = sysd[0]
    free, total = d.get("free_gb") or 0, d.get("total_gb") or 0
    fast = [p for p in x.status.get("problems") or [] if "filling up fast" in p and drive in p]
    summary = "%.0f GB free of %.0f GB" % (free, total)
    level = "bad" if free < warn else "warn" if fast or (total and free < 0.1 * total) or free < 2 * warn else "ok"
    title, link = "Space on %s" % drive, "#charts:168:disk:%s" % drive
    window = "now, and the last 7 days"
    seen = list(fast) or [summary + " now"]
    advice = ["Settings → System → Storage → Temporary files (or Disk Cleanup → Clean up system files).",
              "Turn on Storage Sense, so Windows keeps it clean.",
              "Move or delete big folders (Downloads, old installers, game libraries): WizTree or WinDirStat "
              "(free) shows what's big."]
    # (1.6.0) the week, not only now: until then a drive that had run out four days ago read "34 GB free"
    spells = sorted(x.disk_spells, key=lambda s: s["lowest"])
    page = False
    for s in sorted(spells, key=lambda s: s["start"])[-4:]:
        line = "%s: down to %.1f GB free%s" % (when(s["lowest_t"], x.now), s["lowest"],
                                               ", under %g GB for %s" % (warn, span(s["under_s"]))
                                               if s["under_s"] >= 120 else "")
        if (s.get("page_grew") or 0) >= 2:
            page = True
            line += "; the page file grew by %.1f GB then" % s["page_grew"]
        elif s.get("writers"):
            line += "; wrote the most then: %s" % ", ".join("%s (%s)" % (n, mb(v)) for n, v in s["writers"][:3])
        seen.append(line)
    if spells:
        worst = spells[0]
        if worst["lowest"] < FULL_DRIVE_GB:
            level = "bad"
            summary = "%s ran out of space %s (%.1f GB free); %.0f GB free now" % (
                drive, when(worst["lowest_t"], x.now), worst["lowest"], free)
            advice.insert(0, "A drive that runs out makes programs fail and Windows unstable (see Programs crashing). "
                             "What filled it is above where it could be told; the chart shows when.")
        elif level != "bad":
            level = "warn"
            summary = "%s was down to %.1f GB free %s; %.0f GB free now" % (
                drive, worst["lowest"], when(worst["lowest_t"], x.now), free)
    if page:
        advice.append("The page file grows when programs ask for more memory than the PC has, and it grows on the "
                      "Windows drive, by tens of GB within minutes. Close what holds the memory (see Memory (RAM)), or "
                      "give the page file a fixed size or another drive: System → About → Advanced system settings → "
                      "Performance → Advanced → Virtual memory.")
    # the other drives: one that ran out stops whatever writes to it
    other = x.cfg.get("disk_warn_other_gb", 5) or 0
    for d2 in sorted(x.disk_week):
        ts, vals = x.disk_week[d2]
        if d2 == drive or not vals or not other:
            continue
        low = min(vals)
        if low < other:
            seen.append("%s was down to %.1f GB free %s (%.0f GB free now)" % (
                d2, low, when(ts[vals.index(low)], x.now), vals[-1]))
            if level == "ok":
                level, summary = "warn", "%s was down to %.1f GB free; %s has %.0f GB" % (d2, low, drive, free)
    if level == "ok":
        return finding("disk", title, "ok", summary, window, link=link)
    return finding("disk", title, level, summary, window, seen, advice, link)


def check_update(x):
    text = (x.status.get("attributes") or {}).get("windows_update") or ""
    m = re.match(r"waiting for a restart since (\d{4}-\d\d-\d\d \d\d:\d\d)", text)
    if not m:
        return finding("update", "Windows Update", "ok", "No update waiting for a restart", "now")
    since = dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M").timestamp()
    return finding("update", "Windows Update", "warn" if x.now - since > 2 * DAY else "info",
                   "An update has been waiting for a restart for %s" % span(x.now - since), "now", [text],
                   ["Restart when it suits you: the update finishes then."])


def check_uptime(x):
    boot = (x.status.get("pc") or {}).get("boot_epoch")
    if not boot:
        return None
    up = x.now - boot
    if up < 14 * DAY:
        return finding("uptime", "Uptime", "ok", "Up for %s" % ("%d days" % (up // DAY) if up >= 2 * DAY else
                                                                 span(up)), "now")
    return finding("uptime", "Uptime", "info", "Up for %d days" % (up // DAY), "now", [],
                   ["Restart now and then: it gets back memory that programs have grown into, and finishes updates."])


def week_lines(x):
    """The last 7 days in a few short lines (1.6.0), for the weekly notification: the power-offs, the crashes, a
    Windows drive that ran low, hardware errors, the UPS on battery or not read, the problems HW Blackbox raised.
    [] for a week with none of them."""
    week = [r for r in x.records if r.get("t") and x.now - r["t"] <= 7 * DAY]
    lines = []
    recent = [(t, p) for t, p in ((parse_iso(p.get("went_down") or "") or parse_iso(p.get("boot") or ""), p)
                                  for p in x.power_offs if not p.get("mine")) if t and x.now - t <= 7 * DAY]
    offs = [t for t, p in recent if cause_of(p) != "sleep"]
    if len(offs) < len(recent):
        lines.append("it didn't wake from sleep %s" % ("once" if len(recent) - len(offs) == 1 else "%d times" % (
            len(recent) - len(offs))))
    if offs:
        lines.append("%d power-off%s (the last %s)" % (len(offs), "" if len(offs) == 1 else "s", when(max(offs), x.now)))
    crashes = collections.Counter()
    for r in week:
        if r.get("kind") == "exit" and "crash" in (r.get("meaning") or ""):
            crashes[r.get("app") or r.get("exe") or "?"] += 1
        elif r.get("kind") == "winevent" and r.get("source") == "Application Error":
            crashes[r.get("app") or ((r.get("inserts") or ["?"])[0])] += 1
    if crashes:
        n = sum(crashes.values())
        lines.append("%d program crash%s (%s)" % (n, "" if n == 1 else "es", ", ".join(a for a, _n in crashes.most_common(3))))
    if x.disk_spells:
        worst = min(x.disk_spells, key=lambda s: s["lowest"])
        lines.append("%s down to %.1f GB free (%s)" % (x.system_drive or "the Windows drive", worst["lowest"],
                                                       when(worst["lowest_t"], x.now)))
    hw = sum(1 for r in week if r.get("kind") == "winevent" and r.get("source") == "Microsoft-Windows-WHEA-Logger")
    if hw:
        lines.append("%d hardware error record%s" % (hw, "" if hw == 1 else "s"))
    ups = [r for r in week if r.get("kind") == "ups"]
    on_battery = sum(1 for r in ups if r.get("event") == "on battery")
    if on_battery:
        lines.append("the UPS on battery %d time%s" % (on_battery, "" if on_battery == 1 else "s"))
    lost = 0.0
    for r in ups:
        if r.get("event") == "not answering" and not r.get("laptop"):
            back = next((b for b in ups if b.get("event") in ("connected", "forgotten") and b["t"] >= r["t"]), None)
            lost += (back["t"] if back else x.now) - r["t"]
    if lost >= 600:
        lines.append("the UPS not read for %s" % span(lost))
    raised = {r.get("text") for r in week if r.get("kind") == "problem" and r.get("event") == "started"}
    if raised:
        lines.append("%d problem%s raised" % (len(raised), "" if len(raised) == 1 else "s"))
    return lines


def run(d):
    x = Inputs(d)
    checks = []
    steps = [check_problems, check_power_offs, check_wake, check_ups, check_wall, check_hardware, check_crashes, check_display_resets,
             check_drives,
             lambda x: check_temperature(x, "cpu_temp_c", "CPU", 85, 95, 3, CPU_HEAT),
             lambda x: check_temperature(x, "gpu_temp_c", "GPU", 83, 90, 6, GPU_HEAT),
             check_rails, check_throttle, check_busy, check_memory, check_ram, check_vram, check_battery, check_sleep,
             check_disk, check_setup, check_update, check_uptime]
    for step in steps:
        try:
            got = step(x)
        except Exception as e:                       # (a check that can't run says so; the rest still do)
            got = finding("error", "A check couldn't run", "info", "%s: %s" % (type(e).__name__, e), "now")
        if got:
            checks.extend(got if isinstance(got, list) else [got])
    checks.sort(key=lambda c: ORDER.get(c["level"], 9))
    counts = collections.Counter(c["level"] for c in checks)
    return {"checks": checks, "counts": dict(counts), "at": x.now}
