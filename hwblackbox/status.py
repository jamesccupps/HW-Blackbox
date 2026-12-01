r"""One status for everything: "ok" or "problem", the problems in words, and the facts Home Assistant shows.
Written to state\status.json every 30 s (the dashboard reads it) and sent to Home Assistant every minute."""
import datetime as dt
import os
import shutil
import socket
import sys
import time

import psutil

from . import VERSION
from .poweroff import last_dirty_shutdown
from .sensors import SLOW_CPU_AGE
from .util import iso_at, now_iso, parse_iso

_disks = {"at": 0.0, "list": []}


def disks():
    """The fixed drives and their free space (looked at every 10 minutes: a network or removable drive makes the
    look slow)."""
    if time.time() - _disks["at"] > 600:
        out = []
        for p in psutil.disk_partitions(all=False):
            if "fixed" not in (p.opts or ""):
                continue
            try:
                u = shutil.disk_usage(p.mountpoint)
            except OSError:
                continue
            out.append({"mount": p.mountpoint, "total_gb": round(u.total / 2**30, 1),
                        "free_gb": round(u.free / 2**30, 1)})
        _disks.update(at=time.time(), list=out)
    return _disks["list"]


RESTART_KEYS = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                r"SOFTWARE\Microsoft\Windows\WindowsUpdate\Auto Update\RebootRequired")


def restart_pending_since():
    """When Windows Update (or servicing) started waiting for a restart, as epoch seconds (the oldest of its keys'
    last-written times); None if it isn't waiting."""
    import winreg
    times = []
    for key in RESTART_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                times.append(winreg.QueryInfoKey(k)[2] / 1e7 - 11644473600)    # (100 ns units since 1601)
        except OSError:
            continue
    return min(times) if times else None


def host_facts():
    """This PC, as the status file records it (so a copied data folder still says which PC it came from)."""
    v = sys.getwindowsversion()
    return {"host": socket.gethostname(), "boot_epoch": psutil.boot_time(), "disks": disks(),
            "threads": psutil.cpu_count(),               # (logical processors: what 100 % of the CPU is)
            "windows": "Windows %s, build %d" % ("11" if v.build >= 22000 else "10", v.build)}

# What Home Assistant gets: the facts that change rarely. HA keeps a history row for every change of state OR
# attributes, so per-minute numbers (CPU, memory, the last sample's time) stay in status.json; HA still sees every
# report through the sensor's last_reported, which an alert for "gone quiet" can use.
HA_KEYS = ("sensors", "rails", "cpu_temperature", "watcher", "session_agent", "boot", "last_incident",
           "last_shutdown", "last_power_loss", "last_power_loss_died_at", "windows_update", "last_hardware_error",
           "last_drive_error", "drives", "ups", "ups_last_event")

# A UPS's readings, as sensors of their own in Home Assistant (from 1.3.0): numbers with units, so Home Assistant
# charts them and keeps their long-term statistics. (key in the reading, the entity's ending, its name, unit,
# device class)
UPS_SENSORS = (("input_v", "input_voltage", "UPS input voltage", "V", "voltage"),
               ("output_v", "output_voltage", "UPS output voltage", "V", "voltage"),
               ("load_w", "load", "UPS load", "W", "power"),
               ("load_pct", "load_percent", "UPS load (of its capacity)", "%", None),
               ("charge_pct", "battery", "UPS battery", "%", "battery"),
               ("runtime_min", "runtime", "UPS runtime", "min", "duration"),
               ("battery_v", "battery_voltage", "UPS battery voltage", "V", "voltage"))


PAWNIO_HOW = ("run Setup.exe again and answer yes to installing it (or, as admin: winget install namazso.PawnIO, "
              "then restart the PC)")


def sensor_problems(sens, a):
    """The problems with the CPU's and the board's sensors (read elevated), with what's true in a["rails"],
    a["cpu_temperature"] and a note for the page in a["board_note"].
    Until 1.0.9 a PC without rails always had the problem "No rail voltages (the sensor driver may be gone)": wrong on
    a laptop (there are no rails to read), and only a guess on a desktop. Now the driver's state says which it is."""
    out = []
    driver = sens.get("driver")                       # PawnIO: "running", "stopped", "missing"; None: can't be told
    chip, before, portable = sens.get("board_chip"), sens.get("board_chip_before"), sens.get("portable")
    no_driver = driver is not None and driver not in ("running", "starting")
    rails_ok, temp_ok = bool(sens.get("rails_ok")), bool(sens.get("cpu_temp_ok"))
    expected = bool(chip or before) or (driver is None and not portable)    # (unknown driver: as before 1.0.9)
    a["cpu_temperature"] = "ok" if temp_ok else "missing"
    a["rails"] = "ok" if rails_ok else "missing" if expected or (no_driver and not portable) else "none on this PC"
    if no_driver:
        what = "the CPU's temperature and power" + ("" if portable else ", the rail voltages")
        out.append("The PawnIO driver %s, so there's no reading of %s: %s" % (
            "isn't installed" if driver == "missing" else "isn't running (%s)" % driver, what, PAWNIO_HOW))
    elif not rails_ok and chip:
        out.append("No rail voltages from the board's sensor chip (%s)" % chip)
    elif not rails_ok and before:
        out.append("The board's sensor chip (%s) didn't answer when the service started: no rail voltages. Restart "
                   "the service, as admin: Restart-Service HWBlackbox" % before)
    elif not rails_ok and expected:
        out.append("No rail voltages (the sensor driver, PawnIO, may be gone)")
    if a["rails"] == "none on this PC":
        a["board_note"] = ("A laptop: no power supply rails to read" if portable else
                           "No board sensor chip that LibreHardwareMonitor can read, so no rail voltages")
    if not temp_ok and not no_driver:
        held = sens.get("cpu_age_s")
        if held is not None and held > SLOW_CPU_AGE:
            out.append("No CPU readings for %d s: reading the CPU's sensors is held up (a core kept busy by another "
                       "program, or the sensor driver)" % held)
        elif driver == "running":
            out.append("No CPU temperature: LibreHardwareMonitor reads none from this CPU")
        else:
            out.append("No CPU temperature (the sensor driver, PawnIO, may be gone)")
    return out


def build(svc):
    """(state, problems, attributes) from the service's parts."""
    now = time.time()
    cfg = svc.cfg
    problems, a = [], {}
    sens = svc.sensors.status() if svc.sensors else None
    if svc.sensors:
        svc.sensors.status_cache = sens
    elif svc.want_sensors:
        a["sensors"] = "not logging"
        if now - svc.started > 120:
            problems.append("The sensors haven't started (see the service's error records)")
    if sens is not None:
        age = sens.get("last_sample_age_s")
        if age is None and sens.get("last_sample"):           # (no row written yet by this run: the row's own time)
            last = parse_iso(sens["last_sample"])
            age = now - last if last else None
        woke = svc.since_wake() if hasattr(svc, "since_wake") else None
        if age is not None and woke is not None and woke < age:
            age = woke              # (the PC has just woken from sleep: the lane gets its usual minute from then)
        a["sensors"] = "logging" if age is not None and age < 60 else "not logging"
        if a["sensors"] != "logging":
            problems.append("The sensors aren't logging" + ("" if age is None else " (last sample %d min ago)"
                                                             % (age // 60)))
        if sens.get("admin"):
            problems.extend(sensor_problems(sens, a))
        else:
            a["rails"] = a["cpu_temperature"] = "not elevated"
        fast = sens.get("fast_interval_s") or cfg["sensors"]["rails_interval_s"]
        hz = sens.get("fast_hz")
        # A note for the page, not a problem: the rails are still read, only less often, and what they read is what
        # matters. (The lane stopping is a problem: the supervisor's "stuck"; the lane failing to write, below.) Until
        # 1.0.7 this was a problem, and a core kept busy all night by another program sent five phone alerts that read
        # like a fault in the power.
        failed = {k: v for k, v in (sens.get("write_errors") or {}).items() if v and v[0] is not None and v[0] < 90}
        if svc.sensors.rails_on() and hz is not None and fast and hz < 0.8 / fast and "the rails log" not in failed:
            a["rails_note"] = "read %.1f times a second instead of %g: still read, only less often" % (
                hz, round(1 / fast, 2))
    else:
        failed = {}
    # A log that couldn't be written in the last minute and a half (a full drive, a file held by another program):
    # until 1.2.0 that showed nowhere, or as the rails being "read less often". The words stay the same while it lasts.
    jrnl = getattr(svc, "jrnl", None)
    j_at, j_err = getattr(jrnl, "error_at", None), getattr(jrnl, "last_error", None)
    if j_at is not None and time.monotonic() - j_at < 90:
        failed["the records"] = [round(time.monotonic() - j_at, 1), j_err]
    if failed:
        first = failed[sorted(failed)[0]][1]
        problems.append("HW Blackbox couldn't write %s in the last minute (%s): is the drive full?" % (
            " and ".join(sorted(failed)), first))
    lds = last_dirty_shutdown() or {}
    a["last_power_loss_died_at"] = lds.get("time_of_death")
    a["watcher"] = "running" + (" (test)" if svc.test else "")
    if svc.watcher.events and not any(v is not None for v in svc.watcher.events.last.values()):
        problems.append("Windows' event logs can't be read")
    # the session agents
    view = svc.agents.view
    signed_in = [s for s in view if s["state"] in ("active", "connected", "disconnected")]
    if not signed_in:
        a["session_agent"] = "nobody signed in"
    else:
        down = [s for s in signed_in if s["state"] == "active" and s["agent"] != "running"]
        a["session_agent"] = "running" if not down else "not running"
        for s in down:
            since = svc.agent_down.setdefault(s["session"], now)
            if now - since > 600:
                problems.append("The session agent isn't running for %s (%d min)" % (s["user"], (now - since) // 60))
        for sid in list(svc.agent_down):
            if sid not in {s["session"] for s in down}:
                del svc.agent_down[sid]
    # the ports
    if svc.ports.listed:
        problems.extend(svc.ports.problems[k] for k in sorted(svc.ports.problems))
        a["ports_listening"] = svc.ports.listening_count()
    if svc.ports.error:
        problems.append("The port check failed: %s" % svc.ports.error)
    # the UPS (when there's one on USB): its state for Home Assistant, and what needs a person as problems
    ups = getattr(svc, "ups", None)
    if ups is not None and ups.state_word():
        a["ups"] = ups.state_word()
        if ups.last_event:
            a["ups_last_event"] = ups.last_event
        problems.extend(ups.problems())
    free = svc.disks.free_gb()
    if free is not None:
        a["disk_free_gb"] = round(free, 1)
    problems.extend(svc.disks.problems(cfg))
    problems.extend(svc.drives.problems())
    if svc.drives.latest:
        d = svc.drives.latest[1]
        bad = [x for x in d if x.get("health") not in ("healthy", None)]
        a["drives"] = "%d healthy" % len(d) if not bad else ", ".join("disk %s %s" % (x["disk"], x["health"]) for x in bad)
    # (a note, not a problem: Windows decides when, and it isn't something wrong)
    try:
        since = restart_pending_since()
    except Exception:
        since = None
    a["windows_update"] = ("waiting for a restart since %s" % dt.datetime.fromtimestamp(since).strftime("%Y-%m-%d %H:%M")
                           if since else "no restart waiting")
    stuck = [name for name, age in svc.thread_ages().items() if age is not None and age > svc.STUCK.get(name, 120)]
    if stuck:
        problems.append("Part of the service is stuck: %s" % ", ".join(stuck))
    if cfg.get("error"):
        problems.append(cfg["error"])
    a["logs_mb"] = svc.watcher.logs_mb
    a["boot"] = dt.datetime.fromtimestamp(psutil.boot_time()).isoformat(timespec="seconds")
    a["version"] = VERSION
    a.update(svc.watcher.notes)
    return ("problem" if problems else "ok"), problems, a


def write(svc, state, problems, attrs):
    """state\\status.json: everything the dashboard shows about the service."""
    from .util import write_json
    from . import paths
    me = svc.me
    try:
        mem = round(me.memory_info().private / 2**20, 1)
    except Exception:
        mem = None
    write_json(paths.P.status, {
        "ts": now_iso(), "version": VERSION, "pid": os.getpid(), "started": svc.started_iso, "test": svc.test,
        "state": state, "problems": problems, "attributes": attrs, "pc": host_facts(),
        "sensors": svc.sensors.status_cache if svc.sensors else None,
        "apps": sorted("%s/%d" % (t.exe, t.pid) for t in svc.watcher.tracked.values() if t.main),
        "agents": svc.agents.view, "ha": svc.ha_result(), "cpu_pct": svc.cpu_pct, "mem_mb": mem,
        "threads": {k: None if v is None else round(v, 1) for k, v in svc.thread_ages().items()},
        "event_logs": {log: pos is not None for log, pos in svc.watcher.events.last.items()},
        # (the port check's last look: ports.json is written only when the table changes, from 1.2.0)
        "ports_checked": iso_at(svc.ports.checked) if getattr(svc.ports, "checked", None) else None,
        "ups": svc.ups.view() if getattr(svc, "ups", None) is not None else None,
        "config_error": svc.cfg.get("error"), "data_dir": paths.P.data,
        "last_dirty_shutdown": last_dirty_shutdown()}, durable=True)


def ha_payload(svc, state, problems, attrs):
    ha = svc.cfg.get("home_assistant") or {}
    out = {k: attrs[k] for k in HA_KEYS if k in attrs}
    if attrs.get("disk_free_gb") is not None:
        out["disk_free_gb"] = int(attrs["disk_free_gb"])
    if attrs.get("logs_mb") is not None:
        out["logs_gb"] = round(attrs["logs_mb"] / 1024, 1)
    out.update({"problems": problems, "friendly_name": ha.get("name") or "HW Blackbox", "icon": "mdi:monitor-eye",
                "version": VERSION})
    return {"state": state, "attributes": out}


def ha_ups_states(svc):
    """[(entity, its state)] for the UPS's sensors in Home Assistant: its readings, and its state in words with the
    rest as attributes. [] without a UPS, or with ups.home_assistant false. A UPS that stops answering reads
    "unavailable" (Home Assistant leaves those out of its charts and statistics)."""
    ups = getattr(svc, "ups", None)
    if ups is None or not ups.state_word() or not (svc.cfg.get("ups") or {}).get("home_assistant", True):
        return []
    base = (svc.cfg.get("home_assistant") or {}).get("ups_entities") or "sensor.%s_ups" % _slug(socket.gethostname())
    host = socket.gethostname()
    v = ups.view() or {}
    answering = v.get("answering")
    out = []
    for key, end, name, unit, cls in UPS_SENSORS:
        val = v.get(key) if answering else None
        attrs = {"unit_of_measurement": unit, "state_class": "measurement", "friendly_name": "%s %s" % (host, name)}
        if cls:
            attrs["device_class"] = cls
        else:
            attrs["icon"] = "mdi:gauge"
        out.append(("%s_%s" % (base, end), {"state": "unavailable" if val is None else val, "attributes": attrs}))
    model = " ".join(x for x in (v.get("maker"), v.get("model")) if x)
    out.append(("%s_status" % base, {"state": ups.state_word(), "attributes": {
        "friendly_name": "%s UPS" % host, "icon": "mdi:battery-charging-high" if v.get("on_battery") is False
        else "mdi:battery-alert", "model": model or None, "flags": v.get("flags") or [],
        "last_event": v.get("last_event"), "on_battery_since": v.get("on_battery_since"),
        "self_test": v.get("test"), "nominal_va": v.get("nominal_va"), "nominal_w": v.get("nominal_w"),
        "transfer_low_v": v.get("transfer_low_v"), "transfer_high_v": v.get("transfer_high_v")}}))
    return out


def _slug(text):
    from .config import slug
    return slug(text)
