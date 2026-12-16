r"""The settings, changed from a window of their own (1.6.0): `python -m hwblackbox settings`, as admin, which the
page's Settings tab starts through Windows' admin prompt.

config.json belongs to the administrators, and the page changes nothing but its user's own things: so the page starts
this fixed command and nothing from the page goes into it; what's typed here is checked the way the service reads
config.json (config.check_settings) before anything is written. Until 1.6.0 the limits and the watch list could only
be changed by editing config.json by hand.

The drive limits take effect within a minute; the rest when the service starts again, which this offers to do."""
import json

from . import config, paths
from .util import read_json, write_json

# (the setting's dotted key, what it is, its unit, a note)
NUMBERS = [
    ("disk_warn_gb", "Warn when the Windows drive has less than", "GB free", ""),
    ("disk_full_gb", "Call it almost full (and say so again) below", "GB free", ""),
    ("disk_drop_gb", "Warn when it loses this much within an hour", "GB", "0: never"),
    ("disk_warn_other_gb", "Warn when another drive has less than", "GB free", "0: never"),
    ("ups.lost_problem_min", "A UPS that isn't being read is a problem after", "min", "0: never"),
    ("sensors.keep_days", "Keep the sensor logs for", "days", ""),
    ("events.keep_days", "Keep the records for", "days", ""),
]
SWITCHES = [("updates.check", "Ask GitHub once a day whether there's a new version")]
LIVE = ("disk_warn_gb", "disk_full_gb", "disk_drop_gb", "disk_warn_other_gb")


def get(cfg, key):
    node = cfg
    for part in key.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node


def view(cfg=None):
    """The settings the page shows (read only there): [{"key", "label", "value", "unit", "note"}], and the watch
    list's labels."""
    cfg = cfg or config.load()
    rows = [{"key": k, "label": label, "value": get(cfg, k), "unit": unit, "note": note}
            for k, label, unit, note in NUMBERS]
    rows += [{"key": k, "label": label, "value": "yes" if get(cfg, k) else "no", "unit": "", "note": ""}
             for k, label in SWITCHES]
    return {"rows": rows, "watch": [r.get("label") or r.get("exe") for r in cfg.get("watch") or []]}


def save(items, path=None):
    """Checked KEY=VALUE settings into config.json (the file's other settings kept). ValueError when one can't be
    taken; nothing is written then."""
    path = path or paths.P.config
    config.check_settings(items)
    cfg = read_json(path)
    cfg = cfg if isinstance(cfg, dict) else {}
    for item in items:
        parts, val = config.parse_item(item)
        config.put(cfg, parts, val, item)
    write_json(path, cfg, indent=2)


def menu(read=input, say=print, path=None, restart=None):
    """The window's conversation. Returns 0. read / say / restart are the keyboard, the screen and the service's
    restart (given by the tests)."""
    path = path or paths.P.config
    changed, needs_restart = [], False
    while True:
        cfg = config.load(path)
        say("\nHW Blackbox: settings (%s)\n" % path)
        n = 0
        for key, label, unit, note in NUMBERS:
            n += 1
            say(" %2d  %-50s %6s %-8s %s" % (n, label, get(cfg, key), unit, "(%s)" % note if note else ""))
        for key, label in SWITCHES:
            n += 1
            say(" %2d  %-50s %6s" % (n, label, "yes" if get(cfg, key) else "no"))
        n += 1
        watch = cfg.get("watch") or []
        say(" %2d  The apps to watch: %s" % (n, ", ".join(r.get("label") or r["exe"] for r in watch) or "none"))
        pick = read("\nA number to change it, or Enter to finish: ").strip()
        if not pick:
            break
        if not pick.isdigit() or not 1 <= int(pick) <= n:
            say("That isn't one of the numbers.")
            continue
        i = int(pick) - 1
        try:
            if i < len(NUMBERS):
                key, label, unit, note = NUMBERS[i]
                val = read("%s (%s%s), now %s: " % (label, unit, "; " + note if note else "", get(cfg, key))).strip()
                if not val:
                    continue
                save(["%s=%s" % (key, val)], path)
            elif i < len(NUMBERS) + len(SWITCHES):
                key, label = SWITCHES[i - len(NUMBERS)]
                val = "false" if get(cfg, key) else "true"
                save(["%s=%s" % (key, val)], path)
            else:
                key = "watch"
                if not change_watch(watch, read, say, path):
                    continue
        except ValueError as e:
            say("Not changed: %s" % e)
            continue
        changed.append(key)
        needs_restart = needs_restart or key not in LIVE
        say("Saved.")
    if not changed:
        say("Nothing was changed.")
        return 0
    if needs_restart:
        yes = read("These take effect when the service starts again (a few seconds without readings). "
                   "Restart it now? [Y/n] ").strip().lower()
        if yes in ("", "y", "yes"):
            try:
                (restart or restart_service)()
                say("The service was restarted.")
            except Exception as e:
                say("It couldn't be restarted (%s): it takes the settings at its next start." % e)
        else:
            say("They take effect at the service's next start.")
    else:
        say("The service takes them within a minute.")
    return 0


def change_watch(watch, read, say, path):
    """Add an app to the watch list, or take one away. True when something was saved."""
    for i, r in enumerate(watch, 1):
        say("   %d  %s (%s)" % (i, r.get("label") or r["exe"], r["exe"]))
    what = read("a to add an app, or the number of one to take away (Enter: back): ").strip().lower()
    if not what:
        return False
    rules = [dict(r) for r in watch]
    if what == "a":
        exe = read("Its program file's name (like notepad.exe): ").strip()
        if not exe or "\\" in exe or "/" in exe or not exe.lower().endswith(".exe"):
            raise ValueError("a program file's name ends in .exe, with no folder")
        label = read("What to call it (Enter: %s): " % exe).strip() or exe
        rules.append({"exe": exe, "label": label})
    elif what.isdigit() and 1 <= int(what) <= len(rules):
        gone = rules.pop(int(what) - 1)
        if (gone.get("match") or "") == "hwblackbox agent":
            raise ValueError("that one is HW Blackbox's own agent: it stays")
    else:
        raise ValueError("that isn't a or one of the numbers")
    if not rules:
        raise ValueError("the list can't be empty")
    save(["watch=%s" % json.dumps(rules)], path)
    return True


def restart_service():
    import win32serviceutil
    from . import SERVICE
    win32serviceutil.RestartService(SERVICE)
