r"""The PC's setup, and when it changes (1.6.0): the BIOS's version, the memory's speed, the graphics driver, Windows'
build. Read at the service's start and every few hours; kept in state\setup.json with the changes seen, each change
also a "setup" record.

Why: a PC that goes off by itself is chased by changing one thing and waiting (a BIOS update, the memory's XMP profile
off, a driver). The charts and the power-off list mark those changes, and the count of days without a power-off starts
from the last one; until now each had to be typed into config.json as a milestone. And the advice can say what is
true of this PC ("the memory runs at 3600 MHz, a profile above DDR4's standard speeds") instead of "undo any
overclock". On 2026-12-14 a desktop went off for the eleventh time, and whether its memory profile was still on had to
be looked up by hand.

Nothing here is changed, and nothing is read that needs a driver: the BIOS's own tables (SMBIOS, through
GetSystemFirmwareTable) and the registry. A setting the firmware doesn't publish (a BIOS's power options) can't be
seen: that stays a milestone typed by hand."""
import ctypes
import struct
import sys

from . import paths
from .util import now_iso, read_json, write_json

KEEP_CHANGES = 100
# the speeds each memory type's standard (JEDEC) defines, in MHz as the BIOS reports them: a DDR3 or DDR4 module
# running at another speed runs on a profile (XMP, DOCP, EXPO) or by hand. DDR5's standard reaches well past what
# kits are sold at, so its speed alone doesn't say.
STANDARD = {"DDR3": {800, 1066, 1067, 1333, 1600, 1866, 1867, 2133}, "DDR4": {1600, 1866, 1867, 2133, 2400, 2666,
                                                                           2667, 2933, 3200}}
MEMORY_TYPES = {0x18: "DDR3", 0x1A: "DDR4", 0x1B: "LPDDR", 0x1C: "LPDDR2", 0x1D: "LPDDR3", 0x1E: "LPDDR4",
                0x22: "DDR5", 0x23: "LPDDR5"}
# the changes that are milestones (marked on the charts, and where "days without a power-off" counts from): the
# others (a graphics driver, Windows' monthly update) are records only, or the charts would fill with marks
MILESTONE = ("bios", "memory")


def _strings(raw):
    return [s.decode("latin-1", "replace").strip() for s in raw.split(b"\0")]


def parse_smbios(table):
    """The memory modules in a raw SMBIOS table (its type 17 structures): [{"gb", "speed", "configured", "type",
    "maker", "part"}], empty slots left out. speed: the fastest the module is set up for, configured: what it runs at
    now (MHz; None where the BIOS doesn't say)."""
    out, i, n = [], 0, len(table)
    while i + 4 <= n:
        kind, length = table[i], table[i + 1]
        if length < 4 or i + length > n:
            break
        body = table[i:i + length]
        j = i + length
        while j + 1 < n and table[j:j + 2] != b"\0\0":
            j += 1
        text = _strings(table[i + length:j])
        if kind == 17 and length >= 0x15:
            def word(off):
                return struct.unpack_from("<H", body, off)[0] if length >= off + 2 else None

            def dword(off):
                return struct.unpack_from("<I", body, off)[0] if length >= off + 4 else None

            def name(off):
                k = body[off] if length > off else 0
                return text[k - 1] if 0 < k <= len(text) else None
            size = word(0x0C)
            if size and size != 0xFFFF:
                if size == 0x7FFF:
                    mb = (dword(0x1C) or 0) & 0x7FFFFFFF
                else:
                    mb = (size & 0x7FFF) / 1024.0 if size & 0x8000 else size
                speed, conf = word(0x15), word(0x20)
                if speed == 0xFFFF:
                    speed = dword(0x54)
                if conf == 0xFFFF:
                    conf = dword(0x58)
                out.append({"gb": round(mb / 1024.0, 1), "speed": speed or None, "configured": conf or None,
                            "type": MEMORY_TYPES.get(body[0x12]) if length > 0x12 else None,
                            "maker": name(0x17), "part": name(0x1A)})
        if kind == 127:
            break
        i = j + 2
    return out


def smbios():
    """The BIOS's raw SMBIOS table (b"" if Windows won't give it)."""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetSystemFirmwareTable.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
        k32.GetSystemFirmwareTable.restype = ctypes.c_uint32
        rsmb = 0x52534D42                                  # 'RSMB'
        size = k32.GetSystemFirmwareTable(rsmb, 0, None, 0)
        if not size:
            return b""
        buf = ctypes.create_string_buffer(size)
        got = k32.GetSystemFirmwareTable(rsmb, 0, buf, size)
        return buf.raw[8:got] if got > 8 else b""           # (8 bytes of header before the table itself)
    except Exception:
        return b""


def memory(modules):
    """The modules as one fact: {"modules", "total_gb", "type", "speed" (what they run at), "over_standard": True when
    that's a speed the type's standard doesn't have (a profile is on), False when it's a standard one, None when the
    type's standard doesn't say}."""
    if not modules:
        return None
    types = {m["type"] for m in modules if m.get("type")}
    kind = types.pop() if len(types) == 1 else None
    running = [m.get("configured") or m.get("speed") for m in modules]
    speed = min(s for s in running if s) if any(running) else None
    over = (speed not in STANDARD[kind]) if kind in STANDARD and speed else None
    return {"modules": modules, "total_gb": round(sum(m["gb"] for m in modules), 1), "type": kind, "speed": speed,
            "over_standard": over}


def _reg(root, key, names):
    import winreg
    out = {}
    try:
        with winreg.OpenKey(root, key) as k:
            for n in names:
                try:
                    out[n] = winreg.QueryValueEx(k, n)[0]
                except OSError:
                    out[n] = None
    except OSError:
        pass
    return out


def bios():
    """{"version", "date", "vendor", "board"} from the registry's copy of the BIOS's tables."""
    import winreg
    b = _reg(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS",
             ("BIOSVersion", "BIOSReleaseDate", "BIOSVendor", "BaseBoardManufacturer", "BaseBoardProduct"))
    if not b.get("BIOSVersion"):
        return None
    date = str(b.get("BIOSReleaseDate") or "")
    parts = date.split("/")                                 # (the BIOS writes month/day/year)
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        date = "%04d-%02d-%02d" % (int(parts[2]), int(parts[0]), int(parts[1]))
    return {"version": str(b["BIOSVersion"]).strip(), "date": date or None, "vendor": b.get("BIOSVendor"),
            "board": " ".join(str(x).strip() for x in (b.get("BaseBoardManufacturer"), b.get("BaseBoardProduct"))
                              if x) or None}


def windows():
    import winreg
    w = _reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", ("UBR", "DisplayVersion"))
    build = sys.getwindowsversion().build
    return "%sbuild %d%s" % ("%s, " % w["DisplayVersion"] if w.get("DisplayVersion") else "", build,
                             ".%d" % w["UBR"] if isinstance(w.get("UBR"), int) else "")


def graphics():
    """[{"name", "driver"}] for the display adapters Windows has a driver installed for (the display class's
    entries, Microsoft's own basic and remote ones left out), by name; [] if it can't be told."""
    import winreg
    cls = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    out = []
    for n in range(32):
        d = _reg(winreg.HKEY_LOCAL_MACHINE, r"%s\%04d" % (cls, n), ("DriverDesc", "DriverVersion", "ProviderName"))
        if not d or not d.get("DriverDesc"):
            if not d:
                break
            continue
        if str(d.get("ProviderName") or "").lower().startswith("microsoft"):
            continue                                        # (the basic and remote display drivers)
        out.append({"name": str(d["DriverDesc"]), "driver": str(d.get("DriverVersion") or "") or None})
    seen, uniq = set(), []
    for g in sorted(out, key=lambda g: g["name"]):
        if g["name"] not in seen:
            seen.add(g["name"])
            uniq.append(g)
    return uniq


def read():
    """The setup now: {"bios", "memory", "graphics", "windows"} (a part that can't be read is None)."""
    out = {}
    for key, fn in (("bios", bios), ("memory", lambda: memory(parse_smbios(smbios()))), ("graphics", graphics),
                    ("windows", windows)):
        try:
            out[key] = fn()
        except Exception:
            out[key] = None
    return out


def memory_text(m):
    """"2 x 16 GB DDR4 at 3600 MHz", from memory()'s fact."""
    if not m:
        return None
    sizes = [x["gb"] for x in m["modules"]]
    same = len(set(sizes)) == 1
    return "%s%s%s" % (("%d x %g GB" % (len(sizes), sizes[0])) if same else "%g GB" % m["total_gb"],
                       " %s" % m["type"] if m.get("type") else "", " at %d MHz" % m["speed"] if m.get("speed") else "")


def bios_text(b):
    return None if not b else "%s%s" % (b["version"], " (%s)" % b["date"] if b.get("date") else "")


def summary(s):
    """The setup in a few lines, for the power-off report and the page."""
    s = s or {}
    lines = []
    if s.get("bios"):
        lines.append("BIOS %s%s" % (bios_text(s["bios"]), ", %s" % s["bios"]["board"] if s["bios"].get("board") else ""))
    m = s.get("memory")
    if m:
        lines.append("Memory: %s%s" % (memory_text(m), {
            True: ": not one of %s's standard speeds, so a memory profile (XMP, DOCP or EXPO) is on" % m.get("type"),
            False: ": a standard speed"}.get(m.get("over_standard"), "")))
    for g in s.get("graphics") or []:
        lines.append("Graphics driver: %s%s" % (g["name"], " %s" % g["driver"] if g.get("driver") else ""))
    if s.get("windows"):
        lines.append("Windows: %s" % s["windows"])
    return lines


def changes(old, new):
    """[(what, before, after)] between two setups: "bios", "memory", "graphics driver", "windows". A part that can't
    be read now, or wasn't known before, isn't a change."""
    out = []
    if old.get("bios") and new.get("bios") and bios_text(old["bios"]) != bios_text(new["bios"]):
        out.append(("bios", bios_text(old["bios"]), bios_text(new["bios"])))
    if old.get("memory") and new.get("memory") and memory_text(old["memory"]) != memory_text(new["memory"]):
        out.append(("memory", memory_text(old["memory"]), memory_text(new["memory"])))
    og = {g["name"]: g.get("driver") for g in old.get("graphics") or []}
    for g in new.get("graphics") or []:
        if g["name"] in og and og[g["name"]] != g.get("driver"):
            out.append(("graphics driver", "%s %s" % (g["name"], og[g["name"]]), g.get("driver")))
    if old.get("windows") and new.get("windows") and old["windows"] != new["windows"]:
        out.append(("windows", old["windows"], new["windows"]))
    return out


WORDS = {"bios": "The BIOS changed", "memory": "The memory's setup changed", "graphics driver":
         "The graphics driver changed", "windows": "Windows was updated"}


def change_text(what, before, after):
    return "%s: %s, was %s" % (WORDS.get(what, what), after, before)


def check(jrnl=None, path=None, reader=read, now=None):
    """Read the setup, and note what changed since the last look: state\\setup.json gets the setup and the list of
    changes ({"at", "what", "text"}, the newest KEEP_CHANGES), and each change is a "setup" record. Returns the
    changes. The first look only records."""
    path = path or paths.P.setup
    saved = read_json(path)
    saved = saved if isinstance(saved, dict) else {}
    old, new = saved.get("now") or {}, reader()
    at = now or now_iso()
    found = changes(old, new) if old else []
    log = [c for c in saved.get("changes") or [] if isinstance(c, dict)]
    for what, before, after in found:
        text = change_text(what, before, after)
        log.append({"at": at, "what": what, "text": text})
        if jrnl is not None:
            jrnl.write("setup", {"event": "changed", "what": what, "before": before, "after": after, "text": text})
    # (a part that can't be read this time keeps what was known, so it isn't "new" at the next look)
    merged = {k: new.get(k) if new.get(k) is not None else old.get(k) for k in ("bios", "memory", "graphics", "windows")}
    if merged != old or found or not saved:
        write_json(path, {"at": at, "now": merged, "changes": log[-KEEP_CHANGES:]})
        if jrnl is not None and not old:
            jrnl.write("setup", {"event": "recorded", "lines": summary(merged)})
    return found


def load(path=None):
    """state\\setup.json: {"at", "now", "changes"}, or {}."""
    d = read_json(path or paths.P.setup)
    return d if isinstance(d, dict) else {}


def marks(path=None):
    """The changes that are milestones (MILESTONE), as the page's milestones: [{"at", "text", "auto": True}]."""
    return [{"at": c.get("at"), "text": c.get("text"), "auto": True} for c in load(path).get("changes") or []
            if c.get("what") in MILESTONE and c.get("at")]
