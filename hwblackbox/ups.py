r"""The UPS: one on USB (CyberPower, APC, Eaton... any that speaks USB's HID Power Device class, as most do), read
through Windows' own HID functions (hid.dll): no driver, nothing to install, and nothing is ever sent to the UPS.

  logs\ups_YYYYMMDD.csv   a row every 5 s (every second while it's on battery, a warning is up, or for a minute after
                          a change): on battery, the input and output voltage, the load (% and W), the battery's
                          charge, runtime and voltage, and its flags
  records ("ups")         connected / not answering, on battery / back on wall power (with the seconds before the
                          switch), low battery, overload, AVR boost / buck, self-test results, and (1.5.0) the wall
                          voltage outside its range (wall_range) and back
  state\ups_runtime.json  (1.5.0) the runtime the UPS gives at full charge, by load, a median a day (RuntimeLog)

How: the UPS sends its status (and charge, runtime, power) by itself every few seconds; those reports are read as
they come ("ups-listen"), so a switch to battery shows the moment the UPS says so. The voltages and the load are asked
for every 2 s (every second while anything's wrong) on the "ups" thread, and the settings (nominal power, transfer
voltages, the last self-test) every minute. A UPS that stops answering (its cable pulled) is looked for again every
10 s. Neither thread is one the service's supervisor waits on: a UPS can't stop the rest.

Why: the power-off reports. A PC that goes off with no crash and no warning lost its power from outside (the wall,
the UPS) or inside (its power supply, the board). The UPS's own readings up to the moment, and its battery after the
boot (drained and charging: it ran on battery; full and resting: it didn't), say which. On 2026-11-28 a desktop on a
UPS had gone off ten times since August, and its UPS had never been read."""
import collections
import ctypes
import ctypes.wintypes as w
import csv
import datetime as dt
import json
import os
import threading
import time

from . import paths
from .util import iso_at, now_iso, parse_iso, prune

COLUMNS = ["timestamp", "on_battery", "input_v", "output_v", "load_pct", "load_w", "charge_pct", "runtime_min",
           "battery_v", "flags"]
POLL_S = 2.5            # seconds between asks for the voltages and the load (two polls a row)
BUSY_POLL_S = 1.0       # ... while it's on battery, a warning is up, or just after a change
ROW_S = 5.0             # seconds between rows (every poll while busy)
BUSY_AFTER = 60.0       # seconds a change keeps it busy
SETTINGS_S = 60.0       # seconds between reads of the settings (nominal power, transfer voltages, self-test)
PUSHED_FRESH = 5.0      # a report the UPS sent by itself this recently isn't asked for again
FIND_S = 10.0           # seconds between looks for a UPS when there's none (the first FIND_SLOW_AFTER seconds)
FIND_SLOW_S = 60.0      # ... and after that (a PC without a UPS: a look at its USB devices' kinds a minute)
FIND_SLOW_AFTER = 120.0
RING = 12               # polls kept for the record of a switch (the seconds before it)
WALL_DIP_V = 5.0        # a dip (or a rise) of the wall voltage: a reading this far from its usual (the median)
WALL_BACK_V = 1.0       # a spell outside wall_range ends this far back inside it (whole volts flicker at an edge)
READ_TRIES = 3          # asks of one report before the UPS counts as gone (a busy UPS misses one now and then)
READ_RETRY_S = 0.15
LOST_PROBLEM_S = 600.0  # a desktop's UPS not answering this long is a problem (ups.lost_problem_min; 0: never)
FORGET_S = 7 * 86400.0  # ... and after this long it's no longer expected: it was taken away
REMEMBER_AFTER = 90.0   # a run that finds no UPS this long after its start takes up the one the last run had

# the HID Power Device class's usages (usb.org's "Usage Tables for HID Power Devices" 1.0): page 0x84, power device
POWER = {0x02: "PresentStatus", 0x04: "UPS", 0x05: "PowerSupply", 0x10: "BatterySystem", 0x12: "Battery",
         0x16: "PowerConverter", 0x1A: "Input", 0x1C: "Output", 0x24: "PowerSummary", 0x30: "Voltage",
         0x31: "Current", 0x32: "Frequency", 0x33: "ApparentPower", 0x34: "ActivePower", 0x35: "PercentLoad",
         0x36: "Temperature", 0x40: "ConfigVoltage", 0x42: "ConfigFrequency", 0x43: "ConfigApparentPower",
         0x44: "ConfigActivePower", 0x53: "LowVoltageTransfer", 0x54: "HighVoltageTransfer", 0x58: "Test",
         0x62: "InternalFailure", 0x63: "VoltageOutOfRange", 0x65: "Overload", 0x67: "OverTemperature",
         0x69: "ShutdownImminent", 0x6E: "Boost", 0x6F: "Buck", 0x73: "CommunicationLost"}
# ... and page 0x85, battery system
BATTERY = {0x42: "BelowRemainingCapacityLimit", 0x43: "RemainingTimeLimitExpired", 0x44: "Charging",
           0x45: "Discharging", 0x46: "FullyCharged", 0x47: "FullyDischarged", 0x4B: "NeedReplacement",
           0x66: "RemainingCapacity", 0x68: "RunTimeToEmpty", 0xD0: "ACPresent", 0xD1: "BatteryPresent"}
# the collection a reading belongs to: a voltage under Input is the wall's, under Output what the PC gets
PLACES = {0x1A: "input", 0x1C: "output", 0x12: "battery", 0x10: "battery", 0x24: "summary"}
# a flag, as the rows, records and page say it (on battery is a column of its own)
FLAGS = (("BelowRemainingCapacityLimit", "low battery"), ("ShutdownImminent", "shutdown imminent"),
         ("RemainingTimeLimitExpired", "runtime limit"), ("FullyDischarged", "empty"),
         ("NeedReplacement", "replace battery"), ("Overload", "overload"), ("InternalFailure", "internal failure"),
         ("OverTemperature", "too hot"), ("CommunicationLost", "communication lost"), ("Boost", "boost"),
         ("Buck", "buck"), ("Charging", "charging"), ("FullyCharged", "fully charged"))
WARNINGS = {"low battery", "shutdown imminent", "runtime limit", "empty", "replace battery", "overload",
            "internal failure", "too hot", "communication lost"}
QUIET = {"charging", "fully charged"}                # (flags that come and go with no record)
# the Test usage, read back: the last self-test's result
TESTS = {1: "passed", 2: "warning", 3: "error", 4: "aborted", 5: "in progress", 6: "none run"}
# what's read every poll (the rest every SETTINGS_S)
LIVE = {"Voltage", "Current", "Frequency", "ApparentPower", "ActivePower", "PercentLoad", "Temperature",
        "RemainingCapacity", "RunTimeToEmpty"} | {k for k, _ in FLAGS} | {"ACPresent", "Discharging"}


# Windows' HID functions --------------------------------------------------------------------------------------------

class _Guid(ctypes.Structure):
    _fields_ = [("Data1", w.DWORD), ("Data2", w.WORD), ("Data3", w.WORD), ("Data4", ctypes.c_ubyte * 8)]


class _IfData(ctypes.Structure):
    _fields_ = [("cbSize", w.DWORD), ("InterfaceClassGuid", _Guid), ("Flags", w.DWORD), ("Reserved", ctypes.c_void_p)]


class _Caps(ctypes.Structure):
    _fields_ = [("Usage", w.USHORT), ("UsagePage", w.USHORT), ("InputReportByteLength", w.USHORT),
                ("OutputReportByteLength", w.USHORT), ("FeatureReportByteLength", w.USHORT),
                ("Reserved", w.USHORT * 17), ("NumberLinkCollectionNodes", w.USHORT),
                ("NumberInputButtonCaps", w.USHORT), ("NumberInputValueCaps", w.USHORT),
                ("NumberInputDataIndices", w.USHORT), ("NumberOutputButtonCaps", w.USHORT),
                ("NumberOutputValueCaps", w.USHORT), ("NumberOutputDataIndices", w.USHORT),
                ("NumberFeatureButtonCaps", w.USHORT), ("NumberFeatureValueCaps", w.USHORT),
                ("NumberFeatureDataIndices", w.USHORT)]


class _Range(ctypes.Structure):
    _fields_ = [("UsageMin", w.USHORT), ("UsageMax", w.USHORT), ("StringMin", w.USHORT), ("StringMax", w.USHORT),
                ("DesignatorMin", w.USHORT), ("DesignatorMax", w.USHORT), ("DataIndexMin", w.USHORT),
                ("DataIndexMax", w.USHORT)]


class _NotRange(ctypes.Structure):
    _fields_ = [("Usage", w.USHORT), ("R1", w.USHORT), ("StringIndex", w.USHORT), ("R2", w.USHORT),
                ("DesignatorIndex", w.USHORT), ("R3", w.USHORT), ("DataIndex", w.USHORT), ("R4", w.USHORT)]


class _U(ctypes.Union):
    _fields_ = [("Range", _Range), ("NotRange", _NotRange)]


class _ValueCaps(ctypes.Structure):
    _fields_ = [("UsagePage", w.USHORT), ("ReportID", ctypes.c_ubyte), ("IsAlias", ctypes.c_ubyte),
                ("BitField", w.USHORT), ("LinkCollection", w.USHORT), ("LinkUsage", w.USHORT),
                ("LinkUsagePage", w.USHORT), ("IsRange", ctypes.c_ubyte), ("IsStringRange", ctypes.c_ubyte),
                ("IsDesignatorRange", ctypes.c_ubyte), ("IsAbsolute", ctypes.c_ubyte), ("HasNull", ctypes.c_ubyte),
                ("Reserved", ctypes.c_ubyte), ("BitSize", w.USHORT), ("ReportCount", w.USHORT),
                ("Reserved2", w.USHORT * 5), ("UnitsExp", w.ULONG), ("Units", w.ULONG), ("LogicalMin", w.LONG),
                ("LogicalMax", w.LONG), ("PhysicalMin", w.LONG), ("PhysicalMax", w.LONG), ("u", _U)]


class _ButtonCaps(ctypes.Structure):
    _fields_ = [("UsagePage", w.USHORT), ("ReportID", ctypes.c_ubyte), ("IsAlias", ctypes.c_ubyte),
                ("BitField", w.USHORT), ("LinkCollection", w.USHORT), ("LinkUsage", w.USHORT),
                ("LinkUsagePage", w.USHORT), ("IsRange", ctypes.c_ubyte), ("IsStringRange", ctypes.c_ubyte),
                ("IsDesignatorRange", ctypes.c_ubyte), ("IsAbsolute", ctypes.c_ubyte), ("ReportCount", w.USHORT),
                ("Reserved2", w.USHORT), ("Reserved", w.ULONG * 9), ("u", _U)]


class _Node(ctypes.Structure):
    _fields_ = [("LinkUsage", w.USHORT), ("LinkUsagePage", w.USHORT), ("Parent", w.USHORT),
                ("NumberOfChildren", w.USHORT), ("NextSibling", w.USHORT), ("FirstChild", w.USHORT),
                ("Bits", w.ULONG), ("UserContext", ctypes.c_void_p)]


class _Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p), ("Offset", w.DWORD),
                ("OffsetHigh", w.DWORD), ("hEvent", w.HANDLE)]


HIDP_INPUT, HIDP_FEATURE = 0, 2
HIDP_OK = 0x00110000
INVALID = w.HANDLE(-1).value
_dll = {}


def _lib(name):
    """hid / setupapi / kernel32, loaded once (with their errors kept for ctypes.get_last_error)."""
    if name not in _dll:
        lib = ctypes.WinDLL(name, use_last_error=True)
        if name == "kernel32":
            lib.CreateFileW.restype = w.HANDLE
            lib.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
            lib.CreateEventW.restype = w.HANDLE
            lib.CreateEventW.argtypes = [ctypes.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR]
        if name == "setupapi":
            lib.SetupDiGetClassDevsW.restype = ctypes.c_void_p
        _dll[name] = lib
    return _dll[name]


class Gone(Exception):
    """The UPS stopped answering (unplugged, or turned off)."""


def hid_paths():
    """Every HID collection's path (\\\\?\\hid#vid_...), present now."""
    hid, setup = _lib("hid"), _lib("setupapi")
    g = _Guid()
    hid.HidD_GetHidGuid(ctypes.byref(g))
    h = setup.SetupDiGetClassDevsW(ctypes.byref(g), None, None, 0x12)      # DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    if not h or h == INVALID:
        return []
    out, i = [], 0
    try:
        while True:
            d = _IfData()
            d.cbSize = ctypes.sizeof(d)
            if not setup.SetupDiEnumDeviceInterfaces(ctypes.c_void_p(h), None, ctypes.byref(g), i, ctypes.byref(d)):
                break
            i += 1
            need = w.DWORD()
            setup.SetupDiGetDeviceInterfaceDetailW(ctypes.c_void_p(h), ctypes.byref(d), None, 0, ctypes.byref(need),
                                                   None)
            if not need.value:
                continue
            buf = ctypes.create_string_buffer(need.value)
            ctypes.cast(buf, ctypes.POINTER(w.DWORD))[0] = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            if setup.SetupDiGetDeviceInterfaceDetailW(ctypes.c_void_p(h), ctypes.byref(d), buf, need, None, None):
                out.append(ctypes.wstring_at(ctypes.addressof(buf) + 4))
    finally:
        setup.SetupDiDestroyDeviceInfoList(ctypes.c_void_p(h))
    return out


def _open(path, access, flags=0):
    h = _lib("kernel32").CreateFileW(path, access, 3, None, 3, flags, None)   # share read|write, OPEN_EXISTING
    return None if h in (None, INVALID) else h


def scale(raw, units, exp):
    """A HID value in its real unit: the unit exponent (a signed nibble) applied, and the class's centimetre-gram units
    of voltage and power (volts and watts carry mass and length squared) made volts and watts. A temperature (kelvin)
    is given in °C."""
    e = exp if exp < 8 else exp - 16
    v = raw * (10.0 ** e)
    if units & 0xF == 1 and (units >> 4) & 0xF == 2 and (units >> 8) & 0xF == 1:
        v *= 1e-7                                       # (erg/s, statvolt-like cgs units: SI's are 10^7 larger)
    elif units == 0x00010001:
        v -= 273.15
    return v


class Field:
    __slots__ = ("rid", "page", "usage", "name", "place", "link", "bits", "signed", "units", "exp", "button")

    def __init__(self, rid, page, usage, name, place, link, bits=1, signed=False, units=0, exp=0, button=False):
        self.rid, self.page, self.usage, self.name, self.place, self.link = rid, page, usage, name, place, link
        self.bits, self.signed, self.units, self.exp, self.button = bits, signed, units, exp, button


def usage_name(page, usage):
    return (POWER if page == 0x84 else BATTERY if page == 0x85 else {}).get(usage)


class Device:
    """One UPS's HID collection: its layout, read once from Windows' parsed descriptor, and its values on request
    (feature reports) or as the UPS sends them (input reports, read on a handle of their own)."""

    def __init__(self, path):
        self.path = path
        hid = _lib("hid")
        self.h = _open(path, 0xC0000000) or _open(path, 0x80000000)        # (read and write; else read)
        if not self.h:
            raise OSError("can't open the UPS (%d)" % ctypes.get_last_error())
        self.pp = ctypes.c_void_p()
        if not hid.HidD_GetPreparsedData(w.HANDLE(self.h), ctypes.byref(self.pp)):
            self.close()
            raise OSError("the UPS's report layout can't be read (%d)" % ctypes.get_last_error())
        self.caps = _Caps()
        hid.HidP_GetCaps(self.pp, ctypes.byref(self.caps))
        self.info = {k: self._string(f) for k, f in (("maker", hid.HidD_GetManufacturerString),
                                                    ("model", hid.HidD_GetProductString),
                                                    ("serial", hid.HidD_GetSerialNumberString))}
        n = w.ULONG(self.caps.NumberLinkCollectionNodes)
        self.nodes = (_Node * max(1, n.value))()
        hid.HidP_GetLinkCollectionNodes(self.nodes, ctypes.byref(n), self.pp)
        self.fields = {HIDP_INPUT: self._fields(HIDP_INPUT), HIDP_FEATURE: self._fields(HIDP_FEATURE)}
        self.length = {HIDP_INPUT: self.caps.InputReportByteLength, HIDP_FEATURE: self.caps.FeatureReportByteLength}

    def _string(self, fn):
        b = ctypes.create_unicode_buffer(128)
        try:
            return b.value.strip() if fn(w.HANDLE(self.h), b, ctypes.sizeof(b)) else None
        except Exception:
            return None

    def place_of(self, link):
        """The collection a field belongs to (input, output, battery, summary), from its own up to the top."""
        seen = 0
        while seen < 32:
            node = self.nodes[link]
            if node.LinkUsagePage == 0x84 and node.LinkUsage in PLACES:
                return PLACES[node.LinkUsage]
            if link == 0:
                return "ups"
            link, seen = node.Parent, seen + 1
        return "ups"

    def _fields(self, rtype):
        hid = _lib("hid")
        out = []
        nv = self.caps.NumberInputValueCaps if rtype == HIDP_INPUT else self.caps.NumberFeatureValueCaps
        nb = self.caps.NumberInputButtonCaps if rtype == HIDP_INPUT else self.caps.NumberFeatureButtonCaps
        if nv:
            vc = (_ValueCaps * nv)()
            cnt = w.USHORT(nv)
            hid.HidP_GetValueCaps(rtype, vc, ctypes.byref(cnt), self.pp)
            for c in vc[:cnt.value]:
                lo, hi = (c.u.Range.UsageMin, c.u.Range.UsageMax) if c.IsRange else (c.u.NotRange.Usage,) * 2
                for u in range(lo, hi + 1):
                    name = usage_name(c.UsagePage, u)
                    if name:
                        out.append(Field(c.ReportID, c.UsagePage, u, name, self.place_of(c.LinkCollection),
                                         c.LinkCollection, c.BitSize, c.LogicalMin < 0, c.Units, c.UnitsExp))
        if nb:
            bc = (_ButtonCaps * nb)()
            cnt = w.USHORT(nb)
            hid.HidP_GetButtonCaps(rtype, bc, ctypes.byref(cnt), self.pp)
            for c in bc[:cnt.value]:
                lo, hi = (c.u.Range.UsageMin, c.u.Range.UsageMax) if c.IsRange else (c.u.NotRange.Usage,) * 2
                for u in range(lo, hi + 1):
                    name = usage_name(c.UsagePage, u)
                    if name:
                        out.append(Field(c.ReportID, c.UsagePage, u, name, self.place_of(c.LinkCollection),
                                         c.LinkCollection, button=True))
        return out

    def report_ids(self, rtype, names=None):
        return sorted({f.rid for f in self.fields[rtype] if names is None or f.name in names})

    def get_feature(self, rid):
        """A feature report's bytes, asked of the UPS. Gone when it doesn't answer."""
        n = self.length[HIDP_FEATURE]
        for attempt in range(READ_TRIES):
            buf = (ctypes.c_ubyte * n)()
            buf[0] = rid
            if _lib("hid").HidD_GetFeature(w.HANDLE(self.h), buf, n):
                return buf
            err = ctypes.get_last_error()
            if err not in (1167, 2, 6, 21, 31, 1617):      # not connected, gone, bad handle, not ready, failed
                return None
            if attempt + 1 < READ_TRIES:                   # (1.6.0: one miss isn't the UPS gone)
                time.sleep(READ_RETRY_S)
        e = Gone("the UPS stopped answering (%d)" % err)
        e.report, e.code = rid, err
        raise e

    def parse(self, rtype, buf):
        """[(field, value)] for one report's bytes: a value in its unit, a flag as True / False."""
        hid = _lib("hid")
        n = self.length[rtype]
        rid = buf[0]
        out = []
        for f in self.fields[rtype]:
            if f.rid != rid:
                continue
            if f.button:
                lst = (w.USHORT * 64)()
                ln = w.ULONG(64)
                if hid.HidP_GetUsages(rtype, f.page, f.link, lst, ctypes.byref(ln), self.pp, buf, n) == HIDP_OK:
                    out.append((f, f.usage in lst[:ln.value]))
                continue
            v = w.ULONG()
            if hid.HidP_GetUsageValue(rtype, f.page, f.link, f.usage, ctypes.byref(v), self.pp, buf, n) != HIDP_OK:
                continue
            raw = v.value
            if f.signed and f.bits < 32 and raw >= (1 << (f.bits - 1)):
                raw -= 1 << f.bits
            out.append((f, raw if f.name == "Test" else scale(raw, f.units, f.exp)))
        return out

    def read(self, rids):
        out = []
        for rid in rids:
            buf = self.get_feature(rid)
            if buf is not None:
                out.extend(self.parse(HIDP_FEATURE, buf))
        return out

    def close(self):
        if getattr(self, "pp", None):
            try:
                _lib("hid").HidD_FreePreparsedData(self.pp)
            except Exception:
                pass
            self.pp = None
        if getattr(self, "h", None):
            _lib("kernel32").CloseHandle(w.HANDLE(self.h))
            self.h = None


def top_usage(path):
    """(usage page, usage) of a HID collection's top, read on a handle that can't read or write it (allowed for any
    device, a keyboard too); None if it can't be had."""
    hid = _lib("hid")
    h = _open(path, 0)
    if not h:
        return None
    pp = ctypes.c_void_p()
    try:
        if not hid.HidD_GetPreparsedData(w.HANDLE(h), ctypes.byref(pp)):
            return None
        caps = _Caps()
        hid.HidP_GetCaps(pp, ctypes.byref(caps))
        hid.HidD_FreePreparsedData(pp)
        return caps.UsagePage, caps.Usage
    finally:
        _lib("kernel32").CloseHandle(w.HANDLE(h))


def find():
    """The first UPS on USB (a HID collection of the power-device page whose top is a UPS or a power supply), opened;
    None if there's none. Only a UPS is opened to be read: the other devices' kinds are looked at without that."""
    for path in hid_paths():
        if top_usage(path) not in ((0x84, 0x04), (0x84, 0x05)):
            continue
        try:
            d = Device(path)
        except OSError:
            continue
        if d.fields[HIDP_FEATURE]:
            return d
        d.close()
    return None


def listed():
    """Does Windows list a UPS on USB now (whether or not it answers)? An unplugged cable or a UPS turned off isn't
    listed; one that's listed and silent is the UPS's own trouble."""
    try:
        return any(top_usage(path) in ((0x84, 0x04), (0x84, 0x05)) for path in hid_paths())
    except Exception:
        return None


# what the values say -----------------------------------------------------------------------------------------------

def interpret(pairs):
    """A reading from [(field, value)]: {"on_battery", "input_v", "output_v", "load_pct", "load_w", "apparent_va",
    "charge_pct", "runtime_min", "battery_v", ..., "flags": {word: bool}}, with only what the pairs had."""
    vals, flags = {}, {}
    for f, v in pairs:
        if f.button or f.name in dict(FLAGS) or f.name in ("ACPresent", "Discharging", "Charging"):
            flags[f.name] = flags.get(f.name, False) or bool(v)
        else:
            vals.setdefault((f.place, f.name), v)

    def first(name, *places):
        for p in places:
            if (p, name) in vals:
                return vals[(p, name)]
        return None
    out = {}

    def put(key, v, digits=1):
        if v is not None:
            out[key] = int(round(v)) if digits == 0 else round(v, digits)
    put("input_v", first("Voltage", "input"))
    put("output_v", first("Voltage", "output"))
    put("battery_v", first("Voltage", "battery", "summary", "ups"), 2)
    put("load_pct", first("PercentLoad", "output", "summary", "ups"), 0)
    put("load_w", first("ActivePower", "output", "summary", "ups"), 0)
    put("apparent_va", first("ApparentPower", "output", "summary", "ups"), 0)
    put("charge_pct", first("RemainingCapacity", "summary", "battery", "ups"), 0)
    rt = first("RunTimeToEmpty", "summary", "battery", "ups")
    put("runtime_min", rt / 60.0 if rt is not None else None)
    put("input_hz", first("Frequency", "input"))
    put("output_hz", first("Frequency", "output"))
    put("temp_c", first("Temperature", "summary", "battery", "ups", "output"))
    put("nominal_va", first("ConfigApparentPower", "output", "summary", "ups"), 0)
    put("nominal_w", first("ConfigActivePower", "output", "summary", "ups"), 0)
    put("nominal_input_v", first("ConfigVoltage", "input"), 0)
    put("battery_nominal_v", first("ConfigVoltage", "battery", "summary", "ups"), 1)
    put("transfer_low_v", first("LowVoltageTransfer", "output", "input", "ups", "summary"), 0)
    put("transfer_high_v", first("HighVoltageTransfer", "output", "input", "ups", "summary"), 0)
    t = first("Test", "output", "battery", "summary", "ups")
    if t is not None:
        out["test"] = TESTS.get(int(t), "code %d" % int(t))
    # (some CyberPower UPSs give the battery's voltage half again too high: Network UPS Tools' cps-hid takes off a
    # third when it's well over the nominal)
    if out.get("battery_v") and out.get("battery_nominal_v") and out["battery_v"] > 1.4 * out["battery_nominal_v"]:
        out["battery_v"] = round(out["battery_v"] * 2 / 3, 2)
    if "Discharging" in flags or "ACPresent" in flags:
        out["on_battery"] = bool(flags.get("Discharging")) or flags.get("ACPresent") is False
    out["flags"] = {word: flags[name] for name, word in FLAGS if name in flags}
    return out


def merge(old, new):
    """A reading over another: the newer values win, flags merged flag by flag."""
    out = dict(old or {})
    for k, v in new.items():
        if k == "flags":
            out["flags"] = dict(out.get("flags") or {}, **v)
        else:
            out[k] = v
    return out


def flag_words(reading):
    """The flags that are up, in FLAGS' order (a reading's {word: bool}, or the status's list of words)."""
    f = reading.get("flags") or {}
    if isinstance(f, (list, tuple)):
        return [word for _, word in FLAGS if word in f]
    return [word for _, word in FLAGS if f.get(word)]


def describe_state(r):
    """'on wall power, 119 V in, 20 % load (209 W), battery 100 %' for a reading."""
    if not r:
        return "no reading"
    bits = ["on battery" if r.get("on_battery") else "on wall power"]
    if r.get("input_v") is not None:
        bits.append("%g V in" % r["input_v"])
    if r.get("output_v") is not None:
        bits.append("%g V out" % r["output_v"])
    if r.get("load_pct") is not None:
        bits.append("%d %% load%s" % (r["load_pct"], " (%d W)" % r["load_w"] if r.get("load_w") is not None else ""))
    if r.get("charge_pct") is not None:
        bits.append("battery %d %%" % r["charge_pct"])
    if r.get("runtime_min") is not None:
        bits.append("about %d min" % r["runtime_min"])
    words = [x for x in flag_words(r) if x not in ("fully charged",)]
    if words:
        bits.append(", ".join(words))
    return ", ".join(bits)


def fmt_secs(s):
    s = max(0.0, s)
    if s < 60:
        return "%.0f s" % s if s >= 10 else "%.1f s" % s
    if s < 3600:
        return "%d min %02d s" % (s // 60, s % 60)
    return "%d h %02d min" % (s // 3600, (s % 3600) // 60)


# the wall voltage (1.5.0) --------------------------------------------------------------------------------------------

def wall_range(nominal=None, reading=None):
    """(low, high): the wall voltage outside which a spell is recorded. A 120 V supply: 110 to 127 V, the edges of the
    widest range the US standard (ANSI C84.1, range B) allows; 220 to 240 V: ±10 % (EN 50160). nominal is the UPS's
    own (its ConfigVoltage); without it, guessed from a reading. None when there's neither."""
    n = nominal or (230 if (reading or 0) > 170 else 120 if (reading or 0) > 60 else None)
    if not n:
        return None
    if n <= 140:
        return round(n * 110 / 120, 1), round(n * 127 / 120, 1)
    return round(n * 0.9, 1), round(n * 1.1, 1)


def _runs(rows, test, gap=60.0):
    """The runs of rows [(t, v)] that meet test, as [first t, last t, readings, lowest, highest]; a gap of more than
    gap seconds between rows (the PC off) ends a run."""
    out, cur, prev = [], None, None
    for t, v in rows:
        if cur and (not test(v) or t - prev > gap):
            out.append(cur)
            cur = None
        if test(v):
            if cur:
                cur[1], cur[2], cur[3], cur[4] = t, cur[2] + 1, min(cur[3], v), max(cur[4], v)
            else:
                cur = [t, t, 1, v, v]
        prev = t
    if cur:
        out.append(cur)
    return out


def wall_summary(ts, volts, on_battery=None, nominal=None):
    """The wall voltage over a stretch of the UPS's log: {"n", "median", "usual": [5th, 95th percentile], "lowest":
    [V, t], "highest": [V, t], "dips": runs WALL_DIP_V or more under the median, "rises": as far over it, "outside":
    runs outside wall_range, "range": wall_range}, each run [first t, last t, readings, lowest, highest]. Readings on
    battery (or near 0 V: the wall power gone) are left out. None without a reading."""
    rows = []
    for i, (t, v) in enumerate(zip(ts, volts)):
        if v is None or v != v or v < 60 or (on_battery is not None and on_battery[i] == 1):
            continue
        rows.append((t, float(v)))
    if not rows:
        return None
    vals = sorted(v for _t, v in rows)

    def pct(p):
        return vals[min(len(vals) - 1, int(p * (len(vals) - 1) + 0.5))]
    median = pct(0.5)
    low = min(rows, key=lambda r: (r[1], r[0]))
    high = max(rows, key=lambda r: (r[1], -r[0]))
    rng = wall_range(nominal, median)
    return {"n": len(rows), "median": median, "usual": [pct(0.05), pct(0.95)],
            "lowest": [low[1], low[0]], "highest": [high[1], high[0]],
            "dips": _runs(rows, lambda v: v <= median - WALL_DIP_V),
            "rises": _runs(rows, lambda v: v >= median + WALL_DIP_V),
            "outside": _runs(rows, lambda v: v < rng[0] or v > rng[1]) if rng else [], "range": rng}


class RuntimeLog:
    """The runtime the UPS gives at full charge, by load (bands of BAND_W watts): a median a day, kept in
    state\\ups_runtime.json for DAYS days. An aging battery's runtime at the same load falls, so each day is held
    against the best day there was (a new battery sets a new best by itself). Kept as watt-hours (runtime x load),
    which barely move within a band, and shown as minutes at the load of the moment."""
    BAND_W = 25
    DAYS = 400
    MIN_N = 720             # polls a band needs in a day to count (half an hour at 2.5 s: a day with a few minutes at
    #                         a load read 4.5 % over the rest on 2026-11-28, and the best day is a maximum)

    def __init__(self, path, serial=None):
        self.path, self.serial = path, serial
        self.days = {}                          # "YYYY-MM-DD" -> {band: [median Wh, polls]}
        self.today, self.counts = None, {}      # today's band -> {Wh: polls}
        self.saved_at = 0.0
        from .util import read_json
        d = read_json(path) if path else None
        if isinstance(d, dict) and d.get("serial") == serial:
            if isinstance(d.get("days"), dict):
                self.days = {k: v for k, v in d["days"].items() if isinstance(v, dict)}
            if isinstance(d.get("counts"), dict) and isinstance(d.get("today"), str):
                self.today, self.counts = d["today"], d["counts"]

    @staticmethod
    def _median(counts):
        total, run = sum(counts.values()), 0
        for k in sorted(counts, key=float):
            run += counts[k]
            if run * 2 >= total:
                return float(k)
        return None

    def _close_day(self):
        if self.today and self.counts:
            day = {b: [round(self._median(c), 2), sum(c.values())] for b, c in self.counts.items()
                   if sum(c.values()) >= self.MIN_N}
            if day:
                self.days[self.today] = day
            for k in sorted(self.days)[:-self.DAYS]:
                del self.days[k]

    def add(self, r, now):
        """A reading: counted when it's on wall power at a full charge with a runtime and a load."""
        if r.get("on_battery") or r.get("charge_pct") != 100 or not r.get("runtime_min") or not r.get("load_w"):
            return
        day = dt.date.fromtimestamp(now).isoformat()
        if day != self.today:
            self._close_day()
            self.today, self.counts = day, {}
        band = str(int(r["load_w"] // self.BAND_W * self.BAND_W))
        wh = "%.1f" % (r["runtime_min"] * r["load_w"] / 60.0)
        c = self.counts.setdefault(band, {})
        c[wh] = c.get(wh, 0) + 1
        if now - self.saved_at > 3600:
            self.save(now)

    def save(self, now=None):
        from .util import write_json
        self.saved_at = time.time() if now is None else now
        try:
            write_json(self.path, {"serial": self.serial, "days": self.days, "today": self.today,
                                   "counts": self.counts})
        except OSError:
            pass

    def view(self, load_w):
        """At the load of the moment: {"band_w": [low, high], "now_min", "now_day", "best_min", "best_day", "pct",
        "days"}, or None before there's a day to go on."""
        if not load_w:
            return None
        band = str(int(load_w // self.BAND_W * self.BAND_W))
        days = {d: v[band][0] for d, v in self.days.items() if band in v}
        c = self.counts.get(band) if self.today else None
        if c and sum(c.values()) >= self.MIN_N:
            days[self.today] = self._median(c)
        if not days:
            return None
        now_day = max(days)
        best_day = max(days, key=lambda d: (days[d], d))
        return {"band_w": [int(band), int(band) + self.BAND_W], "now_min": round(days[now_day] * 60 / load_w, 1),
                "now_day": now_day, "best_min": round(days[best_day] * 60 / load_w, 1), "best_day": best_day,
                "pct": round(100.0 * days[now_day] / days[best_day]), "days": len(days)}


# the watch -----------------------------------------------------------------------------------------------------------

class UpsWatch:
    """The UPS, for the service: its threads, its log, its records, and what the status and the page show."""

    def __init__(self, jrnl, keep_days, finder=find, clock=time.time, portable=None, lost_problem_s=LOST_PROBLEM_S,
                 lister=None, seen_path=None):
        from .sensors import CsvLogger
        self.jrnl = jrnl
        self.keep_days = keep_days
        self.finder = finder
        self.clock = clock
        self.lost_problem_s = lost_problem_s    # (0: a UPS that doesn't answer is never a problem)
        # (does Windows still list a UPS: asked of Windows only when the UPS itself is found there)
        self.lister = lister or (listed if finder is find else (lambda: None))
        self.seen_path = seen_path              # state\ups_seen.json: the UPS this PC has, for the next run (None: none)
        self.remembered = self._load_seen()
        self.lost_listed = None                 # while lost: does Windows still list it (None: not known)
        self.lock = threading.Lock()
        self.dev = None
        self.info = {}
        self.reading = {}                       # the newest values, merged from every report
        self.read_at = None                     # when it last answered
        self.connected_at = None
        self.lost_at = None
        self.ring = collections.deque(maxlen=RING)   # (t, input V, output V, on battery) of the last polls
        self.on_battery_since = None
        self.busy_until = 0.0
        self.notice = None                      # the newest thing worth a notification {"n", "at", "title", "body"}
        self.notices = 0
        self.last_event = None                  # "2026-11-28 11:02:03: on battery" for Home Assistant
        self.changed = threading.Event()        # a change the status should show now (the service refreshes it)
        self.pushed = {}                        # report id -> when the UPS last sent it by itself
        self.settings_at = 0.0
        self.row_at = 0.0
        self.day = None
        self.error = None
        self.logger = CsvLogger("ups_", COLUMNS)
        self.listener = None
        self.wall = None                        # a spell of the wall voltage outside wall_range: {"kind", "since", ...}
        self.runtime = None                     # RuntimeLog, for the UPS connected (by its serial)
        self._portable = portable               # a laptop (None: asked of Windows when first needed)

    # the threads -----------------------------------------------------------------------------------------------

    def start(self, stop):
        threading.Thread(target=self._run, args=(stop,), name="ups", daemon=True).start()

    def _run(self, stop):
        began = self.clock()
        while not stop.is_set():
            if not self.dev:
                self._connect(stop)
                if not self.dev:
                    self._still_lost(began)
                    stop.wait(FIND_S if self.info or self.clock() - began < FIND_SLOW_AFTER else FIND_SLOW_S)
                    continue
            try:
                self.poll()
            except Gone as e:
                self._lost(str(e), e)
                continue
            except Exception as e:
                self.error = ("%s: %s" % (type(e).__name__, e))[:200]
            stop.wait(BUSY_POLL_S if self.busy() else POLL_S)
        self._close()
        self.logger.close()
        if self.runtime:
            with self.lock:
                self.runtime.save()

    def _connect(self, stop):
        try:
            dev = self.finder()
        except Exception as e:
            self.error = ("%s: %s" % (type(e).__name__, e))[:200]
            return
        if not dev:
            return
        self.dev = dev
        self.info = dict(dev.info)
        try:
            first = interpret(dev.read(dev.report_ids(HIDP_FEATURE)))
        except Gone as e:
            self._lost(str(e))
            return
        now = self.clock()
        self.settings_at = now
        with self.lock:
            if self.runtime is None or self.runtime.serial != self.info.get("serial"):
                if self.runtime:
                    self.runtime.save()
                self.runtime = RuntimeLog(paths.P.ups_runtime, self.info.get("serial"))
            was_lost = self.lost_at
            self.connected_at, self.lost_at, self.error, self.lost_listed = now, None, None, None
            self.remembered = None
            self._save_seen(now, None)
            self.jrnl.write("ups", {"event": "connected", "maker": self.info.get("maker"),
                                    "model": self.info.get("model"), "serial": self.info.get("serial"),
                                    "nominal_va": first.get("nominal_va"), "nominal_w": first.get("nominal_w"),
                                    "transfer_v": [first.get("transfer_low_v"), first.get("transfer_high_v")],
                                    "test": first.get("test"), "state": describe_state(first),
                                    "after_s": round(now - was_lost, 1) if was_lost else None})
            self._apply(first, now, first_read=True)
        self.changed.set()
        if getattr(dev, "path", None):
            self.listener = threading.Thread(target=self._listen, args=(stop, dev), name="ups-listen", daemon=True)
            self.listener.start()

    def laptop(self):
        """A laptop or a tablet (its firmware's power role, asked once). There the UPS is usually on the dock, and goes
        away with it at every undock: that's not a fault, so it isn't a warning (1.6.0)."""
        if self._portable is None:
            from . import winapi
            self._portable = bool(winapi.is_portable())
        return self._portable

    def _lost(self, why, error=None):
        now = self.clock()
        fresh = bool(self.dev and not self.lost_at)
        still = self._listed() if fresh else None        # (asked outside the lock: it looks at every USB HID device)
        with self.lock:
            if fresh:
                # (1.6.0) "listed": Windows still lists it, so it's connected and silent; not listed, its cable was
                # pulled or it was turned off. "report": the one it didn't answer.
                self.lost_listed = still
                self.jrnl.write("ups", {"event": "not answering", "why": why, "model": self.info.get("model"),
                                        "laptop": self.laptop() or None, "listed": still,
                                        "report": getattr(error, "report", None)})
                self.lost_at = now
                self._save_seen(now, now)
            self.reading = dict(self.reading, on_battery=None)
            self.on_battery_since = None
        self._close()
        self.changed.set()

    def _listed(self):
        try:
            return self.lister()
        except Exception:
            return None

    # the UPS this PC has, from one run to the next (1.6.0) ---------------------------------------------------------

    def _load_seen(self):
        """What the last run knew of this PC's UPS: {"maker", "model", "serial", "seen_at", "lost_at"}, or None."""
        if not self.seen_path:
            return None
        try:
            with open(self.seen_path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return None
        return d if isinstance(d, dict) and isinstance(d.get("seen_at"), (int, float)) else None

    def _save_seen(self, seen_at, lost_at):
        if not self.seen_path:
            return
        from .util import write_json
        try:
            if seen_at is None:
                if os.path.exists(self.seen_path):
                    os.remove(self.seen_path)
                return
            write_json(self.seen_path, dict({k: self.info.get(k) for k in ("maker", "model", "serial")},
                                            seen_at=round(seen_at, 1), lost_at=round(lost_at, 1) if lost_at else None))
        except OSError as e:
            self.error = ("remembering the UPS: %s: %s" % (type(e).__name__, e))[:200]

    def _still_lost(self, began):
        """No UPS found at this look. A run that has seen none takes up the one the last run had (a restart with its
        cable out must not make it vanish from the page and the status); one lost for FORGET_S is no longer expected."""
        now = self.clock()
        if not self.info and self.remembered and now - began >= REMEMBER_AFTER:
            r, self.remembered = self.remembered, None
            # (answering when the last run ended: it went away while the service was down, so from this run's start)
            since = r.get("lost_at") or began
            if now - since < FORGET_S:
                with self.lock:
                    self.info = {k: r.get(k) for k in ("maker", "model", "serial")}
                    self.lost_at = since
                    self.lost_listed = self._listed()
                self.changed.set()
            else:
                self._save_seen(None, None)
        elif self.info and self.lost_at and now - self.lost_at >= FORGET_S:
            with self.lock:
                self.jrnl.write("ups", {"event": "forgotten", "model": self.info.get("model"),
                                        "after_s": round(now - self.lost_at, 1)})
                self.info, self.lost_at, self.lost_listed, self.reading = {}, None, None, {}
            self._save_seen(None, None)
            self.changed.set()
        elif self.info and self.lost_at:
            self.lost_listed = self._listed()

    def _close(self):
        dev, self.dev = self.dev, None
        if dev:
            try:
                dev.close()
            except Exception:
                pass

    def _listen(self, stop, dev):
        """The reports the UPS sends by itself, read as they come (a handle of its own, read with a timeout)."""
        k32 = _lib("kernel32")
        h = _open(dev.path, 0x80000000, 0x40000000)                       # GENERIC_READ, FILE_FLAG_OVERLAPPED
        if not h:
            return
        ev = k32.CreateEventW(None, True, False, None)
        n = dev.length[HIDP_INPUT]
        try:
            while not stop.is_set() and self.dev is dev:
                buf = (ctypes.c_ubyte * n)()
                ov = _Overlapped()
                ov.hEvent = ev
                k32.ResetEvent(w.HANDLE(ev))
                got = w.DWORD()
                if not k32.ReadFile(w.HANDLE(h), buf, n, None, ctypes.byref(ov)) and \
                        ctypes.get_last_error() != 997:                    # (ERROR_IO_PENDING: waiting for one)
                    return
                while k32.WaitForSingleObject(w.HANDLE(ev), 1000) == 258:  # (WAIT_TIMEOUT: look at stop now and then)
                    if stop.is_set() or self.dev is not dev:
                        k32.CancelIoEx(w.HANDLE(h), ctypes.byref(ov))
                        k32.GetOverlappedResult(w.HANDLE(h), ctypes.byref(ov), ctypes.byref(got), True)
                        return
                if not k32.GetOverlappedResult(w.HANDLE(h), ctypes.byref(ov), ctypes.byref(got), False):
                    return                                                 # (unplugged: the poll notices too)
                pairs = dev.parse(HIDP_INPUT, buf)
                if pairs:
                    now = self.clock()
                    self.pushed[buf[0]] = now
                    with self.lock:
                        self._apply(interpret(pairs), now)
        except Exception as e:
            self.error = ("listening: %s: %s" % (type(e).__name__, e))[:200]
        finally:
            k32.CancelIoEx(w.HANDLE(h), None)
            k32.CloseHandle(w.HANDLE(h))
            k32.CloseHandle(w.HANDLE(ev))

    # a poll --------------------------------------------------------------------------------------------------------

    def poll(self):
        """Ask for what changes (what the UPS didn't send by itself just now), and the settings every SETTINGS_S;
        then a row when one's due."""
        dev, now = self.dev, self.clock()
        live = [r for r in dev.report_ids(HIDP_FEATURE, LIVE) if now - self.pushed.get(r, -1e9) > PUSHED_FRESH]
        if now - self.settings_at >= SETTINGS_S:
            live = dev.report_ids(HIDP_FEATURE)
            self.settings_at = now
        got = interpret(dev.read(live))
        now = self.clock()
        with self.lock:
            self._apply(got, now)
            r = self.reading
            self.ring.append((now, r.get("input_v"), r.get("output_v"), r.get("on_battery")))
            if self.runtime:
                self.runtime.add(r, now)
            if now - self.row_at >= (0 if self.busy(now) else ROW_S - 0.5):
                self.row_at = now
                row = self.row(r, now)
            else:
                row = None
        if row:
            self.write_row(row)

    def busy(self, now=None):
        r = self.reading
        return bool(r.get("on_battery")) or any(x in WARNINGS for x in flag_words(r)) or \
            (now or self.clock()) < self.busy_until

    def row(self, r, now):
        return {"timestamp": iso_at(now, ms=True), "on_battery": "" if r.get("on_battery") is None else
                int(bool(r["on_battery"])), "input_v": r.get("input_v", ""), "output_v": r.get("output_v", ""),
                "load_pct": r.get("load_pct", ""), "load_w": r.get("load_w", ""), "charge_pct": r.get("charge_pct", ""),
                "runtime_min": r.get("runtime_min", ""), "battery_v": r.get("battery_v", ""),
                "flags": ";".join(x for x in flag_words(r) if x != "fully charged")}

    def write_row(self, row):
        try:
            self.logger.write(row)
        except Exception as e:
            self.error = ("writing the UPS log: %s: %s" % (type(e).__name__, e))[:200]
            return
        if row["timestamp"][:10] != self.day:
            if self.day is not None:
                prune(paths.P.logs, "ups_", ".csv", self.keep_days)
            self.day = row["timestamp"][:10]

    # what changed --------------------------------------------------------------------------------------------------

    def _apply(self, got, now, first_read=False):
        """A new reading over the last (the lock held): its switches and flags as records, and the notifications'
        notice."""
        old = self.reading
        new = merge(old, got)
        self.reading, self.read_at = new, now
        if "on_battery" in got and got["on_battery"] != old.get("on_battery"):
            if got["on_battery"]:
                before = [[round(t - now, 1), i, o, b] for t, i, o, b in self.ring]
                self.on_battery_since = now
                self._event(now, "on battery", {"input_v_before": next((i for _t, i, _o, b in reversed(self.ring)
                                                                         if i is not None and not b), None),
                                                "before": before, "already": first_read or None},
                            "The UPS is on battery", "%s%s. HW Blackbox doesn't shut the PC down: save your work if "
                            "the power stays off." % ("The wall power went at %s" % _clock(now) if not first_read else
                                                      "It was on battery when HW Blackbox started",
                                                      self._left(new)))
            elif old.get("on_battery"):
                was = now - self.on_battery_since if self.on_battery_since else None
                self.on_battery_since = None
                self._event(now, "back on wall power", {"on_battery_s": round(was, 1) if was is not None else None},
                            "The wall power is back", "The UPS ran on battery%s%s." % (
                                " for %s" % fmt_secs(was) if was is not None else "",
                                ", down to %d %%" % new["charge_pct"] if new.get("charge_pct") is not None else ""))
        before_flags, after_flags = set(flag_words(old)), set(flag_words(new))
        if not first_read:
            for word in sorted((after_flags - before_flags) - QUIET):
                notice = None
                if word in ("low battery", "shutdown imminent"):
                    notice = ("The UPS's battery is low", "%s. Save your work: the PC goes off when it runs out."
                              % self._left(new).lstrip(". ").capitalize())
                self._event(now, word, {}, *(notice or (None, None)))
            for word in sorted((before_flags - after_flags) - QUIET):
                self._event(now, word + " over", {})
        if "test" in got and old.get("test") != got["test"] and not first_read and \
                got["test"] in ("passed", "warning", "error", "aborted"):
            self._event(now, "self-test", {"result": got["test"]})
        self._wall(new, got, now)

    def _wall(self, r, got, now):
        """The wall voltage outside wall_range while the UPS is on wall power: a record when a spell starts and one
        when it ends (how long, how far it went). A switch to battery ends one: the UPS took over, and that has a
        record of its own. A reading near 0 V is the wall power gone, which the switch to battery says."""
        spell = self.wall
        if spell and r.get("on_battery"):
            self.wall = None
            self._event(now, "wall voltage normal", {"was": spell["kind"], "for_s": round(now - spell["since"], 1),
                                                     "lowest_v": spell["lowest"], "highest_v": spell["highest"],
                                                     "then": "on battery"})
            return
        v = got.get("input_v")
        if v is None or r.get("on_battery") or v < 60:
            return
        rng = wall_range(r.get("nominal_input_v"), v)
        if not rng:
            return
        lo, hi = rng
        if spell:
            spell["lowest"], spell["highest"] = min(spell["lowest"], v), max(spell["highest"], v)
            if (v >= lo + WALL_BACK_V) if spell["kind"] == "low" else (v <= hi - WALL_BACK_V):
                self.wall = None
                self._event(now, "wall voltage normal", {"was": spell["kind"], "for_s": round(now - spell["since"], 1),
                                                         "lowest_v": spell["lowest"], "highest_v": spell["highest"],
                                                         "range_v": [lo, hi]})
        elif v < lo or v > hi:
            kind = "low" if v < lo else "high"
            self.wall = {"kind": kind, "since": now, "lowest": v, "highest": v}
            self._event(now, "wall voltage " + kind, {"range_v": [lo, hi], "transfer_v": [
                r.get("transfer_low_v"), r.get("transfer_high_v")] if r.get("transfer_low_v") else None})

    def _left(self, r):
        bits = []
        if r.get("charge_pct") is not None:
            bits.append("battery %d %%" % r["charge_pct"])
        if r.get("runtime_min") is not None:
            bits.append("about %d min left" % r["runtime_min"])
        return (". " + ", ".join(bits).capitalize()) if bits else ""

    def _event(self, now, event, extra, title=None, body=None):
        r = self.reading
        rec = {"event": event, "input_v": r.get("input_v"), "output_v": r.get("output_v"),
               "load_pct": r.get("load_pct"), "charge_pct": r.get("charge_pct"),
               "runtime_min": r.get("runtime_min")}
        rec.update({k: v for k, v in extra.items() if v is not None})
        self.jrnl.write("ups", rec)
        self.busy_until = now + BUSY_AFTER
        self.row_at = 0.0                                  # (a row right away)
        self.last_event = "%s: %s" % (iso_at(now).replace("T", " ")[:19], event)
        if title:
            self.notices += 1
            self.notice = {"n": self.notices, "at": iso_at(now), "event": event, "title": title, "body": body}
        self.changed.set()

    # what the status shows -----------------------------------------------------------------------------------------

    def answering(self):
        """Connected and not lost since. (Not "the handle is open": the service stopping closes it, and the status it
        writes last must still say what the UPS said.)"""
        return bool(self.info) and self.connected_at is not None and self.lost_at is None

    def lost_why(self):
        """Why it isn't read, in a few words, from whether Windows still lists it."""
        if self.lost_listed:
            return "it's connected, but doesn't answer"
        return "its USB cable is unplugged, or it's turned off"

    def view(self):
        """state\\status.json's "ups": None when no UPS has been seen in this run."""
        if not self.info:
            return None
        with self.lock:
            r = dict(self.reading)
            out = {k: v for k, v in r.items() if k != "flags"}
            out.update(self.info)
            out.update({"answering": self.answering(), "flags": flag_words(r),
                        "read_at": iso_at(self.read_at) if self.read_at else None,
                        "connected_at": iso_at(self.connected_at) if self.connected_at else None,
                        "lost_at": iso_at(self.lost_at) if self.lost_at else None,
                        "on_battery_since": iso_at(self.on_battery_since) if self.on_battery_since else None,
                        "notice": self.notice, "last_event": self.last_event, "error": self.error,
                        "wall_range": wall_range(r.get("nominal_input_v"), r.get("input_v")),
                        "wall_spell": dict(self.wall, since=iso_at(self.wall["since"])) if self.wall else None,
                        "runtime": self.runtime.view(r.get("load_w")) if self.runtime else None,
                        "laptop": self.laptop(), "listed": self.lost_listed if self.lost_at else None})
        return out

    def state_word(self):
        """'on wall power', 'on battery', 'not answering' or, on a laptop, 'not connected' (None: no UPS)."""
        if not self.info:
            return None
        if not self.answering():
            return "not connected" if self.laptop() else "not answering"
        return "on battery" if self.reading.get("on_battery") else "on wall power"

    def problems(self):
        """What needs a person, in words (a switch to battery isn't one: it has notifications of its own). From 1.6.0
        a desktop's UPS that hasn't answered for lost_problem_s is one: a power-off then has no UPS reading, which is
        what it's read for (2026-12-12: 16 hours with its cable out, and only a line on the Events tab). Not on a
        laptop, whose UPS leaves with its dock."""
        if not self.answering():
            lost, now = self.lost_at, self.clock()
            if lost and self.lost_problem_s and now - lost >= self.lost_problem_s and not self.laptop():
                # (since when, not for how long: a problem is known by its words, and "10 min" becomes "3 h")
                return ["The UPS isn't being read: %s (since %s). A power-off now would have no UPS reading" % (
                    self.lost_why(), dt.datetime.fromtimestamp(lost).strftime("%d %b %H:%M").lstrip("0"))]
            return []
        r = self.reading
        flags, out = set(flag_words(r)), []
        if "overload" in flags:
            out.append("The UPS is overloaded%s: move something off its battery outlets" % (
                " (%d %% load)" % r["load_pct"] if r.get("load_pct") is not None else ""))
        if "replace battery" in flags:
            out.append("The UPS says its battery needs replacing")
        if r.get("test") == "error":
            out.append("The UPS's last self-test failed: its battery needs replacing")
        elif r.get("test") == "warning":
            out.append("The UPS's last self-test found its battery weak")
        if "internal failure" in flags:
            out.append("The UPS reports an internal failure")
        if "too hot" in flags:
            out.append("The UPS is too hot")
        return out


def _clock(t):
    return dt.datetime.fromtimestamp(t).strftime("%H:%M:%S")


# one look, for a report or the command line -------------------------------------------------------------------------

def read_once(finder=find):
    """({maker, model, serial}, a full reading) from one look at the UPS, or (None, None) when there's none."""
    try:
        dev = finder()
    except Exception:
        return None, None
    if not dev:
        return None, None
    try:
        return dict(dev.info), interpret(dev.read(dev.report_ids(HIDP_FEATURE)))
    except Exception:
        return dict(dev.info), None
    finally:
        dev.close()


# the power-off report's part -----------------------------------------------------------------------------------------

def records_between(start, end, folder=None):
    """The "ups" records written between start and end (epoch seconds), from the records' day files."""
    folder = folder or paths.P.logs
    out = []
    d = dt.date.fromtimestamp(start)
    while d <= dt.date.fromtimestamp(end):
        path = os.path.join(folder, "events_%s.jsonl" % d.strftime("%Y%m%d"))
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if '"kind": "ups"' not in line:
                        continue
                    try:
                        rec = json.loads(line.replace("\x00", ""))
                    except ValueError:
                        continue
                    t = parse_iso(rec.get("ts") or "")
                    if t is not None and start <= t <= end:
                        rec["t"] = t
                        out.append(rec)
        except OSError:
            pass
        d += dt.timedelta(days=1)
    return out


def parse_row(text):
    """A UPS log row as a report quotes it ("ups_20261128.csv: 2026-...,0,119,...") as {column: value} with "t"."""
    try:
        v = next(csv.reader([text.split(": ", 1)[1]]))
    except (IndexError, StopIteration):
        return None
    row = dict(zip(COLUMNS, v))
    row["t"] = parse_iso(row.get("timestamp") or "")
    return row if row["t"] is not None else None


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


LOST_INSIDE = ": it didn't run on battery, so the power was lost inside the PC (its power supply, or the board)"
RECHARGED_S = 900.0     # off for longer than this, a full battery after the boot says little: it had time to charge


def verdict(rows, recs, last, after, gap=None, why=""):
    """The report's one line on the UPS: what it said up to the gap, and its battery after the boot. rows: its log's
    last rows before the boot (parse_row's), recs: its records from before the gap, last: the PC's last reading (the
    gap's start, epoch), after: a reading taken after the boot (or None); gap: how long it was off (s); why: how it
    went off, when that's known (poweroff.why_41): then the UPS isn't used to say where the power was lost."""
    switch = [r for r in recs if r.get("event") == "on battery"]
    back = [r for r in recs if r.get("event") == "back on wall power"]
    lastrow = rows[-1] if rows else None
    on_batt = lastrow is not None and lastrow.get("on_battery") == "1"
    since = switch[-1]["t"] if switch and (not back or back[-1]["t"] < switch[-1]["t"]) else None
    if since is not None or on_batt:
        start = since if since is not None else lastrow["t"]
        charge = _num(lastrow.get("charge_pct")) if lastrow else None
        before = switch[-1].get("input_v_before") if switch else None
        text = "on battery from %s (%s before the gap%s)" % (
            iso_at(start, ms=True).replace("T", " ")[11:23], fmt_secs((last or start) - start),
            "; %s V in just before" % _fmt_v(before) if before is not None else "")
        if charge is not None and charge <= 10:
            return text + ", down to %d %%: the UPS ran out" % charge
        return text + ": the wall power went and the UPS couldn't keep the PC on (its battery, most likely)"
    if not lastrow:
        return "no readings before the gap"
    age = (last or lastrow["t"]) - lastrow["t"]
    text = "on wall power at its last reading, %s (%s before the gap): %s V in, %s V out, %s %% load" % (
        lastrow["timestamp"].replace("T", " ")[11:23], fmt_secs(age), lastrow.get("input_v") or "?",
        lastrow.get("output_v") or "?", lastrow.get("load_pct") or "?")
    if after:
        charge, flags = after.get("charge_pct"), set(flag_words(after))
        if after.get("on_battery"):
            text += "; after the boot it's on battery"
        elif "charging" in flags or (charge is not None and charge < 100):
            text += ("; after the boot its battery read %s%s: it most likely ran on battery for a moment too short "
                     "to report" % ("%d %%" % charge if charge is not None else "?", ", charging" if "charging" in flags
                                    else ""))
        elif charge is not None:
            text += "; after the boot its battery read %d %%%s" % (charge, ", fully charged" if "fully charged" in flags
                                                                   else "")
            if gap is not None and gap > RECHARGED_S:
                text += ", but with the PC off for %s it had time to charge again" % fmt_secs(gap)
            elif why and not why.startswith("Windows crashed"):
                text += ": it didn't run on battery"
            else:
                text += LOST_INSIDE
    return text


def _fmt_v(v):
    return ("%g" % v) if isinstance(v, (int, float)) else str(v)


def report(before, last, boot, reader=read_once, waits=(3, 3, 3), why=""):
    """(the "UPS:" line, the section) for a power-off report: before = the time rows must be from before (the boot,
    or infinity with the clock set back), last = the PC's last reading, boot = the boot. ("", "") with no UPS.
    Right after a boot the UPS may not be on USB yet: looked for again after each of waits (seconds)."""
    from .poweroff import _tail_rows
    tail = _tail_rows("ups_", before, 40)
    rows = [r for r in (parse_row(t) for _, t in tail) if r]
    end = last or (rows[-1]["t"] if rows else boot)
    recs = records_between(end - 600, end + 5) if end else []
    if not rows and not recs:
        return "", ""
    if rows and end and end - rows[-1]["t"] > 3600 and not recs:
        return "", ""                                     # (an old UPS log: not this one's)
    info, after = reader()
    for wait in waits:
        if after is not None:
            break
        time.sleep(wait)
        info, after = reader()
    line = verdict(rows, recs, last, after, gap=boot - last if boot and last and boot >= last else None, why=why)
    name = " ".join(x for x in ((info or {}).get("maker"), (info or {}).get("model")) if x)
    out = ["UPS BEFORE THE GAP%s (its log's last %d rows, then its records from 10 minutes before):" % (
        " (%s)" % name if name else "", len(tail))]
    out += [t for _, t in tail]
    for r in recs:
        extra = ", ".join("%s %s" % (k, r[k]) for k in ("input_v", "input_v_before", "on_battery_s", "charge_pct",
                                                        "result", "why", "for_s", "lowest_v", "highest_v")
                          if r.get(k) is not None)
        out.append("%s  %s%s" % (r.get("ts", "?").replace("T", " "), r.get("event"), " (%s)" % extra if extra else ""))
    if after is not None:
        out.append("AFTER THE BOOT (%s): %s" % (now_iso().replace("T", " ")[:19], describe_state(after)))
    return line, "\n".join(out) + "\n"
