r"""The drives' free space: every fixed drive once a minute into a log, and the Windows drive's problems for the status.

  logs\disks_YYYYMMDD.csv   timestamp, drive, free_gb, total_gb, page_gb: a row per fixed drive a minute (about
                            100 KB a day for two drives). One drive a row, so drives can come and go without the
                            columns changing. page_gb (1.6.0), on the Windows drive's row: the page file's size.

The Windows drive's problems: less than disk_warn_gb free; almost full, less than disk_full_gb (1.6.0: its own words,
so it's told again: programs fail when a drive runs out, and on 2026-12-12 two did, twelve hours after the one "has
only 3.8 GB free"); or filling up fast: disk_drop_gb gone within the last hour AND, at that rate, under disk_warn_gb
within SOON (a download, a build, an update unpacking). A drive with room to spare that swings by tens of GB
(temporary files written and deleted all day) isn't in danger, and 2026-10-23 showed it: a dozen phone alerts for
that, from the drop alone. Once on, "filling up fast" stays on for HOLD after it's last true, so a swing doesn't make
it flicker. From 1.6.0 it says what filled it, when that can be told: the page file growing (Windows' own, when
programs ask for more memory than the PC has), or the program that wrote the most.

The other drives (1.6.0): a problem below disk_warn_other_gb free (5; 0: never). They aren't watched for filling up:
a data drive swings more, and one that's nearly full is often meant to be, but one with nothing left stops whatever
writes to it."""
import collections
import csv
import datetime as dt
import os
import shutil
import time

import psutil

from . import paths
from .util import ensure_line_end, now_iso, open_log, parse_iso, prune

COLUMNS = ["timestamp", "drive", "free_gb", "total_gb", "page_gb"]
FULL_GB = 2            # disk_full_gb's default: below it the Windows drive is "almost full"
OTHER_GB = 5           # disk_warn_other_gb's default
PAGE_GREW_GB = 2.0     # the page file grown this much while the drive filled: it's named as what filled it
WINDOW = 3600          # seconds "filling fast" looks back
SOON = 7200            # ... and how soon, at that rate, the drive must be headed under disk_warn_gb for it to count
HOLD = 900             # seconds "filling fast" stays on after it was last true
LIST_EVERY = 600       # seconds between looks at which drives there are (slow with a network or removable drive)


def fmt_minutes(m):
    return "%d min" % max(1, round(m)) if m < 60 else "%d h %02d min" % (m // 60, m % 60)


def system_drive():
    """The drive Windows is on ("C:"), from Windows itself (paths.system_dir), not the SystemDrive variable."""
    return (os.path.splitdrive(paths.system_dir())[0] or "C:").upper()


def fixed_drives():
    """['C:', 'G:', ...]: the fixed drives (not removable, network or optical)."""
    return [p.mountpoint.rstrip("\\").upper() for p in psutil.disk_partitions(all=False) if "fixed" in (p.opts or "")]


def path_for(day):
    """The log for a day ("2026-10-21" or a date)."""
    return os.path.join(paths.P.logs, "disks_%s.csv" % str(day).replace("-", ""))


def read_rows(path, page=False):
    """[(epoch, drive, free_gb, total_gb)] from a day's log (packed or not); damaged rows skipped. With page, a fifth
    field: the page file's size on the Windows drive's rows (None on the others, and before 1.6.0)."""
    out = []
    last = None
    try:
        with open_log(path) as f:
            for row in csv.reader(line.replace("\x00", "") for line in f):
                if len(row) < 4 or row[0] == "timestamp":
                    continue
                t = parse_iso(row[0], last)
                try:
                    if t:
                        more = ((float(row[4]) if len(row) > 4 and row[4] != "" else None),) if page else ()
                        out.append((t, row[1], float(row[2]), float(row[3])) + more)
                        last = t
                except ValueError:
                    continue
    except OSError:
        pass
    return out


class DiskWatch:
    def __init__(self, jrnl, keep_days):
        self.jrnl = jrnl
        self.keep_days = keep_days
        self.drives = []
        self.listed = 0.0
        self.now = {}                           # drive -> (free GB, total GB): the latest look
        self.history = collections.deque()      # (epoch, free GB, page file GB) of the Windows drive, the last WINDOW
        self.page_gb = None                     # the page file's size at the latest look
        self.writers = None                     # f(seconds) -> [(program, MB written)]: programs.ProgramLog.writers
        self.day = None
        self.noted = None                       # the last error written to the journal (each one once)
        self.fast = None                        # (text, until): "filling up fast", held on for HOLD
        self.cause = None                       # what filled it, said once per spell (a problem is known by its words)
        self.seed()

    def seed(self):
        """The last hour from the log, so a restart doesn't forget a drop that's under way."""
        sysd, cutoff = system_drive(), time.time() - WINDOW
        for day in sorted({dt.date.fromtimestamp(cutoff), dt.date.today()}):
            for t, drive, free, _total, page in read_rows(path_for(day), page=True):
                if drive == sysd and t >= cutoff:
                    self.history.append((t, free, page))

    def sample(self, now=None):
        now = now or time.time()
        try:
            if not self.drives or now - self.listed > LIST_EVERY:
                self.drives = fixed_drives() or [system_drive()]
                self.listed = now
            seen, rows, ts = {}, [], now_iso()
            sysd = system_drive()
            from .winapi import memory_now
            self.page_gb = memory_now().get("page_gb")
            for d in self.drives:
                try:
                    u = shutil.disk_usage(d + "\\")
                except OSError:
                    continue
                seen[d] = (round(u.free / 2**30, 2), round(u.total / 2**30, 1))
                rows.append([ts, d, seen[d][0], seen[d][1], "" if d != sysd or self.page_gb is None else self.page_gb])
            self.now = seen
            if sysd in seen:
                self.history.append((now, seen[sysd][0], self.page_gb))
            while self.history and self.history[0][0] < now - WINDOW:
                self.history.popleft()
            self.write(ts[:10], rows)
        except Exception as e:
            msg = ("%s: %s" % (type(e).__name__, e))[:300]
            if msg != self.noted:
                self.noted = msg
                self.jrnl.write("error", {"where": "disk space", "error": msg})

    def write(self, day, rows):
        path = path_for(day)
        new = not os.path.exists(path)
        if day != self.day and not new:
            ensure_line_end(path)               # (a row cut off by a power loss stays on a line of its own)
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(COLUMNS)
            w.writerows(rows)
        if day != self.day:
            if self.day is not None:            # a new day: the clean-up
                prune(paths.P.logs, "disks_", ".csv", self.keep_days)
            self.day = day

    def free_gb(self):
        """The Windows drive's free space at the latest look (None before the first)."""
        return (self.now.get(system_drive()) or (None,))[0]

    def problems(self, cfg, now=None):
        """The Windows drive's problems, in words."""
        sysd, free, now = system_drive(), self.free_gb(), now or time.time()
        if free is None:
            return []
        out = []
        warn = cfg.get("disk_warn_gb") or 10
        full = cfg.get("disk_full_gb", FULL_GB) or 0
        if free < min(full, warn):
            # (its own words, not "has only" with a smaller number: a notification knows a problem by its words)
            out.append("%s is almost full: %.1f GB free. Programs fail when it runs out" % (sysd, free))
        elif free < warn:
            out.append("%s has only %.1f GB free" % (sysd, free))
        other = cfg.get("disk_warn_other_gb", OTHER_GB) or 0
        for d, (d_free, d_total) in sorted(self.now.items()):
            if d != sysd and other and d_total > 4 * other and d_free < other:
                out.append("%s has only %.1f GB free" % (d, d_free))
        drop, fast = cfg.get("disk_drop_gb") or 0, None
        if drop > 0 and self.history and free >= warn:
            t_hi, hi, *more = max(self.history, key=lambda x: x[1])
            page_hi = more[0] if more else None
            gone, mins = hi - free, max(1.0, (now - t_hi) / 60)
            left = (free - warn) / (gone / mins) if gone > 0 else None      # minutes until under warn, at this rate
            if gone >= drop and left is not None and left * 60 <= SOON:
                if self.cause is None:
                    self.cause = self.what_filled(now - t_hi, page_hi)
                fast = "%s is filling up fast: %.1f GB gone in %s; at that rate it's under %g GB free in about %s" % (
                    sysd, gone, fmt_minutes(mins), warn, fmt_minutes(left)) + self.cause
        if fast:
            self.fast = (fast, now + HOLD)
        elif self.fast and now < self.fast[1] and drop > 0 and free >= warn:
            fast = self.fast[0]                                              # (held on: no flicker)
        else:
            self.fast = self.cause = None
        if fast:
            out.append(fast)
        return out

    def what_filled(self, seconds, page_before):
        """A few words on what filled the drive over the last `seconds`, for the problem's end: the page file, when it
        grew by PAGE_GREW_GB or more, else the program that wrote the most (a GB at least). "" when neither says."""
        grew = self.page_gb - page_before if self.page_gb is not None and page_before is not None else 0
        if grew >= PAGE_GREW_GB:
            return (". The page file grew by %.1f GB: programs are asking for more memory than the PC has" % grew)
        try:
            top = self.writers(seconds, 1, 1024.0) if self.writers else []
        except Exception:
            top = []
        if top:
            return ". %s wrote the most: %.1f GB" % (top[0][0], top[0][1] / 1024)
        return ""
