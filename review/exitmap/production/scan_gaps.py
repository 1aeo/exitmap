#!/usr/bin/env python3
"""
Summarize one or more exitmap logs, one line per module scan: circuits,
probes, probes lost, what shutdown() found still running, whether wait()
gave up, and the silences that the time limit of wait() (mr16) measures,
i.e. the gaps between two messages from module processes after the last
circuit was requested.

usage: scan_gaps.py [--context N] [--width W] exitmap.log [exitmap.log ...]

Columns:
  circuits         circuits the scan requested
  probes started   "is built.  Now invoking probing module"
  failed           failed circuits in the summary line; this includes
                   failed circuits which exitmap did not create
  reports          module processes which reported back
                   ("Closing finished circuit")
  lost             probes started - reports: module processes which never
                   reported back, because shutdown() terminated them or,
                   on upstream main, because new_circuit() raised before it
                   started the process
  alive at         processes which shutdown() terminated; it also finds
  shutdown         processes which have reported back but not exited yet,
                   so this is not the number of lost probes
  ignored          "Ignoring circuit ... which we did not create" (mr02)
  listener errors  stem's "Event listener raised an uncaught exception",
                   e.g. the KeyError of upstream main for a circuit which
                   exitmap did not create
  gave up          wait() gave up on silent module processes (mr16)
  silence while    the longest time after the last circuit request in which
  a probe ran      no module process sent a message although at least one was
                   running; "-" if there was none.  In the other silences
                   no module process ran, e.g. after the last one reported
                   back, while exitmap waited for its last circuits.  On
                   upstream main, a circuit for which new_circuit() raised
                   (see listener errors) counts as a running probe
  tail             seconds from the last circuit request to the end of the
                   scan; "no end" if the log has no summary line, e.g.
                   because the run was killed.  The silences then last
                   until the last line of the scan.

Most of these lines are logged at debug level.  For a log written at info
level, the columns which need them say n/a.

--context N prints, for each scan, the N lines after the start and the N
lines before the end of its longest silence, each cut to W characters
(default 300).

Python 3, no dependencies.
"""
import argparse
import re
from datetime import datetime

STAMP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) ")
EVENTS = [
    ("module", re.compile(r"Running module '([^']+)'")),
    ("requested", re.compile(r"Beginning to trigger (\d+) circuit creation")),
    ("done", re.compile(r"Done triggering circuit creations")),
    ("message", re.compile(r"Read from queue: |Closing finished circuit ")),
    ("report", re.compile(r"Closing finished circuit ")),
    ("started", re.compile(r"is built\.  Now invoking probing module")),
    ("alive", re.compile(r"Terminating remaining PID ")),
    ("ignored", re.compile(r"Ignoring circuit \S+ which we did not create")),
    ("listener", re.compile(r"Event listener raised an uncaught exception")),
    ("gave_up", re.compile(r"No message from a module process for \d+ seconds")),
    ("summary", re.compile(r"Ran \d+ module\(s\) in .* and (\d+)/(\d+) circuits failed")),
    ("teardown", re.compile(r"Calling module's teardown\(\) function")),
    ("dead", re.compile(r"controller is not alive|controller isn't alive")),
]
DEBUG_ONLY = ["started", "report", "alive", "ignored"]


def parse(path):
    scans = []
    scan = None
    with open(path, errors="replace") as f:
        for lineno, line in enumerate(f):
            m = STAMP.match(line)
            if not m:
                continue
            when = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S,%f")
            if scan is not None:
                scan["last"] = (when, lineno, running(scan))
                if "[DEBUG]" in line:
                    scan["debug"] = True
            message = False
            for name, pattern in EVENTS:
                hit = pattern.search(line)
                if not hit:
                    continue
                if name == "module":
                    scan = {"module": hit.group(1), "messages": [],
                            "starts": [], "counts": {}, "summary": None,
                            "done": None, "end": None, "requested": None,
                            "debug": False, "last": (when, lineno, 0)}
                    scans.append(scan)
                elif scan is None:
                    continue
                elif name == "requested":
                    scan["requested"] = int(hit.group(1))
                elif name == "done":
                    scan["done"] = (when, lineno, running(scan))
                elif name == "message":
                    message = True
                elif name == "summary":
                    scan["summary"] = (int(hit.group(1)), int(hit.group(2)))
                    scan["end"] = (when, lineno, running(scan))
                else:
                    scan["counts"][name] = scan["counts"].get(name, 0) + 1
                    if name == "started":
                        scan["starts"].append(when)
                    if name == "teardown" and scan["end"] is None:
                        scan["end"] = (when, lineno, running(scan))
            if message and scan is not None:
                # After a report, its module process no longer counts.
                scan["messages"].append((when, lineno, running(scan)))
    return scans


def running(scan):
    """Module processes which were started and have not reported back."""
    c = scan["counts"]
    return c.get("started", 0) - c.get("report", 0)


def gaps(scan):
    """Silences between messages after the last circuit was requested, as
    (seconds, start, end), longest first, where start and end are
    (time, lineno, module processes running after it)."""
    if scan["done"] is None:
        return []
    done = scan["done"][0]
    times = [scan["done"]] + [t for t in scan["messages"] if t[0] >= done]
    # Without a summary line, e.g. because the run was killed, the silence
    # lasts until the last line of the scan.
    times.append(scan["end"] or scan["last"])
    return sorted((((b[0] - a[0]).total_seconds(), a, b)
                   for a, b in zip(times, times[1:])),
                  key=lambda g: g[0], reverse=True)


def probe_silence(scan, gap):
    """The part of a silence in which at least one module process ran.  A
    process which runs at the start of a silence runs until its end, since
    its report would have ended the silence."""
    seconds, a, b = gap
    if a[2] > 0:
        return seconds
    later = [t for t in scan["starts"] if a[0] < t < b[0]]
    return (b[0] - min(later)).total_seconds() if later else 0.0


def row(path, scan):
    c = scan["counts"]
    debug = scan["debug"]

    def count(name):
        return str(c.get(name, 0)) if debug else "n/a"

    failed = str(scan["summary"][0]) if scan["summary"] else "?"
    lost = (str(c.get("started", 0) - c.get("report", 0)) if debug
            else "n/a")
    if scan["end"] is None:
        tail = "no end"
    elif scan["done"] is None:
        tail = "?"
    else:
        tail = "%.0f" % (scan["end"][0] - scan["done"][0]).total_seconds()
    if debug:
        found = gaps(scan)
        longest = ", ".join("%.1f" % g[0] for g in found[:3]) or "-"
        with_probe = max((probe_silence(scan, g) for g in found), default=0)
        with_probe = "%.1f" % with_probe if with_probe > 0 else "-"
    else:
        longest = with_probe = "n/a"
    return " | ".join([
        path, scan["module"], str(scan["requested"] or "?"),
        count("started"), failed, count("report"), lost, count("alive"),
        count("ignored"), str(c.get("listener", 0)),
        "yes" if c.get("gave_up") else "no",
        "yes" if c.get("dead") else "no", with_probe, tail, longest])


def context(path, scan, lines, n, width):
    found = gaps(scan) if scan["debug"] else []
    if not found:
        return
    seconds, (a, a_line, _), (b, b_line, _) = found[0]
    print("\n== %s | %s | longest silence %.1f s, %s to %s" % (
        path, scan["module"], seconds, a.strftime("%H:%M:%S,%f")[:-3],
        b.strftime("%H:%M:%S,%f")[:-3]))
    first = list(range(a_line, min(a_line + n, b_line + 1)))
    last = list(range(max(b_line - n + 1, first[-1] + 1), b_line + 1))
    for i in first:
        print(lines[i].rstrip("\n")[:width])
    if last and last[0] > first[-1] + 1:
        print("[... %d lines ...]" % (last[0] - first[-1] - 1))
    for i in last:
        print(lines[i].rstrip("\n")[:width])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--context", type=int, default=0)
    parser.add_argument("--width", type=int, default=300)
    parser.add_argument("logs", nargs="+")
    args = parser.parse_args()
    print("log | module | circuits | probes started | failed | reports | "
          "lost | alive at shutdown | ignored | listener errors | gave up | "
          "controller dead | silence while a probe ran (s) | tail (s) | "
          "longest silences after the last request (s)")
    parsed = [(path, parse(path)) for path in args.logs]
    for path, scans in parsed:
        for scan in scans:
            print(row(path, scan))
    if args.context > 0:
        for path, scans in parsed:
            with open(path, errors="replace") as f:
                lines = f.readlines()
            for scan in scans:
                context(path, scan, lines, args.context, args.width)


if __name__ == "__main__":
    main()
