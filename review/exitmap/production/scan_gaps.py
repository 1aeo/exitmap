#!/usr/bin/env python3
"""
Summarize one or more exitmap logs written with -v debug, one line per module
scan: circuits, probes, what shutdown() terminated, whether wait() gave up,
and the silences that the time limit of wait() (mr16) measures, i.e. the
gaps between two messages from module processes after the last circuit was
requested.

usage: scan_gaps.py exitmap.log [exitmap.log ...]

Needs the debug lines "Read from queue" and "Closing finished circuit"; a log
written at info level gives no gaps.  Python 3, no dependencies.
"""
import re
import sys
from datetime import datetime

STAMP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) ")
EVENTS = [
    ("module", re.compile(r"Running module '([^']+)'")),
    ("requested", re.compile(r"Beginning to trigger (\d+) circuit creation")),
    ("done", re.compile(r"Done triggering circuit creations")),
    ("message", re.compile(r"Read from queue: |Closing finished circuit ")),
    ("report", re.compile(r"Closing finished circuit ")),
    ("built", re.compile(r"is built\.  Now invoking probing module")),
    ("terminated", re.compile(r"Terminating remaining PID ")),
    ("gave_up", re.compile(r"No message from a module process for \d+ seconds")),
    ("summary", re.compile(r"Ran \d+ module\(s\) in .* and (\d+)/(\d+) circuits failed")),
    ("teardown", re.compile(r"Calling module's teardown\(\) function")),
    ("dead", re.compile(r"controller is not alive|controller isn't alive")),
]


def parse(path):
    scans = []
    scan = None
    with open(path, errors="replace") as f:
        for line in f:
            m = STAMP.match(line)
            if not m:
                continue
            when = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S,%f")
            for name, pattern in EVENTS:
                hit = pattern.search(line)
                if not hit:
                    continue
                if name == "module":
                    scan = {"module": hit.group(1), "start": when,
                            "messages": [], "counts": {}, "summary": None,
                            "done": None, "end": None, "requested": None}
                    scans.append(scan)
                elif scan is None:
                    continue
                elif name == "requested":
                    scan["requested"] = int(hit.group(1))
                elif name == "done":
                    scan["done"] = when
                elif name == "message":
                    scan["messages"].append(when)
                elif name == "summary":
                    scan["summary"] = (int(hit.group(1)), int(hit.group(2)))
                    scan["end"] = when
                else:
                    scan["counts"][name] = scan["counts"].get(name, 0) + 1
                    if name == "teardown" and scan["end"] is None:
                        scan["end"] = when
    return scans


def gaps(scan):
    """Silences between messages after the last circuit was requested."""
    if scan["done"] is None:
        return []
    times = [scan["done"]] + [t for t in scan["messages"] if t >= scan["done"]]
    if scan["end"]:
        times.append(scan["end"])
    return sorted(((b - a).total_seconds() for a, b in zip(times, times[1:])),
                  reverse=True)


def main():
    print("log | module | circuits | built | failed | reports | terminated at "
          "shutdown | gave up | controller dead | tail (s) | longest silences "
          "after the last request (s)")
    for path in sys.argv[1:]:
        for scan in parse(path):
            c = scan["counts"]
            failed = scan["summary"][0] if scan["summary"] else "?"
            tail = ("%.0f" % (scan["end"] - scan["done"]).total_seconds()
                    if scan["end"] and scan["done"] else "?")
            longest = ", ".join("%.1f" % g for g in gaps(scan)[:3]) or "-"
            print("%s | %s | %s | %d | %s | %d | %d | %s | %s | %s | %s" % (
                path, scan["module"], scan["requested"] or "?",
                c.get("built", 0), failed, c.get("report", 0),
                c.get("terminated", 0), "yes" if c.get("gave_up") else "no",
                "yes" if c.get("dead") else "no", tail, longest))


if __name__ == "__main__":
    main()
