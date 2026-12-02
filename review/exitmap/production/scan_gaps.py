#!/usr/bin/env python3
"""
Summarize one or more exitmap logs, one line per module scan: circuits,
probes, probes lost, what shutdown() found still running, whether wait()
gave up, the silences that the time limit of wait() (mr16) measures,
i.e. the gaps between two messages from module processes after the last
circuit was requested, the errors and warnings about exitmap's own parts,
the events of Tor's own circuits which exitmap ignores, and the circuit
requests which Tor refused or did not answer.  "Newer code" below means
phase1-upstream as rebuilt in December 2026, and code which takes its
patches; "our main" means our fork's main branch.

usage: scan_gaps.py [--context N] [--width W] exitmap.log [exitmap.log ...]

Columns:
  circuits         circuits the scan requested
  probes started   "is built.  Now invoking probing module", less "Not
                   starting a module process for circuit ...", which newer
                   code logs after that line if the scan ended in between,
                   so that no process was started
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
  gave up          wait() gave up on silent module processes (mr16): "No
                   message from a module process for N seconds", or in
                   newer code "No message on the IPC queue for N seconds"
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

The columns after these count lines which only newer code logs, so logs
of older code give 0, "-" or "no" there, except where said:

  reader died      "Thread reading from IPC queue died": the thread which
                   reads the IPC queue raised an exception (its traceback
                   follows the line)
  reader gone      lines saying that this thread is gone: "Thread reading
                   from IPC queue is gone" when wait() ends the scan
                   because of it, and "Terminating because the thread
                   reading from the IPC queue is gone" when exitmap stops
                   requesting circuits because of it, so usually 2 if the
                   thread was gone before the last circuit request
  reader did not   "Thread reading from IPC queue did not terminate": the
  terminate        thread had not stopped 5 s after shutdown() asked it to
                   (our main logs it as well)
  killed           "Killing PID ..., which did not terminate": a module
                   process still ran 5 s after shutdown() had sent it
                   SIGTERM, and was killed
  could not start  "Could not start module process", one line per module
                   process which could not be started
  failed to load   "Failed to load module": the module could not be
                   imported (all versions log it)
  not forked       the start method named in the warning "Module processes
                   are started with "...", not forked", which exitmap logs
                   once per run, before it starts Tor, so it is shown for
                   every scan of that run; "no" without the warning
  ignored events   "Ignoring ... event of circuit ... with purpose ... and
                   build flags ..." (mr19, in our main since e842f99):
                   events of Tor's own circuits, and Tor's second reports
                   about exitmap's circuits, which exitmap does not count
  ignored events   the same, counted by status, purpose and build flags,
  by status,       e.g. "FAILED MEASURE_TIMEOUT none: 4"
  purpose, build
  flags
  not created      circuit requests which Tor refused or did not answer, in
                   logs of all versions: "could not be created: ..."
                   (upstream's code, debug level) or "failed because:
                   CREATION_FAILED (...)" (our main, info level).  exitmap
                   counts each as a failed circuit; if Tor then reports the
                   circuit as failed as well, as it can after a 551, exitmap
                   counts it twice
  not created by   the same by Tor's reply: its code where stem reports only
  reply            the code, e.g. 551 for "551 Couldn't start circuit"; its
                   text without quoted names where stem reports only the
                   text (Tor's 512 and 552 replies, e.g. "No such router"
                   for a 552); and "no reply" where stem's exception has no
                   text, e.g. because Tor had died

Most of these lines are logged at debug level.  For a log written at info
level, the columns which need them say n/a: probes started, reports, lost,
alive at shutdown, ignored, the two silence columns, ignored events and its
breakdown, and not created and its breakdown unless the scan has our
main's info lines about failed circuits ("Circuit with exit relay ... and
first hop ... failed because: ...").  The errors and warnings are logged at
every level.

--context N prints, for each scan, the N lines after the start and the N
lines before the end of its longest silence, each cut to W characters
(default 300).

Python 3, no dependencies.
"""
import argparse
import re
from collections import Counter
from datetime import datetime

STAMP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) ")
EVENTS = [
    ("module", re.compile(r"Running module '([^']+)'")),
    ("requested", re.compile(r"Beginning to trigger (\d+) circuit creation")),
    ("done", re.compile(r"Done triggering circuit creations")),
    ("message", re.compile(r"Read from queue: |Closing finished circuit ")),
    ("report", re.compile(r"Closing finished circuit ")),
    ("started", re.compile(r"is built\.  Now invoking probing module")),
    ("not_started", re.compile(r"Not starting a module process for circuit ")),
    ("alive", re.compile(r"Terminating remaining PID ")),
    ("ignored", re.compile(r"Ignoring circuit \S+ which we did not create")),
    ("listener", re.compile(r"Event listener raised an uncaught exception")),
    ("gave_up", re.compile(r"No message (?:from a module process|on the IPC "
                           r"queue) for \d+ seconds")),
    ("summary", re.compile(r"Ran \d+ module\(s\) in .* and (\d+)/(\d+) "
                           r"circuits failed")),
    ("teardown", re.compile(r"Calling module's teardown\(\) function")),
    ("dead", re.compile(r"controller is not alive|controller isn't alive")),
    ("reader_died", re.compile(r"Thread reading from IPC queue died")),
    ("reader_gone", re.compile(r"IPC queue is gone")),
    ("reader_stuck",
     re.compile(r"Thread reading from IPC queue did not terminate")),
    ("killed", re.compile(r"Killing PID \d+, which did not terminate")),
    ("start_failed", re.compile(r"Could not start module process")),
    ("load_failed", re.compile(r"Failed to load module")),
    ("run", re.compile(r"Command line arguments: ")),
    ("not_forked", re.compile(r'Module processes are started with "([^"]*)", '
                              r'not forked')),
    ("tor_start", re.compile(r"Attempting to invoke Tor process")),
    ("ignored_event", re.compile(r"Ignoring (\S+) event of circuit \S+ with "
                                 r"purpose (\S+) and build flags ([^\s.]+)")),
    ("not_created", re.compile(r"could not be created: ?(.*?)\s*$")),
    ("creation_failed",
     re.compile(r"failed because: CREATION_FAILED \((.*?)\)?\s*$")),
    ("main_failed", re.compile(r'Circuit with exit relay "[^"]*" and first '
                               r'hop "[^"]*" failed because: ')),
]
NEW_COLUMNS = ("reader died | reader gone | reader did not terminate | "
               "killed | could not start | failed to load | not forked | "
               "ignored events | ignored events by status, purpose, build "
               "flags | not created | not created by reply")
UNEXPECTED = re.compile(r"EXTENDCIRCUIT returned unexpected response code: "
                        r"(\d+)")


def reply(text):
    """Tor's reply to a circuit request which failed, as stem reports it:
    the code of a reply which stem raises a ProtocolError for (e.g. 551),
    the text, without quoted names, of one which it raises an
    InvalidRequest for (512 and 552), and "no reply" for an exception
    without text, e.g. stem's SocketClosed."""
    text = text.strip()
    if not text:
        return "no reply"
    code = UNEXPECTED.search(text)
    if code:
        return code.group(1)
    text = re.sub(r'\s*"[^"]*"', "", text).strip(" :") or text
    return text.replace("|", "/")[:80]


def parse(path):
    scans = []
    scan = None
    # The start method named in the warning that module processes are not
    # forked.  exitmap logs it once per run, before it starts Tor, and
    # appends each run to the log.  So a Tor start keeps the start method
    # only if the warning came after the previous Tor start and no scan has
    # started since; scans_since counts these scans, and is None without
    # such a warning.  A run which warns but fails to start Tor thus passes
    # nothing on to the next one.
    method = scans_since = None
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
                            "debug": False, "last": (when, lineno, 0),
                            "method": method, "kinds": Counter(),
                            "replies": Counter(), "main_replies": Counter()}
                    scans.append(scan)
                    if scans_since is not None:
                        scans_since += 1
                elif name == "run":
                    method = scans_since = None
                elif name == "not_forked":
                    method, scans_since = hit.group(1), 0
                elif name == "tor_start":
                    if scans_since != 0:
                        method = None
                    scans_since = None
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
                elif name == "ignored_event":
                    scan["kinds"][" ".join(hit.groups())] += 1
                elif name == "not_created":
                    scan["replies"][reply(hit.group(1))] += 1
                elif name == "creation_failed":
                    scan["main_replies"][reply(hit.group(1))] += 1
                else:
                    scan["counts"][name] = scan["counts"].get(name, 0) + 1
                    if name == "started":
                        scan["starts"].append(when)
                    if name == "not_started" and scan["starts"]:
                        # The event thread logs it right after the line of
                        # that circuit, and only it logs these lines.
                        scan["starts"].pop()
                    if name == "teardown" and scan["end"] is None:
                        scan["end"] = (when, lineno, running(scan))
            if message and scan is not None:
                # After a report, its module process no longer counts.
                scan["messages"].append((when, lineno, running(scan)))
    return scans


def running(scan):
    """Module processes which were started and have not reported back."""
    c = scan["counts"]
    return c.get("started", 0) - c.get("not_started", 0) - c.get("report", 0)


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


def by_kind(counter):
    """"kind: n; kind: n", most frequent first, or "-"."""
    return "; ".join("%s: %d" % (kind, n) for kind, n in
                     sorted(counter.items(), key=lambda kn: (-kn[1], kn[0]))
                     ) or "-"


def row(path, scan):
    c = scan["counts"]
    debug = scan["debug"]

    def count(name):
        return str(c.get(name, 0)) if debug else "n/a"

    def total(name):
        return str(c.get(name, 0))

    started = c.get("started", 0) - c.get("not_started", 0)
    failed = str(scan["summary"][0]) if scan["summary"] else "?"
    lost = str(started - c.get("report", 0)) if debug else "n/a"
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
    if debug:
        ignored_events = str(sum(scan["kinds"].values()))
        ignored_by_kind = by_kind(scan["kinds"])
    else:
        ignored_events = ignored_by_kind = "n/a"
    # Our main logs each refused request at info level, with the first hop,
    # instead of upstream's line at debug level.
    replies = scan["main_replies"] or scan["replies"]
    if debug or c.get("main_failed"):
        not_created = str(sum(replies.values()))
        not_created_by_reply = by_kind(replies)
    else:
        not_created = not_created_by_reply = "n/a"
    return " | ".join([
        path, scan["module"], str(scan["requested"] or "?"),
        str(started) if debug else "n/a", failed, count("report"), lost,
        count("alive"), count("ignored"), str(c.get("listener", 0)),
        "yes" if c.get("gave_up") else "no",
        "yes" if c.get("dead") else "no", with_probe, tail, longest,
        total("reader_died"), total("reader_gone"), total("reader_stuck"),
        total("killed"), total("start_failed"), total("load_failed"),
        scan["method"] or "no", ignored_events, ignored_by_kind,
        not_created, not_created_by_reply])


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
          "longest silences after the last request (s) | " + NEW_COLUMNS)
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
