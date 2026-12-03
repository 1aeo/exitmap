#!/usr/bin/env python3
"""
Signal runner: send a signal to exitmap during a scan against the
fake tor, and report what is left afterwards.

usage: sig_run.py --exitmap DIR --signal INT|TERM|TSTP --target group|main
                  --at SECONDS [--cont-after SECONDS] [--idle-timeout N]
                  [--roles stuck] [--sleep S] [--wait S] --keep DIR
                  [--stem DIR] [--scenario JSON] [--module NAME]
                  [--delay S] [--exits e5|e10] [--dump-after S]

Runs 5 exits with the module boundmod (-d 0.3), sends the signal at --at
seconds (to the process group, as a terminal does for Ctrl-C/Ctrl-Z, or to
the main process only, as `kill PID` does), and for TSTP sends SIGCONT
--cont-after seconds later.  Then waits up to --wait seconds for exitmap to
end and reports: exit status, time, processes of the group still alive
(module processes, the fake tor), whether tor's data directory is gone,
teardown() and stats lines, and the last traceback line.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time

# Import run.py (and the fake modules) from this script's directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--exitmap", required=True)
p.add_argument("--signal", required=True, choices=["INT", "TERM", "TSTP"])
p.add_argument("--target", default="group", choices=["group", "main"])
p.add_argument("--at", type=float, default=2.0)
p.add_argument("--cont-after", type=float, default=7.0)
p.add_argument("--idle-timeout", type=int)
p.add_argument("--roles", default="")
p.add_argument("--sleep", default="4")
p.add_argument("--wait", type=float, default=30)
p.add_argument("--keep", required=True)
p.add_argument("--scenario", default="{}")
p.add_argument("--module", default="boundmod")
p.add_argument("--delay", default="0.3")
p.add_argument("--stem", default=None)
# 10 exits instead of 5; a thread dump some time after the signal while
# exitmap still runs.
p.add_argument("--exits", default="e5", choices=["e5", "e10"])
p.add_argument("--dump-after", type=float, default=None)
a = p.parse_args()

work = os.path.realpath(a.keep)
os.makedirs(work, mode=0o700)
os.chmod(work, 0o700)
env = run.environment(a.stem)
# Say which interpreter and which stem run exitmap.
print("python %s, stem %s in %s" % run.check_interpreter(sys.executable, a.stem, env))
script = run.copy_exitmap(os.path.abspath(a.exitmap), work)
if a.idle_timeout:
    print("limit set:", run.set_idle_timeout(script, a.idle_timeout))
probed = os.path.join(work, "probed.txt")
open(probed, "w").close()
config = os.path.join(work, "exitmaprc")
with open(config, "w") as f:
    f.write("[Defaults]\n")
env.update({"FAKETOR_SCENARIO": a.scenario,
            "FAKETOR_LOG": os.path.join(work, "faketor.log"),
            "FAKEMOD_OUT": probed, "FAKEMOD_SLEEP": a.sleep})
if a.roles:
    env["BOUNDMOD_ROLES"] = a.roles
tordir = os.path.join(work, "tor")
cmd = [sys.executable, "-c", run.WRAPPER, script, "-f", config, "-t", tordir,
       "-v", "debug", "-o", os.path.join(work, "exitmap.log"),
       "-d", a.delay, "-E", {"e5": run.E5, "e10": run.E10}[a.exits], a.module]
out = open(os.path.join(work, "output.txt"), "w")
start = time.monotonic()
proc = subprocess.Popen(cmd, cwd=work, env=env, stdin=subprocess.DEVNULL,
                        stdout=out, stderr=out)
time.sleep(a.at)
sig = getattr(signal, "SIG" + a.signal)


def members(pgid):
    found = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % pid) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            if int(fields[2]) == pgid:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    c = f.read().replace(b"\0", b" ").decode(errors="replace")
                found.append((int(pid), fields[0], c[:80]))
        except (OSError, IndexError, ValueError):
            pass
    return found


before = members(proc.pid)
print("group before signal: %d processes" % len(before))
# Did exitmap end before the signal?  Then the signal reaches no one
# and the time below is not the time after the signal.
early = proc.poll()
if early is not None:
    print("exitmap ended BEFORE the signal, with status %s" % early)
signal_at = time.monotonic() - start
try:
    if a.target == "group":
        os.killpg(proc.pid, sig)
    else:
        os.kill(proc.pid, sig)
except ProcessLookupError:
    print("no process to signal")
if a.signal == "TSTP":
    time.sleep(a.cont_after)
    os.killpg(proc.pid, signal.SIGCONT)
status = None
if a.dump_after is not None:
    try:
        status = proc.wait(a.dump_after)
    except subprocess.TimeoutExpired:
        os.kill(proc.pid, signal.SIGUSR1)
        print("thread dump sent at signal + %.1fs" % a.dump_after)
try:
    status = proc.wait(a.wait) if status is None else status
except subprocess.TimeoutExpired:
    os.kill(proc.pid, signal.SIGUSR1)
    time.sleep(1)
secs = time.monotonic() - start
time.sleep(1.5)
left = members(proc.pid)
log = run.read(os.path.join(work, "exitmap.log"))
output = run.read(os.path.join(work, "output.txt"))
print("signal %s to %s at %.1fs: %s after %.1fs" % (
    a.signal, a.target, a.at,
    "exit %s" % status if status is not None else "HANG", secs))
print("signal sent at %.2fs; %s %.2fs after the signal" % (
    signal_at, "ended" if status is not None else "still running",
    secs - signal_at))
print("probes=%d teardown=%d stats_line=%d gave_up=%d tor_dir_removed=%s" % (
    len(open(probed).read().splitlines()),
    len(run.read(probed + ".teardown").splitlines()),
    log.count("Ran 1 module(s)"), len(run.GAVE_UP.findall(log)),
    not os.path.exists(tordir)))
print("did_not_terminate=%d killing=%d terminating=%d" % (
    log.count("Thread reading from IPC queue did not terminate."),
    log.count("Killing PID"), log.count("Terminating remaining PID")))
print("left in the group after exit (+1.5 s): %d" % len(left))
for pid, state, c in left:
    print("   pid %d state %s %s" % (pid, state, c))
print("last traceback:", run.last_exception(output))
print("KeyboardInterrupt tracebacks in output: %d" % output.count("KeyboardInterrupt"))
if status is None:
    for who, where in run.blocked_threads(output, script):
        print("   %-20s %s" % (who + ":", where))
run.kill_group(proc.pid)
