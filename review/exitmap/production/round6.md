# exitmap measurements, round 6

Thank you for round 5. Section 1 changes the deployment's wrapper, which the
user approved on 2026-12-02: one time limit around each exitmap run in place
of the no-output watchdog, exitmap's exit status read, a Tor data directory
of its own for each instance, and, if the wrapper no longer retries a failed
Tor start, a bootstrap timeout of 300 s. It is the only change to the
deployment in this round. Parts A to D are round 6 itself and change nothing
on the deployment (B to D run in worktrees): open points from round 5 and
the deployment's logs (A), our proposed code P against upstream `main` on
the Tor network (B), deliberate faults (C), and Python 3.14 and 3.15 (D).
The deployment keeps `e842f99`; P's code comes to the deployment only after
round 6 has passed, in a later brief, with a cron run as its check.

P is upstream `main` (`6e6e3e24`) with twelve commits of ours: !62, !63,
mr19, mr15, mr02, mr16 with mr18's guard and a limit of 600 s instead of
300 s, a changed mr04, and five new commits. With P, exitmap waits for every
circuit it requested and every module process it started, gives up after
600 s without a message from them (one warning, exit 0), and exits with 1
when Tor cannot start or dies, after SIGINT, or when a part of exitmap
fails. The last of the five new commits was added to P on 2026-12-02,
after the first version of this brief. It adds the option
`--idle-timeout N`, which sets that limit to N seconds (a whole number
above 0, 600 by default) and changes nothing unless it is set. Only one run
of part C sets it; section 1 is unchanged.

Rules as before:

- Work in your measurement folder, in a new subfolder `round6/`, and leave
  the logs of rounds 1 to 5 as they are.
- Use separate worktrees and Tor data directories (each run its own `-t`,
  under a parent with mode 700), and run the scans one at a time, never
  while a cron run of the deployment runs. Stop and report if less than
  5 GB of disk is free.
- Apart from section 1, change nothing of the deployment: not its checkout,
  its venv, the wrapper, the environment or the cron jobs. Use the
  deployment's venv python (`<python>` below) only to run exitmap, as
  before, and install nothing into it.
- Send signals only to the processes of your own runs, never to a process
  of the deployment.
- Commit and push nothing, and send nothing to GitLab.

## 0. The code

Needed for parts B to D, not for section 1.

From your measurement folder, in the repository of your `wt-*` worktrees:
`git -C wt-d02f923 fetch origin phase1-upstream`. Check that
`git -C wt-d02f923 rev-parse FETCH_HEAD` prints
`3536731e81f90776435c9521067910a532dac88c`; if it does not, stop and
report. The branch was rebuilt on upstream's current `main`, and both
commits below are in its history.

- `6e6e3e24`: upstream `main`, which is `d02f923` plus !61 (merged on
  2026-12-01; it changes only the exit status and the tracebacks after
  errors): `git -C wt-d02f923 worktree add ../wt-6e6e3e24 6e6e3e24`. Check
  that `git -C wt-6e6e3e24 rev-parse HEAD^{tree}` prints
  `c2e02865815ff4266137be00c9186b99af732cf6`.
- `bf9077f`: P,
  `git -C wt-d02f923 worktree add ../wt-bf9077f bf9077f`. Check that
  `git -C wt-bf9077f log -1 --format=%s` prints
  `Let the user set the time after which wait() gives up` and that
  `git -C wt-d02f923 rev-parse bf9077f^{tree}` prints
  `aa3de9aa39457643be985ad470b0872ddf25d479`.

Run P's unit tests once: `<python> -m pytest -q -o addopts= test` in
`wt-bf9077f` (63 tests; `-o addopts=` drops the coverage options, which
need pytest-cov). If pytest is not in the deployment's venv, do not install
it there: use a venv of your own in your measurement folder with the same
Python version and `stem==1.8.2 pysocks dnspython pytest` (as in D), or skip
the tests and say so.

P and `6e6e3e24` use upstream's Tor options (`CircuitBuildTimeout` 40 s, a
bootstrap timeout of 300 s) and read none of the fork's environment
variables (`TOR_BOOTSTRAP_TIMEOUT` and the others).

Fetch `review/exitmap/production/scan_gaps.py` from the branch
`claude/gallant-newton-bdte6o` of `1aeo/exitmap` on GitHub, as before, and
check that its SHA-256 is
`f639fb67b6231e93415e38ee79a1f75f88ddf9acf330b86207be3c9474e8cadf`. Its
usage is unchanged:

```
usage: scan_gaps.py [--context N] [--width W] exitmap.log [exitmap.log ...]
```

Its column `gave up` now also matches P's warning (`No message on the IPC
queue for N seconds`), and new columns follow: counts of the lines of P's
own errors and warnings (`reader died`, `reader gone`,
`reader did not terminate`, `killed`, `could not start`, `failed to load`),
the start method named in P's warning that module processes are not forked
(`not forked`, or `no`), mr19's `Ignoring ... event of circuit` lines
(`ignored events`, and by status, purpose and build flags in
`ignored events by status, purpose, build flags`), and the circuit requests
which Tor refused or did not answer (`not created`, and by Tor's reply in
`not created by reply`).

For part C's second group: stem `maint` with stem!11, in a checkout of its
own which only those runs use, through `PYTHONPATH`:

```
git clone https://gitlab.torproject.org/tpo/network-health/stem.git round6/stem-fix
git -C round6/stem-fix fetch https://gitlab.torproject.org/1aeo/stem.git fix/reader-thread-deadlock
git -C round6/stem-fix checkout --detach afb81f63f6
```

Check that `git -C round6/stem-fix rev-parse HEAD HEAD^` prints
`afb81f63f6f0593e28e028d35f986b0844f7a937` and
`0782931d7234d06144fe5d8b37c0fc600dd5d4d4` (stem!11's commit and `maint`
under it), and that

```
PYTHONPATH=$PWD/round6/stem-fix <python> -c 'import stem; print(stem.__version__, stem.__file__)'
```

prints `1.8.3` and a path in `round6/stem-fix` (`maint` calls itself 1.8.3;
the deployment's released stem prints 1.8.2).

Report: what `rev-parse FETCH_HEAD` printed, the outputs of the tree and
subject checks, the summary line of the unit tests (or why you skipped
them), the SHA-256 of `scan_gaps.py`, and the output of the stem checks.

## 1. Change the wrapper (do this first)

The user approved this on 2026-12-02. Points 3 to 6 are the change; the
deployment's exitmap checkout (`e842f99`), the released stem,
`CircuitBuildTimeout` 20 s, the environment (except, if needed, point 6)
and the cron jobs stay as they are.

1. Before you start, check that no exitmap or Tor process of the deployment
   is running and that no cron run is due before you will have made and
   tested the change. Copy the wrapper and every other file you will
   change into your measurement folder, e.g. into `round6/s1-before/` with
   `cp -p`, and note each file's original path, to restore them if needed.
   If the wrapper is in a repository which the deployment updates by
   itself, e.g. with a pull before each run, stop and report instead: a
   local change would be lost or would block the update.

2. Try the time limit by hand first, outside cron time, with your worktree
   of `e842f99` and a `-t` of its own:

   ```
   mkdir -p round6/s1-limit
   timeout -s INT -k 2m 120 <python> wt-e842f99/bin/exitmap -v debug \
       -o round6/s1-limit/exitmap.log -t <dir> -E task4-exits100.txt \
       dnsresolution > round6/s1-limit/stdout.txt 2>&1; echo $?
   ```

   With the default build delay the circuit requests take about 5 minutes,
   so the SIGINT comes during them. 124 means that exitmap ended after the
   SIGINT, 137 that it was killed 2 minutes later. If exitmap ends with 1
   before the limit because Tor did not start (`e842f99` waits 90 s for
   it), run it again. If exitmap still runs 60 s after the SIGINT, take a
   thread dump before the SIGKILL comes, if you can (see "For every run of
   B to D").

3. One time limit in place of the watchdog. Remove the watchdog which stops
   a scan after 360 s without output (`SCAN_STALL_TIMEOUT`; or, if removing
   it is awkward, set it above the limit below, so that it never acts
   first), and start each exitmap run under

   ```
   timeout -s INT -k 2m <limit> <python> bin/exitmap ...
   ```

   When `<limit>` is reached, `timeout` itself sends SIGINT, the signal of
   Ctrl-C, to exitmap, its Tor and its module processes, so nobody has to
   be there, and SIGKILL if exitmap still runs 2 minutes later. Unlike the
   watchdog's SIGTERM, SIGINT lets exitmap clean up: the module's
   `teardown()`, in which dnshealth writes its statistics, and the removal
   of the `-t` directory. With P, after round 6, a stuck scan is silent for
   up to 600 s before exitmap gives up on it by itself, longer than the
   watchdog waits, and one SIGINT is enough for exitmap to exit with 1.
   With `e842f99`, if one of exitmap's event callbacks is waiting for a
   reply from Tor when the SIGINT stops Tor, exitmap can hang in its
   shutdown, inside stem. The SIGKILL 2 minutes later ends such a run, but
   without `teardown()` and without removing the `-t` directory.

   If the wrapper stops a run itself (its bootstrap wait of point 6, or a
   watchdog you keep above the limit), it must now signal `timeout`, with
   SIGTERM or SIGINT, which `timeout` passes on to exitmap and its process
   group, or signal that process group. A SIGKILL to the PID of `timeout`
   alone would leave exitmap, its Tor and its module processes running.

   Choose `<limit>` from the deployment's logs:
   - comfortably above the longest healthy exitmap run in them, e.g. twice
     as long;
   - never below what a run may need before exitmap's own limit can act,
     plus that limit and a margin: Tor's start, the circuit requests, up to
     about 8 minutes for Tor to build or fail the last circuits, then 600 s
     with P (300 s with `e842f99`), so at least about 30 minutes;
   - short enough that a cron run still ends before the next one is due
     even if the limit stops one run in every wave, and in every retry of a
     wave if the wrapper retries waves (the waves run one after another).

   If no limit meets the last two, report before you change anything. If a
   total limit cannot be used with the wrapper, raise the watchdog above
   15 minutes instead, and say why.

4. Read exitmap's exit status, as `timeout` passes it on:
   - 0: the run completed; use its results. A give-up warning
     (`No message from a module process for 300 seconds` with `e842f99`,
     `No message on the IPC queue for 600 seconds` with P) says how many
     circuits and module processes it stopped waiting for; write it into
     the wrapper's log.
   - 1: the run failed (Tor did not start or died, an exception, SIGINT;
     with P also a failed part of exitmap). Keep its log, leave its results
     out of what the wrapper aggregates and publishes, and rerun it only if
     the wrapper already reruns failed runs.
   - 124 or 137: the limit was reached (124: exitmap ended after the
     SIGINT; 137: it was killed 2 minutes later, which a wrapper in Python
     sees as -9). Treat it as 1, and keep its log. After 137 nothing was
     cleaned up: remove the run's `-t` directory, or let the next run of
     that instance reuse it.
   - anything else (2 for an invalid option; 128 + n, or -n in a wrapper
     in Python, after signal n): treat it as 1.

   Write the status of every exitmap run into the wrapper's log. If
   exitmap's output goes through a pipe, take its status from `PIPESTATUS`,
   not from `$?`.

5. Give each exitmap instance a Tor data directory of its own (`-t`), if
   the instances share one now: `bin/exitmap` removes its `-t` directory
   when it ends. Keep the parent owned by the deployment's user with mode
   700: exitmap refuses a parent with another owner or mode unless it has
   the sticky bit, as `/tmp` has (the outage of 2026-11-28 was a parent
   with mode 775).

6. Bootstrap. Find the wrapper's bootstrap wait (how long it waits for Tor
   before it gives up on an attempt), its attempts per instance and tries
   per wave, and whether it retries a failed Tor start; in round 1 it
   waited about 100 s per attempt, with three attempts per instance and two
   tries per wave. If it still retries a failed start, keep exitmap's 90 s
   (`TOR_BOOTSTRAP_TIMEOUT`). If it does not, raise `TOR_BOOTSTRAP_TIMEOUT`
   to 300 s and the wrapper's wait to at least that, better a little more
   (e.g. 330 s), so that exitmap's own timeout ends a failed start, with
   its error message and exit 1. Change `TOR_BOOTSTRAP_TIMEOUT` where the
   wrapper or its configuration sets it; if it is set only in the crontab,
   leave the crontab as it is, set it in the wrapper instead, and say so.
   The limit of point 3 counts from exitmap's start, so it includes Tor's
   start.

7. Check the changed wrapper with one short manual run outside cron time
   if it can make one on a few exits without publishing results; otherwise
   watch the next cron run. If that run, or a later cron run while you
   work on this round, fails in a way the earlier ones did not, restore the
   copies, check with `diff` that the files are as before, and report.

Report:

- the change: `diff -u` of each changed file against its copy, with
  private paths, host and user names replaced by placeholders such as
  `<deploy-dir>`;
- `<limit>` and how you chose it: the longest healthy exitmap run you
  found, among how many runs and over which period;
- whether a cron run can start while the previous one still runs, and how
  the wrapper stops a run itself, if it does;
- how each exit status is handled now;
- the `-t` directories before and after;
- the bootstrap wait, attempts and retries as you found them, and what you
  changed;
- point 2: the exit status, the seconds from the SIGINT to exitmap's end,
  whether `Removing tmp files...` was printed and the `-t` directory is
  gone, the last 20 lines of the log, and the thread dump if you took one;
- the first cron run under the changed wrapper: its duration, the exit
  status of each exitmap run, any 124 or 137, any give-up warning, and the
  table of round 4's part A (T, S, F, U, W, T - S - W, results).

## A. Open points (no new runs)

From round 5's scripts and logs, and in 6 from the deployment's logs:

1. Whether your second controller ran in part C (`round5/b-r1-A` to
   `round5/b-r20-B`), and where its output is.
2. Part B's environment (`round5/c-r1-A` to `round5/c-r6-B`): every
   variable which your scripts set for exitmap and its module, with its
   value (a private value, such as a domain or an address, replaced by a
   placeholder), and whether the runs used reliable first hops (`-r` or
   `RELIABLE_FIRST_HOP`): per log, the line
   `Using N reliable guards for first hop.`, or that it is missing.
3. Whether the wave script or the wrapper retried a Tor start in round 5's
   parts A and B: which runs or sub-scans, and how often.
4. The wrapper's current bootstrap wait and retries: section 1, point 6.
5. `round5/b-r5-A`: where it spent the time before its last circuit
   request, compared with the other runs of part C (Tor's start, the
   requests, gaps between them), with the lines around its longest gap.
6. The duration of every cron run with `ffdda25` and with `e842f99` that
   the deployment's logs still hold, in order, with its commit: does mr19
   lengthen the deployment's runs?

## For every run of B to D

As before, the commit, the command, start, end, duration and exit status,
and also:

- Python (`python -VV`) and stem, version and path
  (`python -c 'import stem; print(stem.__version__, stem.__file__)'` with
  the run's `PYTHONPATH`); Tor's version once (`tor --version`);
- the environment: `PYTHONPATH` and every other variable your runner sets
  for exitmap (P and `6e6e3e24` read none of their own);
- Tor's bootstrap time, from `Attempting to invoke Tor process` to
  `Successfully started Tor process` in the log;
- for a run whose Tor did not start: its exit status (expected 1), and
  whether you ran it again (as `<label>-retry`).

Report tails and silences (`scan_gaps.py`'s columns), but do not judge a run
by them: P waits for its last circuits and module processes, and a long
silence is no failure under its default limit of 600 s.

Before any signal to an exitmap which should have ended but has not,
`timeout`'s included, take a thread dump, e.g. `py-spy dump --pid <pid>`,
and keep it with the run's log; under `timeout`, let your runner take it
about 60 s before the limit if exitmap still runs. py-spy can be installed
in a venv in your measurement folder (`pip install --no-cache-dir py-spy`);
attaching may need sudo: use it, if at all, only for `py-spy dump` of your
own runs' processes. If you cannot take a dump, say why.

## B. P on the Tor network, healthy

For all of B: `-v debug -o <log>`, a `-t` of its own for each run, random
first hops (exitmap's default), `<python>` with the released stem, and no
`--idle-timeout` (P's default limit of 600 s).

### B.a P against upstream `main`, at upstream's default build delay

A = `6e6e3e24` (`wt-6e6e3e24`), B = P (`wt-bf9077f`): module
`dnsresolution`, exits `task4-exits100.txt`, no `-d`, each run under
`timeout -k 15 1200` (upstream's `main` can hang). Order A, B, A, B, A, B;
logs in `round6/ba-r1-A` to `round6/ba-r6-B`. Upstream's `main` stops
waiting for one running module process per failed circuit; P waits for all
of them.

Per run:

- the `scan_gaps.py` line, with all its columns, and the last
  `failedCircs=` line;
- whether exitmap gave up (`No message on the IPC queue`; A has no such
  limit), and every ERROR or CRITICAL line from `exitmap.py` or
  `eventhandler.py` (the module's own lines, e.g. `could not resolve`, are
  results of exit relays and do not count);
- the numbers of stem's `Event listener raised an uncaught exception` lines
  and of `Circuit failed because: MEASUREMENT_EXPIRED` lines;
- for B: `scan_gaps.py`'s counts of the `Ignoring ... event of circuit`
  lines by status, purpose and build flags, and of the circuit requests
  Tor refused (`not created`) by reply, in full.

A run of P passes if it exits with 0, loses no module process (`lost` is
0), does not give up, logs no ERROR or CRITICAL line from `exitmap.py` or
`eventhandler.py`, and ends with every circuit built or failed: on its last
`failedCircs=` line, `failedCircs + builtCircs` is at least `totalCircs` and
`finishedStreams` equals `builtCircs`. If that sum exceeds `totalCircs`, say
by how much, with the requests Tor refused. Say for each run of P whether it
passed, and if not, why.

### B.b P without a build delay

P only, `-d 0`, each run under `timeout -k 15 1800`: three scans of
`dnsresolution` with `exits300.txt` (`round6/bb-dns-r1` to `-r3`) and three
of `rtt` with `task4-exits100.txt` (`round6/bb-rtt-r1` to `-r3`). For `rtt`,
`rtt-destinations.txt` with the destination of round 2's B3 in the run's
working directory (check first, as then, that it still accepts connections
over Tor), and `-a <dir>` for its CSVs.

Per run: as in B.a, and the longest silence and the longest silence while a
probe ran. For `rtt` also, as in round 2's B3: the number of CSVs, how many
have 0, 1, ..., 10 rows, and the numbers of `TTL expired` and
`Unknown stream "None"` lines. P does not contain the fix for #46 (mr17),
so most `rtt` probes are expected to get only one of their ten
measurements, as in round 2's runs without it; that is no failure of P.
Pass: as in B.a.

Optionally, in B.a and B.b, your second controller of rounds 2 and 4,
connected as early as you can. Then also: every circuit of exitmap's which
took more than 250 s from `LAUNCHED` to `BUILT` or `FAILED`, with its reason
and remote reason, and every circuit of exitmap's without a `BUILT` or
`FAILED` event before the summary line (with P none is expected).

## C. Faults

P only, at debug level, exits `task4-exits100.txt`: the six faults below,
ten runs in all (fault 4 has five), first with the released stem
(`<python>`, as in B; logs in `round6/c1-r1` to `round6/c1-r10`, in the
order of the faults), then all ten once more with stem `maint` and stem!11
(`PYTHONPATH=$PWD/round6/stem-fix`, section 0; logs in `round6/c2-r1` to
`round6/c2-r10`). Every run uses P's default limit (no `--idle-timeout`)
except `c2-r9`, fault 5 with stem!11, which uses `--idle-timeout 60`.

Set-up:

- A worktree of P for these runs,
  `git -C wt-d02f923 worktree add ../wt-bf9077f-c bf9077f`, with a
  local, uncommitted module `src/modules/dnsteardown.py`: `dnsresolution`
  with a `teardown()` which logs, so that the log shows whether
  `teardown()` ran (the in-tree DNS modules have none). exitmap then logs
  `Calling module's teardown() function.` and the module
  `dnsteardown: teardown() ran.`

  ```python
  """dnsresolution plus a teardown() that logs (round 6, part C)."""

  import logging

  from modules.dnsresolution import destinations, probe, setup  # noqa: F401

  log = logging.getLogger(__name__)


  def teardown():
      log.info("dnsteardown: teardown() ran.")
  ```

- Start each run as a process group of its own, so that a signal to the
  group reaches exitmap, its Tor and its module processes and nothing
  else, and with SIGINT not ignored: a command started with `&` from a
  non-interactive shell ignores SIGINT, and Python then raises no
  `KeyboardInterrupt`. In a bash runner, `set -m` does both; the group's id
  is then the PID of the job:

  ```
  set -m
  <python> wt-bf9077f-c/bin/exitmap -v debug -o <log> -t <dir> \
      -E task4-exits100.txt [-d 0] [--idle-timeout 60] dnsteardown \
      > <run dir>/stdout.txt 2>&1 &
  pgid=$!
  ```

  Check once that the bit 0x2 (SIGINT) is not set in `SigIgn` of
  `/proc/<pid>/status`, and in each run that `pgrep -a -g <pgid>` lists
  only exitmap, its Tor and its module processes. Do not run these under
  `timeout`: your runner sends the signals itself. With `set -m`, bash's
  `wait` returns as soon as the job is stopped, with status 147, and again
  at once while it stays stopped: in fault 6, use `wait -f <pgid>` (bash
  5.1 or later), which waits for exitmap's end, or call `wait` again after
  the SIGCONT, and record the status of the wait that returns at
  exitmap's end.
- Tor's PID is in the log line `Successfully started Tor process (PID=...)`;
  before each `kill -KILL <tor pid>`, check that `pgrep -g <pgid>` lists
  it. A module process is a child of exitmap other than Tor
  (`ps --ppid <pid> -o pid,comm`).
- If exitmap has not ended 60 s after it should have, take a thread dump,
  then send SIGINT to the group (`kill -INT -- -<pgid>`); if it still runs
  15 s later, take a second dump and send SIGKILL to the group.

The faults:

1. Tor killed during the circuit requests: no `-d`, so that the requests
   take about 5 minutes; `kill -KILL <tor pid>` at a random moment 30 to
   240 s after `Beginning to trigger`. Expected: exit 1 within seconds,
   `teardown()`, and the statistics line (`Ran 1 module(s) in ...`). With
   the released stem it may hang inside stem instead, if exitmap's main
   thread was itself in a request to Tor: then the dump, SIGINT 60 s after
   the kill, and exit 1 within a second of it.
2. Tor killed after the last request: no `-d`; `kill -KILL <tor pid>` 5 s
   after `Done triggering circuit creations`, while the scan still waits
   (if its statistics line came first, say so and run it again). Expected:
   exit 1 within about a second, `teardown()`, the statistics line.
3. Tor killed while module processes run: `-d 0`; `kill -KILL <tor pid>`
   about 10 s after `Done triggering circuit creations`, at a moment when
   at least one module process runs (say how many). Expected: exit 1
   within seconds, `teardown()`, the statistics line.
4. SIGINT to the process group, five runs: no `-d`;
   `kill -INT -- -<pgid>` at a random moment, in three runs 5 to 280 s
   after `Beginning to trigger` (requests), in two 5 to 60 s after
   `Done triggering circuit creations` (final wait). Expected: exit 1
   within a second, `teardown()`, the statistics line,
   `Removing tmp files...` on stdout, and the `-t` directory gone. A
   signal after the scan has ended but before
   `Calling module's teardown() function.` gives exit 1 without
   `teardown()` and statistics; say where each signal landed.
5. One module process stopped: `-d 0`, and in `c2-r9` also
   `--idle-timeout 60`, to shorten the wait; about 10 s after
   `Done triggering circuit creations`, `kill -STOP` one running module
   process (give its PID). Expected: about the limit after the last message
   on the IPC queue (600 s; 60 s in `c2-r9`), one warning
   `No message on the IPC queue for 600 seconds` (in `c2-r9`
   `No message on the IPC queue for 60 seconds`; in full in the report),
   then `Killing PID <that PID>, which did not terminate.`, `teardown()`,
   the statistics line, exit 0. At 600 s the warning normally ends with
   `0 circuit(s) and 1 module process(es).`; at 60 s its numbers can be
   higher, as so short a limit also gives up on circuits which Tor has not
   resolved and on other module processes which have not reported back by
   then; that is its price, not a failure. `c1-r9` keeps the default, so
   that a give-up after 600 s is seen on the Tor network. If the run has not
   ended 20 minutes after the SIGSTOP, treat it as a hang (above).
6. Two modules, the whole run stopped: `-d 0`, the modules
   `dnsteardown dnsresolution` in one run; 5 s after the first
   `Done triggering circuit creations`, `kill -STOP -- -<pgid>`, and 11
   minutes later `kill -CONT -- -<pgid>`. This stands for Ctrl-Z, whose
   SIGTSTP neither exitmap nor Tor handles, but which the kernel discards
   for an orphaned process group; check with
   `ps -o pid,stat,comm -p "$(pgrep -d, -g <pgid>)"` that every process is
   stopped (`T`). Expected: at most one give-up warning, nothing of the
   first module counted after its scan is over, a complete second module,
   and exit 0. The modules of a run share their counts, so this shows in
   the second module's `failedCircs=` lines. Apart from circuits of the
   second module already built or failed (normally none yet), its first
   line has `failedCircs + builtCircs` equal to the first module's
   circuits (the N of its `Beginning to trigger N circuit creation(s)`)
   and `finishedStreams` equal to `builtCircs`; on no line is
   `finishedStreams` above `builtCircs`; and its last line meets B.a's
   pass criterion, with `lost` 0 in the second module's `scan_gaps.py`
   row. If one of these does not hold, give the lines concerned and the
   requests Tor refused (`not created`). If the run has not ended
   20 minutes after the SIGCONT, treat it as a hang. This fault keeps the
   default limit in both groups, which the 11 minutes of the stop outlast.
   A short limit would blur these checks: the second module could then give
   up on its own slow circuits as well, and a stop shortened to match could
   let Tor report some of the first module's circuits only during the
   second module, which counts them.

Per run, one row of a table: the stem, the fault and its moment (seconds
after `Beginning to trigger`, and where the scan was: requests, final wait,
module processes running), the exit status, the seconds from the fault to
exitmap's end, whether `dnsteardown: teardown() ran.` and the statistics
line are in the log, `Removing tmp files...` on stdout, whether the `-t`
directory is gone and whether a process of the group was left 30 s after
exitmap's end, the give-up and `Killing PID` lines, every ERROR or CRITICAL
line from `exitmap.py` or `eventhandler.py`, and the `scan_gaps.py` line.
For fault 5 also the limit (`idle_timeout=` in the log line
`Command line arguments: ...`) and the seconds from the last message on
the IPC queue (the last `Read from queue:` or `Closing finished circuit`
line before the warning) to the warning. For fault 6 also the two
statistics lines, the last `failedCircs=` line of the first module, and the
first and the last of the second. Any thread dumps in full, after the
table.

## D. Python 3.14 and 3.15

1. Check whether the server has Python 3.14 and 3.15 (`python3.14 -VV`,
   `python3.15 -VV`). One it lacks may be installed for this part only,
   inside your measurement folder, never system-wide and never for the
   deployment, e.g. with uv, with uv's directories there too:

   ```
   export UV_PYTHON_INSTALL_DIR=$PWD/round6/py/python
   export UV_PYTHON_BIN_DIR=$PWD/round6/py/bin
   export UV_CACHE_DIR=$PWD/round6/py/cache
   uv python install --no-bin 3.14 3.15
   uv venv --python 3.14 round6/py/venv314
   uv pip install --python round6/py/venv314/bin/python stem==1.8.2 pysocks dnspython pytest
   ```

   (only the versions the server lacks), and the same for 3.15
   (`round6/py/venv315`). `--no-bin` needs uv 0.8 or later; an older uv
   rejects it and installs no executables elsewhere, so leave it out
   there. If uv is missing, install it with `pip install --no-cache-dir uv`
   into a venv under `round6/py`. Take the newest 3.15 release; if only
   pre-releases are available, the newest of them; say which.
2. With each venv's python: P's unit tests
   (`python -m pytest -q -o addopts= test` in `wt-bf9077f`, 63 tests),
   then one scan as in B.a with P (`dnsresolution`, `task4-exits100.txt`,
   no `-d`, no `--idle-timeout`, under `timeout -k 15 1200`); logs in
   `round6/d-py314` and `round6/d-py315`. Expected: exit 0, no line
   `Module processes are started with ...` (`not forked` is `no`; P
   requests the fork start method, which 3.14 and 3.15 no longer use by
   default on Linux), and B.a's pass criteria.
3. Afterwards remove what you installed (`round6/py`, and uv if you
   installed it), and check that nothing was installed outside your
   measurement folder. Report the versions, how you installed them, and
   that they are removed.

## Order

Section 1 first; if you were asked to do only section 1, send its report
and stop there. Then 0, A, B (B.a, then B.b), C (the released stem, then
stem!11) and D, one scan at a time and never during a cron run. If time runs
short, stop after a complete pair of B.a or a complete group (the three
scans of one module in B.b, the ten runs of C with one stem, the two scans
of D) and report what you have.

## What to send back

One markdown report with the sections 0, 1, A, B, C and D, tables except
where more is asked for, lines cut to 300 characters except where asked for
in full, at most about 1,500 lines. If you sent section 1's report before,
give in its place only the cron runs since then (duration, the exit status
of each exitmap run, any 124 or 137, any give-up warning) and any rollback.
Also the lines of your runner which send part C's signals.
