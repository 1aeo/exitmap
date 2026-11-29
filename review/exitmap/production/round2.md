# exitmap measurements, round 2

Thank you for round 1. Some of its results need excerpts from the logs you
already have, and three experiments need to be run again in a different way,
because the first attempt could not show what it was meant to show.

Same rules as in round 1:

- Work in your measurement folder from round 1 (the one with the `wt-*`
  worktrees), in a new subfolder `round2/`. Do not change the cron
  deployment, its checkout, its venv or the deploy repository; use the
  deployment's venv python only to run exitmap, as in round 1. Do not run
  while the 12-hour validation job runs.
- Tor data directories whose parent has mode 700. Every exitmap run with
  `-v debug -o <log>`. For every run record the commit, the command, start,
  end, duration and exit status.
- Commit and push nothing. The code changes below (B1 and B2b) are local,
  uncommitted edits in worktrees of their own.
- Run one experiment at a time. Stop and report if less than 5 GB of disk is
  free.

## 0. The new scan_gaps.py

Fetch `review/exitmap/production/scan_gaps.py` from the branch
`claude/gallant-newton-bdte6o` of `1aeo/exitmap` on GitHub, as in round 1,
and check that its SHA-256 is
`d167b57fca8a389d9b3208d2b12573fcac1eb86f3916433618308712504a361a`.

New columns: `probes started`; `lost` = probes started - reports, i.e.
probes that never reported back; `alive at shutdown`, which replaces
"terminated at shutdown" (that column also counted processes that had
already reported); `ignored` (mr02's "Ignoring circuit ... which we did not
create"); `listener errors` (stem's "Event listener raised an uncaught
exception", e.g. the KeyError of upstream main). For a log written at info
level, the columns that need debug lines say n/a. `--context N` prints the
lines around the longest silence of each scan.

Run it on all debug logs of round 1 (the 16 of Task 1c, Task 3, Task 4
`r1-A`, the 6 of Task 5) and include the table.

## A. From the logs of round 1 (no new runs)

A1. What ends the long silences (for mr16). `scan_gaps.py --context 8` on
the same 24 logs. For each scan whose longest silence is 60 s or more,
include its context block and say in one sentence what ended the silence:
for example a probe that reported after one of its streams timed out, a
`TTL expired`, a retry of the module.

A2. Circuits Tor built on its own. From `task4-r1-A/exitmap.log`: every
line containing `CIRC 7 `, `Event listener raised` or `unrecognized
purpose`, the last three lines containing `failedCircs=`, and the first and
the last line of the log. From each of the 16 logs of Task 1c: every line
containing `unrecognized purpose`, `Ignoring circuit` or `Event listener
raised`, each with its time since the `Running module` line of that log.
stem logs an unrecognized purpose only once per process, so these lines
show the first conflux circuit of each run, not all of them. Also the `cfx_`
parameters of the `params` line of `cached-consensus` in one of the tor
data directories.

## B. New runs, in this order

### B1. Circuits Tor builds on its own: upstream main with and without conflux

For a possible new upstream issue.

- A = `d02f923` (worktree `wt-d02f923`).
- B = `d02f923` with one local edit, in a new worktree
  `wt-d02f923-noconflux`: in `src/exitmap.py`, in the `config` dict of
  `bootstrap_tor()`, add the line `"ConfluxEnabled": "0",` after
  `"PathsNeededToBuildCircuits": "0.95",`. Include `git diff`.
- Module `dnsresolution`, exits `task4-exits100.txt`, upstream's default
  build delay (no `-d`), each run under `timeout 1200`. Order A, B, A, B,
  A, B.
- For every run, your second controller from Task 3, connected as early as
  you can. It logs every `CIRC` event (arrival time, id, status, purpose,
  build flags, path, reason, remote reason), every `CONF_CHANGED` event and
  the bootstrap progress (`STATUS_CLIENT`). exitmap sets
  `__DisablePredictedCircuits` only once Tor has bootstrapped to 75 %, and
  `CONF_CHANGED` gives the time.
- Per run: exit status (124 = stopped by `timeout`), duration, the last
  `failedCircs=` line, the `scan_gaps.py` line, and a table of the circuits
  exitmap did not create: every circuit with a purpose other than GENERAL,
  with any build flag, or with a path that is not 2 hops when BUILT (say how
  you decided). For each: id, purposes, build flags, statuses with their
  times since (a) the watcher connected, (b) the `CONF_CHANGED` of
  `__DisablePredictedCircuits` and (c) `Running module`; whether its exit is
  in `task4-exits100.txt`; and what exitmap did with it: counted in
  `failedCircs`/`builtCircs`, a `KeyError`, or a probe for it
  (`Read from queue: <id>` or `Closing finished circuit <id>`).

### B2. Probes lost at the end of a scan, without and with mr02, no build delay

- A = `15ce90a`, B = `6585d86`, as in Task 5, but with `-d 0 -n 0`, so that,
  as in production, all circuits are requested within seconds and probes are
  still running when the last circuits fail.
- B2a: module `dnsresolution`, `exits300.txt`, A, B, A, B, A, B, each under
  `timeout 1800`.
- B2b: the same with the module `dnshealth` and its environment variables
  from round 1. It is not in these two commits: copy
  `src/modules/dnshealth.py` from `wt-ffdda25` into both worktrees (a local,
  uncommitted copy), and first check with a run on 20 exits that it works
  there. If it does not, skip B2b and say why.
- Per run: the `scan_gaps.py` line and the duration. The column that matters
  is `lost`.

### B3. `rtt` without and with mr17, with a destination that answers over Tor

- Destination: `rtt` needs an IP address that accepts TCP connections from
  Tor exits on port 53, 22, 443 or 80. Prefer a host you run. Check first,
  through the system tor, that a connection to each port you will use
  succeeds within a few seconds. If you have no such host, use `1.1.1.1`,
  which answered on port 80 over Tor in round 1.
- A = `a212bd7` (upstream main with the 16 patches of the series), B =
  `c399526` (A plus mr17). Both are in the history of `origin/main`. Not
  `d02f923`: it hangs on the circuits Tor builds on its own (round 1).
- Module `rtt` with the destination in `rtt-destinations.txt` in the working
  directory of the run, exits `task4-exits100.txt`, `-d 2`, A, B, A, B, A,
  B, each under `timeout 1800`.
- Per run: exit status, duration, number of CSVs, how many CSVs have 0, 1,
  ..., 10 rows, the number of `TTL expired` and of `Unknown stream "None"`
  lines, and the `scan_gaps.py` line.

## What to send back

One markdown report with the sections 0, A1, A2, B1, B2 and B3: the tables
and excerpts asked for, every line cut to 300 characters, at most about 2,500
lines in all. Also: the source of your second-controller script as used in
B1, the versions (Tor, Python, stem), the paths of all new logs, and anything
unexpected.
