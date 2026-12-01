# exitmap measurements, round 5

Thank you for round 4. This round reports the deployment's further cron
runs with `e842f99` and repeats round 4's comparisons, to get larger
numbers. Same rules as round 4, with a new subfolder `round5/`; nothing
changes on the deployment.

## A. The deployment (no new runs)

For every cron run with `e842f99` after the first one, including those that
finish while you work on B to D: the table of round 4's part A (T, S, F, U,
W, T - S - W, results), the run's duration and exit code, and every line
with `No message from a module process`.

## B. Round 4's part C as A and B

Round 1's Task 1c three times with exitmap from `wt-ffdda25` (A) and three
times from `wt-e842f99` (B), alternately (A, B, A, B, A, B), otherwise as
round 4's part C; logs in `round5/c-r1-A` to `round5/c-r6-B`. Per run: the
`scan_gaps.py` table, the table of part A, the number of lines with
`Circuit failed because: MEASUREMENT_EXPIRED`, for B the lines with
`Ignoring` and `event of circuit` counted by status, purpose and build
flags, and every line with `No message from a module process` with its
`scan_gaps.py --context 8` block.

## C. Ten more pairs of round 4's part B

As round 4's part B (A = `d02f923`, B = `697c1e9`, `dnsresolution`,
`task4-exits100.txt`, the default build delay, your second controller), ten
more pairs, alternately; logs in `round5/b-r1-A` to `round5/b-r20-B`. Per
run only: exit status, duration, the `scan_gaps.py` line, the last
`failedCircs=` line, the ids of exitmap's own circuits without a `BUILT` or
`FAILED` event before the summary line, the number of stem's
`Event listener raised an uncaught exception` lines and of
`MEASUREMENT_EXPIRED` lines, and for B the counts of the `Ignoring` lines.

## D. Ten pairs for mr02, with mr19 in both

As round 2's B2b (`dnshealth` with the copy of `src/modules/dnshealth.py`
and the environment as then, `exits300.txt`, `-d 0 -n 0`), with
A = `d76805f` (the series up to mr16, with mr19, without mr02:
`git -C wt-d02f923 worktree add ../wt-d76805f d76805f`; its subject is
`Stop waiting for module processes which never report back`) and
B = `ee62df0` (the same plus mr02, `wt-ee62df0`), alternately; logs in
`round5/d-r1-A` to `round5/d-r20-B`. Per run: the `scan_gaps.py` line; its
column `lost` is the point.

## Order

A first, then B, C and D, one scan at a time and never during a cron run.
B and C matter most. If time runs short, stop after a complete pair and
report what you have.

## What to send back

One markdown report with the sections A to D, tables only except where
asked for more, at most about 1,500 lines.
