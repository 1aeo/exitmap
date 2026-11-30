# exitmap measurements, round 4

Thank you for round 3. Section 1 moves the deployment to `e842f99`, the
one change to the deployment in this round, which the user approved on
2026-11-30. Part A reads the deployment's logs again. Part B runs the fix
for Tor's own circuits and second reports (mr19) against upstream `main` on
the Tor network, as B1 of round 2 did. Part C repeats round 1's Task 1c
with our `main` at `e842f99`, which has mr19. Part D repeats round 2's B2a
with and without mr19.

Rules as before, plus three:

- Work in your measurement folder, in a new subfolder `round4/` (part B in
  `round4/b-r1-A` to `round4/b-r6-B`, part C in `round4/task1c/`, part D in
  `round4/d-r1-A` to `round4/d-r6-B`), and leave the logs of rounds 1 to 3
  as they are.
- Use separate worktrees and Tor data directories, and run the scans of
  B, C and D one at a time, never while a cron run of the deployment runs.
- Apart from section 1, change nothing of the deployment. Commit and push
  nothing.

## 0. The code

From your measurement folder, in the repository of your `wt-*` worktrees:
`git -C wt-d02f923 fetch origin claude/gallant-newton-bdte6o`. The commits
below are in its history.

- `d02f923`: upstream `main`, your worktree `wt-d02f923` from rounds 1
  and 2.
- `697c1e9`: `d02f923` plus mr19, which ignores the events of circuits
  whose purpose is not `GENERAL` or which have build flags:
  `git -C wt-d02f923 worktree add ../wt-697c1e9 697c1e9`. Check that
  `git -C wt-697c1e9 log -1 --format=%s` prints
  `Count only our own circuits, and each only once`.
- `e842f99`: our `main`, which is `ffdda25` plus mr19:
  `git -C wt-d02f923 worktree add ../wt-e842f99 e842f99`.
- `6585d86`: as in rounds 1 and 2 (your worktree of it).
- `ee62df0`: `6585d86` plus mr19 (the same patch on the rebuilt series):
  `git -C wt-d02f923 worktree add ../wt-ee62df0 ee62df0`. Check that
  `git -C wt-ee62df0 log -1 --format=%s` prints
  `Fix scan completion accounting in EventHandler`.

## 1. Move the deployment to `e842f99` (do this first)

`e842f99` is GitHub's `main` now: `ffdda25` plus one commit, mr19 (a filter
in `new_circuit()` and its tests), so the update is a fast-forward.

1. Check that no exitmap or Tor process of the deployment is running and
   that no cron run is due in the next few minutes.
2. Run the tests in `wt-e842f99` with the interpreter that the deployment
   uses (`python -m pytest -q`). If one fails, stop here and report.
3. In the deployment's exitmap checkout, check that `git status` is clean
   and that `HEAD` is `ffdda25`. Run `git fetch origin main`. If `origin/main`
   is not `e842f99`, stop and report; do not deploy another commit.
   Otherwise run `git merge --ff-only e842f99` and check that
   `git log -1 --format='%h %s'` prints
   `e842f99 Count only our own circuits, and each only once`.
4. Change nothing else: not the wrapper, its configuration, the environment
   or the cron jobs.
5. If the next cron run fails in a way the earlier ones did not, put the
   checkout back to `ffdda25` (`git reset --hard ffdda25`; the working tree
   is clean) and report.

Report the time of the update, the summary line of the tests, and, for
every cron run with `e842f99` that has finished when you write the report,
the table of part A.

## A. The deployment's sub-scans (no new runs)

For each of the 78 completed sub-scans of round 3, section 3 (Phase B,
Phase C and the cron runs 1 to 3), one row of a table with:

- T, S and F from the line `Scan stats: T total, S successful, F failed`
  that `dnshealth` logs at info level (or from that sub-scan's
  `scan_stats.json` if the line is missing; say which),
- U and W as in round 3 (`Skipped U unresolved ...`, `Wrote W circuit
  failures ...`; U is 0 without the `Skipped` line),
- T - S - W. With `ffdda25` this is a lower bound for the number of
  exitmap's circuits which were neither built nor failed with a known exit
  relay when the scan ended, because S also counts Tor's own circuits built
  through a scanned exit relay and the `BUILT` reports of circuits which
  Tor kept for measurement. With `e842f99` it is exact.
- the number of exit relays with a `dnshealth` result in that sub-scan, and
  from which file or line you took it.

Then:

- Say how you computed "probed" in round 3.
- Every line of these logs that contains `No message from a module process`
  (the time limit of `wait()` giving up), or say that there is none.

## B. mr19 against upstream `main` on the Tor network

As B1 of round 2, with A = `d02f923` (`wt-d02f923`) and B = `697c1e9`
(`wt-697c1e9`):

- Module `dnsresolution`, exits `task4-exits100.txt`, upstream's default
  build delay (no `-d`), `-v debug -o <log>`, each run under
  `timeout 1200`. Order A, B, A, B, A, B.
- For every run, your second controller from round 2, connected as early as
  you can, logging every `CIRC` event (arrival time, id, status, purpose,
  build flags, path, reason, remote reason).
- exitmap's own circuits are those whose first event in the watcher has
  `PURPOSE=GENERAL` and no `BUILD_FLAGS`. That event is normally `LAUNCHED`;
  a circuit for which Tor answered exitmap's `EXTENDCIRCUIT` with 551 gets
  only a `FAILED` event (list those separately). Every other circuit is
  Tor's own.

Per run:

- Exit status (124 = stopped by `timeout`), duration, the `scan_gaps.py`
  line, and the last `failedCircs=` line.
- Whether the scan ended while one of exitmap's own circuits was neither
  built nor failed: every such circuit which has no `BUILT` or `FAILED`
  event before exitmap's summary line (`Ran 1 module(s) in ...`), with its
  raw events. Such a circuit usually has no later event at all, because
  exitmap's Tor exits when exitmap ends.
- From the watcher: every circuit which Tor reported as `FAILED` and then
  again as `FAILED` or `BUILT` (raw lines), and the number of Tor's own
  circuits, by purpose and build flags.
- From the exitmap log: the number of lines with
  `Circuit failed because: MEASUREMENT_EXPIRED`, and the number with stem's
  `Event listener raised an uncaught exception`.
- For B also: every line with `Ignoring` and `event of circuit` (debug
  level), counted by status, purpose and build flags, with one example line
  of each kind in full.

If a B run hangs or ends while one of exitmap's own circuits is neither
built nor failed, also include its `scan_gaps.py --context 8` block and
every watcher line of the circuits involved.

## C. Round 1's Task 1c again, with mr19

Repeat round 1's Task 1c, the `-c 4` validation logged at debug level, with
its own Tor and data directories as then, not the deployment's, with
exitmap from `wt-e842f99` instead of `ffdda25`, and with its logs in
`round4/task1c/`. Then:

- `scan_gaps.py` on every exitmap log of the run: the whole table.
- Per sub-scan, the row of part A (T, S, F, U, W, T - S - W, results).
- In the exitmap logs, the number of lines with
  `Circuit failed because: MEASUREMENT_EXPIRED`, and the lines with
  `Ignoring` and `event of circuit`, counted by status, purpose and build
  flags.
- Every line with `No message from a module process`, and for each scan
  with one, its `scan_gaps.py --context 8` block.

## D. Round 2's B2a again, with and without mr19

As B2a of round 2, with A = `6585d86` as then and B = `ee62df0`
(`wt-ee62df0`): module `dnsresolution`, `exits300.txt`, `-d 0 -n 0`,
`-v debug -o <log>`, each run under `timeout 1800`. Order A, B, A, B, A, B.
Per run:

- The `scan_gaps.py` line and the duration.
- The number of lines with `Circuit failed because: MEASUREMENT_EXPIRED`,
  and for B the lines with `Ignoring` and `event of circuit`, counted as in
  part B.
- Every line with `No message from a module process`, with its
  `scan_gaps.py --context 8` block.
- For B, the `scan_gaps.py --context 8` block of its longest silence.

## What to send back

One markdown report with the sections 0, 1, A, B, C and D, lines cut to
300 characters except where asked for in full, at most about 2,000 lines.
