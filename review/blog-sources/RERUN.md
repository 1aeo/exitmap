# Rerun guide: exitmap, stem and the fake Tor

For an agent on a fresh Ubuntu 22.04/24.04 or macOS machine with read
access to github.com/1aeo/exitmap and to the Tor Project's public GitLab.

State: 2026-12-02 (UTC). Every commit is pinned. Paths such as
`rerun/results/...`, `runs/...` and `emulator-current/` are relative to the
bundle folder (`blog-sources/`, to be published as `review/blog-sources/` on
the branch `claude/gallant-newton-bdte6o` of 1aeo/exitmap, only with the
user's go). The commands call that folder `$BUNDLE` (section 2). It is not
in `f79dfaf`, the review-branch commit the published emulator comes from.

Fastest check, about 7 minutes once set up: the first five commands of
section 3.3. They show the main result: neither the exitmap merge requests
nor the stem fix alone end every scan in which Tor dies; together they do.

## 0. Read this first

- Nothing here needs the Tor network. A real tor runs offline
  (`DisableNetwork 1`), or a fake Tor replaces it.
- The emulator is not Tor. A result shows how exitmap and stem handle one
  scripted sequence of replies and events, not that Tor produces it
  (`review/exitmap/emulator/README.md`, "What the fake tor implements").
- Hold back, for now:
  - **Four further stem problems**, listed under "Known, and not covered by
    that fix" in stem#11, are being filed as separate stem issues. Until
    they are filed, write only what stem#11 and stem!11 say about them; use
    no draft, reproducer, scenario or run of them, and ask the user before
    anything more. Of `review/stem/`, use only what the bundle README
    allows ("Rules for the blog", which lists the held parts) and what
    section 5 names. Ask the user before you use anything else there.
  - **MR A** (count only our own circuits) is **not filed** yet. Its commit
    (`82de85c` on `phase1-upstream`) and its reproducer are public. Call it
    "prepared, not filed".
  - **Round 6**, a measurement round on the Tor network, is in progress
    and has no published results. Nothing below depends on it. Round 6 is
    left out unless its results are published in
    `review/exitmap/production/README.md` and the user agrees.
  - The **path-2 prototype** behind `runs/path2/` is not published; its runs
    cannot be repeated from public inputs.
- Each result below names its source: a file in `rerun/results/` or
  `runs/` with the output of a run, or a public file, commit or URL. The
  runs of sections 3 to 7: Ubuntu 24.04.5 LTS, 4 CPUs, load below 0.6,
  Python 3.13.18 and 3.14.6, tor 0.4.9.11, 2026-12-02 between 18:14 and
  18:56 UTC. Sections 3.8 to 3.10 were added by the bundle step on the same
  machine, 19:07 to 19:29 UTC; section 4.2 and the `faketor.log` check of
  3.8 (`runs/history/fires.txt`), 21:44 to 22:05 UTC; the `G_die_idle`
  repeats of 3.10 on 2026-12-03, 01:51 to 02:22 UTC.

## 1. The trees

| Name here | Commit | What it is | Where |
| --- | --- | --- | --- |
| before | `6e6e3e24` | upstream `main` after gk merged !61 on 2026-12-01 | GitLab tpo/network-health/exitmap |
| + !62 | `f817b30d` | merge of !62 "Terminate scan early when Tor controller disconnects" | GitLab |
| + !63 | `2ac29b2e` | merge of !63 "Bound queue-reader shutdown in EventHandler" | GitLab |
| today | `477f2da5` | `main` after gk merged !62 to !66 on 2026-12-02 | GitLab |
| older | `d02f923` | `main` before !61; the published emulator tables were measured on it | GitLab |
| phase1-upstream | `3536731` | 17 commits on `6e6e3e24`: copies of !62 to !66, MR A (`82de85c`), MR B to E, mr12, mr11 | GitHub 1aeo/exitmap |
| review branch | `f79dfaf` | `review/`: emulator, stem fix and reproducers, MR A's reproducer | GitHub, branch `claude/gallant-newton-bdte6o` |
| stem 1.8.2 | release | newest stem on PyPI; the tag 1.8.3 is not on PyPI | `pip install stem==1.8.2` |
| stem maint | `8d9a1241` | stem `maint` after gk merged stem!11 on 2026-12-02; it calls itself 1.8.3 | GitLab tpo/network-health/stem |

Sources and checks:

- Merges, times and merger: GitLab API `GET /projects/590/merge_requests/62`
  to `66` (merged 2026-12-02 12:51 to 13:40 UTC, `merged_by` gk) and
  `GET /projects/2128/merge_requests/11` (merged 12:10 UTC).
- `git cherry -v 477f2da5 3536731` marks four of the 17 commits as already
  upstream (the copies of !62 to !65). The copy of !66 differs in
  `test/test_exitmap.py` only.
- `git diff --stat 6e6e3e24 f817b30d`: !62 changes `src/eventhandler.py`,
  `src/exitmap.py` and tests. `git diff f817b30d 2ac29b2e`: !63 is 8 lines
  in `src/eventhandler.py` (the queue reader becomes a daemon thread, and
  `shutdown()` waits 5 s for it at most). `git diff --stat 2ac29b2e
  477f2da5`: !64 to !66 touch only `src/exitmap.py`, `src/relayselector.py`
  and tests.
- stem!11: `git -C stem diff 0782931d 8d9a1241 -- stem/control.py` (+18/-1;
  the reader thread waits for the event thread at most
  `EVENT_THREAD_JOIN_TIMEOUT = 1.0` seconds). `git -C stem diff afb81f63
  8d9a1241` is empty: `maint` has exactly the tree of the merged commit.
- PyPI: https://pypi.org/pypi/stem/json names 1.8.2 as the newest release
  and has no 1.8.3.

## 2. Set up

### Ubuntu 22.04 or 24.04

    sudo apt-get update
    sudo apt-get install -y git patch python3-venv tor
    apt-cache policy tor

- `python3-venv` is needed for `python3 -m venv`.
- `python3` is 3.10 on 22.04 and 3.12 on 24.04. Use 3.10 to 3.13 for the
  emulator. My results below are from 3.13; every row of the first table of
  "Expected results" in the published emulator README was also run once
  with 3.10, 3.11 and 3.12 (that README, "How to run it").
  For other versions, install uv
  (https://docs.astral.sh/uv/) and run `uv python install 3.10 3.11 3.12
  3.13 3.14`; it puts `python3.10` ... `python3.14` into `~/.local/bin`.
- tor: on 24.04 with `noble-updates`, apt installs 0.4.9.11
  (`0.4.9.11-0ubuntu0.24.04.1`; without updates 0.4.8.10). On 22.04, check
  `apt-cache policy tor`. Any recent tor runs the offline reproducers. The
  published stem numbers used 0.4.9.11.

### macOS

    xcode-select --install          # git, patch
    brew install tor python@3.13 coreutils   # coreutils gives gtimeout

Read section 7.1 before you run the emulator. macOS starts module
processes with spawn, and exitmap behaves differently there.

### Get the code (both)

    mkdir -p ~/rerun && cd ~/rerun
    git clone https://github.com/1aeo/exitmap.git exitmap
    git -C exitmap remote add upstream https://gitlab.torproject.org/tpo/network-health/exitmap.git
    git -C exitmap fetch upstream main
    for c in d02f923 6e6e3e24 f817b30d 2ac29b2e 477f2da5 3536731; do
        git -C exitmap worktree add --detach ../wt-$c $c
    done
    git -C exitmap worktree add --detach ../rb f79dfaf    # review/ as published on 2026-12-02
    git clone https://gitlab.torproject.org/tpo/network-health/stem.git stem
    git -C stem checkout --detach 8d9a1241
    git -C stem worktree add --detach ../stem-1.8.2 1.8.2

    python3 -m venv venv            # or python3.13 -m venv venv
    . venv/bin/activate             # the fake tor runs "python3" from PATH
    pip install stem==1.8.2 PySocks dnspython

    RB=~/rerun/rb/review
    EMU=$RB/exitmap/emulator/run.py

    # the bundle (the tip of the review branch; f79dfaf predates it):
    git -C exitmap fetch origin claude/gallant-newton-bdte6o
    git -C exitmap worktree add --detach ../bundle FETCH_HEAD
    BUNDLE=~/rerun/bundle/review/blog-sources

Every later command assumes these variables, the venv and `~/rerun` as the
working folder. Save them once, and run `. ~/rerun/env.sh` in every new
shell:

    cat > ~/rerun/env.sh <<'EOF'
    cd ~/rerun
    . venv/bin/activate
    RB=~/rerun/rb/review
    EMU=$RB/exitmap/emulator/run.py
    BUNDLE=~/rerun/bundle/review/blog-sources
    NEW=~/rerun/newer/run.py        # made in section 3.2
    EOF

Checks: `python -c "import stem; print(stem.__version__)"` prints 1.8.2;
`grep -n "^EVENT_THREAD_JOIN_TIMEOUT" stem/stem/control.py` prints
`301:EVENT_THREAD_JOIN_TIMEOUT = 1.0`.

## 3. The emulator

### 3.1 What it does

`faketor/tor` is a small Python program that exitmap starts in place of
Tor. `run.py` copies `bin/` and `src/` of a tree, adds fake modules, runs
`bin/exitmap` against one scripted scenario and reports whether exitmap
ended (`exit N after S`) or hung (`HANG (killed after S)`). After a hang it
prints where every thread was. Groups: `@death` (17 scenarios in which the
fake Tor exits or stops answering at a chosen moment), `@normal`, `@bound`
(the time limit of `wait()`). Details: `review/exitmap/emulator/README.md`.

### 3.2 Published or newer emulator

| | published (`review/exitmap/emulator/`) | newer (`emulator-current/`) |
| --- | --- | --- |
| `@death` | 17 | the same 17 |
| `@normal` | 14 | 14 + `X_gap_sockmod`, `X_one_exit_one_module`, `X_one_exit_slow` |
| `@bound` | 10 | 10 + 16 (group `@extra`; `@y` is 7 of these) |
| outside the groups | `B_stuck_300` | also `B_stuck_600`, `X_slow_last_400`, `X_slow_last_400_opt300`, `GK_steps` |
| `--idle-timeout N` | replaces only `IDLE_TIMEOUT = 300` | replaces `IDLE_TIMEOUT = <any n>` |
| give-up warning it counts | "No message from a module process ..." | also "No message on the IPC queue ..." |
| more options | none | `--exitmap-arg=ARG` (passed to exitmap), `--pythonpath DIR`, `--gk-sleep` |
| fake tor, fake modules | as described in its README | also scenario key `slow`; role `termproof` (ignores SIGTERM); 5 new modules |
| signal runner | none | `sig_run.py` (Linux only: it reads `/proc`), with `--stem`, `--exits`, `--dump-after` |

The newer copy leaves the 17 `@death` and the 14 published `@normal` scenarios
as they are, and the fake tor behaves the same for them (none of them uses
the new `slow` key). For those, the published emulator is enough. Use the
newer one for `@bound` on `phase1-upstream`: there the limit is 600 s and
the warning has new wording, which the published `run.py` neither patches
nor counts (its README says so, "How to run it").

Get the newer one (`data/` is not in the bundle; copy it from the
published folder, it is identical):

    cp -R $BUNDLE/emulator-current ~/rerun/newer
    cp -R $RB/exitmap/emulator/data ~/rerun/newer/data
    NEW=~/rerun/newer/run.py

`emulator-current/README.md` lists the differences and the sha256 sums of
`data/`. An earlier form of the same code is `rerun/emulator-newer.patch`
(sha256 `65dda08fa84c5788aa7a11973592f32d7150b24691092c9ab22fc2aef561055e`),
for the published folder (copy `review/exitmap/emulator` to `DIR/emulator`,
then `patch -p1 -d DIR < $BUNDLE/rerun/emulator-newer.patch`); it lacks `GK_steps`, `X_slow_last_400_opt300`,
`--gk-sleep` and `sig_run.py`'s options other than `--stem`. The results of
sections 3.6 and 3.7 were made with the patched copy; `runs/smoke/` repeats
two of them with `emulator-current/`, with the same results.

### 3.3 Run `@death` and `@normal`

    cd ~/rerun
    python3 $EMU --exitmap wt-6e6e3e24 --jobs 2 @death              # stem 1.8.2 from the venv
    python3 $EMU --exitmap wt-6e6e3e24 --jobs 2 --stem stem @death  # stem maint 8d9a1241
    python3 $EMU --exitmap wt-f817b30d --jobs 2 @death
    python3 $EMU --exitmap wt-477f2da5 @death
    python3 $EMU --exitmap wt-477f2da5 --jobs 2 --stem stem @death
    python3 $EMU --exitmap wt-3536731 --jobs 2 @death
    python3 $EMU --exitmap wt-3536731 --jobs 2 --stem stem @death
    python3 $EMU --exitmap wt-477f2da5 --jobs 2 @normal
    python3 $EMU --exitmap wt-3536731 --jobs 2 @normal
    # not run for this guide:
    python3 $EMU --exitmap wt-2ac29b2e --jobs 2 @death              # !63 alone on top of !62
    # run by the bundle step (section 3.8):
    python3 $EMU --exitmap wt-d02f923 --jobs 2 @death               # the published tables' upstream tree

- `--stem DIR` is the top of a stem checkout (it holds `stem/`). Without
  it, the venv's stem runs. The header says which one ran: `stem: 1.8.2 in
  .../site-packages/stem` or `stem: 1.8.3 in .../rerun/stem/stem`.
- `--keep DIR` (new or empty) keeps `exitmap.log`, `faketor.log` and
  `output.txt` for each scenario.
- Time: a hang costs its timeout (25 s for 16 of the 17, 40 s for
  `F_die_creating`). Mine: 158 s for 11 hangs with `--jobs 2`, 87 s for 6,
  80 s for 1 with `--jobs 1`, 15 to 43 s for runs with at most one hang;
  `@normal` 16 to 18 s with `--jobs 2`.
- Keep `--jobs` at 1 or 2. The scenarios depend on delays of 0.1 s and
  more; a busy machine can change a result (published README).
- Python 3.10 to 3.13 on Linux. On 3.14 or later, and on macOS with any
  version, read 7.1 first.

### 3.4 Expected results

`@death`, published emulator, Python 3.13.18, one run each:

| exitmap | stem 1.8.2 | stem maint `8d9a1241` |
| --- | --- | --- |
| `6e6e3e24` (before !62) | 11 hang, 6 exit with 0 (`rerun/results/6e6e.s182.death.txt`) | 1 hang (`G_die_idle`), 16 exit with 0 (`rerun/results/6e6e.s8d9a.death.txt`) |
| `f817b30d` (+ !62) | 6 hang, 11 exit with 1 (`rerun/results/f817.s182.death.txt`) | not run |
| `477f2da5` (+ !63 to !66) | 1 hang (`H_die_in_getinfo`), 16 exit with 1 (`rerun/results/477f.s182.death.txt`) | 0 hang, 17 exit with 1 (`rerun/results/477f.s8d9a.death.txt`) |
| `3536731` (phase1-upstream) | 1 hang (`H_die_in_getinfo`), 16 exit with 1 (`rerun/results/3536.s182.death.txt`) | 0 hang, 17 exit with 1 (`rerun/results/3536.s8d9a.death.txt`) |

This matches the published table for `d02f923` and the 17 patches (11, 1,
1, 0: `review/exitmap/emulator/README.md`, "Expected results") and the
published per-patch counts: "upstream hangs in 11, with mr03 in 6 (corrected
from "6 or 7" by the note at the top of `phase1-review-report.md`), and with
mr03 and mr05 in 1" (`review/exitmap/phase1-review-report.md`; mr03 became
!62, mr05 became !63).

Which change removes which hang (the same five runs):

| Scenarios | before, 1.8.2 | stem!11 only | !62 only | !62 + !63 | both |
| --- | --- | --- | --- | --- | --- |
| `G_die_idle` | hang | hang | exit | exit | exit |
| `H_die_in_getinfo` | hang | exit | hang | hang | exit |
| `AT_evt_hang_qr_blocked`, `H4_getinfo_hang_qr_blocked`, `CC_`, `GC_`, `AT_qr_hang_evt_blocked` | hang | exit | hang | exit after 7.4 to 7.5 s | exit after 2.6 to 2.9 s |
| `H2_die_in_getinfo_wait`, `H3_getinfo_prompt_iter`, `AT_evt_prompt_wait`, `AT_evt_prompt_iter` | hang | exit | exit | exit | exit |
| `CC_`, `GC_`, `AT_qr_prompt`, `F_die_creating`, `J_die_modules_running`, `Q_die_at_end` | exit 0 | exit 0 | exit 1 | exit 1 | exit 1 |
| hangs | 11 | 1 | 6 | 1 | 0 |

"!62 + !63" is `477f2da5`; `2ac29b2e` itself was not run, and !64 to !66
change only input handling (`git diff --stat 2ac29b2e 477f2da5`).

Why, read from the stack lines in the same files:

- `G_die_idle`: no thread is inside stem. On `6e6e3e24` the main thread
  waits in exitmap's own `wait()` (`eventhandler.py:333`,
  `finished_event.wait()` without a timeout), and nothing wakes it when Tor
  dies. !62 makes `wait()` check `controller.is_alive()` every second. The
  stem fix cannot help here.
- `H_die_in_getinfo`: the main thread is inside stem (`control.py:614 msg
  <- control.py:3669 extend_circuit <- control.py:3593 new_circuit`),
  stem's event thread waits in `get_info` for a reply, and stem's reader
  thread waits in `_close` for the event thread (stem#11). exitmap cannot
  check anything from inside a stem call. Only stem!11 helps.
- The five `*_hang_*_blocked`: exitmap's queue reader is stuck in a stem
  request. With !62 alone, the main thread then waits for it in
  `shutdown()` (`eventhandler.py:372`). !63 stops waiting after 5 s and
  logs "Thread reading from IPC queue did not terminate." The thread stays
  stuck; exitmap leaves it behind (hence 7.4 to 7.5 s). With stem!11
  nothing is stuck.
- Exit status 1 after Tor died comes from !62 (`return 1` when the
  controller is not alive), kept by !61's `bin/exitmap`. On `6e6e3e24` the
  scans that end, end with 0.

`@normal`, stem 1.8.2: all 14 end on both trees. The probes that ran to
their end differ where circuits fail:

| Scenario | `477f2da5` | `3536731` |
| --- | --- | --- |
| `N_failed` | 6 | 8 |
| `N_two_modules` | 14 | 17 |
| `N_three_modules` | 13 | 14 |
| `N_reject` | 6 | 8 |
| `N_nodesc` | 6 | 8 |
| `N_badmodule` | exit 0 | exit 1 |

Files: `rerun/results/477f.s182.normal.txt`, `rerun/results/3536.s182.normal.txt`.
Upstream stops waiting one probe early for every failed circuit; the
message of `dde2b17` on `phase1-upstream` ("Fix scan completion accounting
in EventHandler") explains why. `N_nodesc` varies with exitmap's shuffle
of the exits: 6 or 7 upstream, 7 or 8 patched (published README).
`N_badmodule` exits with 1 because of `dd0bbba` ("Report module processes
which cannot start, and exit with 1").

### 3.5 Reading the output

    H_die_in_getinfo            HANG (killed after 26s)    probes=0
          main thread:         control.py:614 msg <- control.py:3669 extend_circuit <- ...
          stem reader thread:  control.py:862 _close <- socket.py:229 close <- ...
    summary: 17 scenarios, 16 exits, 1 hang (H_die_in_getinfo)

- One line per scenario: `exit N after S` or `HANG (killed after S)`, and
  `probes=` (probes that ran to their end).
- After a hang, the innermost frames of each thread: `main thread`, `stem
  event thread` (calls exitmap's listener), `stem reader thread`, `queue
  reader thread` (exitmap's reader of the probes' messages), `queue feeder
  thread`. Line numbers are those of stem 1.8.2 and of the tree.
- `other:` is any other thread. An empty `other:` line (in this bundle
  only on trees before !36) is the main thread: it has returned and waits
  in `threading._shutdown` for the non-daemon queue readers (LEARNINGS.md
  L4.1). After an exit, `traceback:` is the last line of the last
  traceback in exitmap's output (for example `stem.SocketClosed` when a
  queue reader died of it: LEARNINGS.md L4.1, L4.2). `warning:` repeats
  each warning in `exitmap.log` that `wait()` gave up (the time limit of
  3.6), and `probes:` counts the probes of each module (`@bound`
  scenarios with more than one module).
- `run.py` exits with 1 only after `ERROR` (exitmap did not start the fake
  tor). Hangs do not change its exit status.

### 3.6 `@bound`: the time limit of `wait()`

- Upstream (`6e6e3e24`, `477f2da5`) has no such limit. The published
  `@bound` table, column "upstream main" (measured on `d02f923`), shows
  which scenarios hang without one. Not rerun on today's trees for this
  guide.
- `phase1-upstream` has the limit (600 s by default) and MR E's option
  `--idle-timeout N`. With the newer emulator:

      python3 $NEW --exitmap wt-3536731 --jobs 2 \
          --exitmap-arg=--idle-timeout --exitmap-arg=5 \
          B_stuck B_two_modules X_reader_dies Y_term_ignored

  Mine (23 s, `rerun/results/3536.newemu.b5.txt`): `B_stuck` exit 0 after 9.0 s,
  `probes=9`, one warning "No message on the IPC queue for 5 seconds.  No
  longer waiting for 0 circuit(s) and 1 module process(es)."; `B_two_modules`
  exit 0 after 12.4 s, `boundmod 9, fakemod2 10`; `X_reader_dies` exit 1
  after 1.6 s; `Y_term_ignored` exit 0 after 12.4 s, `probes=4`. The patched
  copy gave the same `B_stuck` line (`rerun/results/patched-3536-bstuck.txt`).
- The other `@bound` and `@extra` scenarios were not rerun for this guide.

### 3.7 Signals: `sig_run.py` (Linux only)

    python3 -B ~/rerun/newer/sig_run.py --exitmap wt-477f2da5 --stem stem \
        --signal INT --target group --at 2 --wait 20 --keep k-sig-477f

It sends SIGINT to exitmap's process group 2 s into a 5-exit scan, as
Ctrl-C does, and reports the exit status, what is left in the group, and
whether Tor's data directory is gone. It reads `/proc`, so it does not run
on macOS. Mine, with stem `maint` `8d9a1241` as in the command above (the
result files do not name the stem): exit 1 after 2.1 s on `477f2da5` and
2.0 s on `3536731`,
`teardown()` ran once, data directory removed
(`rerun/results/sig-int-477f2da5.txt`, `rerun/results/sig-int-3536731.txt`). On
`3536731` one zombie entry was still listed in the group 1.5 s after the
exit; I did not look into it.

### 3.8 The history (run by the bundle step)

`review/stem/README.md` ("Questions the maintainers may ask") says that of
the 17 moments exitmap hung in 8 right after !33, in 10 right before !36,
and in 11 since !36. Those counts are out of all 17 scenarios, but on the
older trees some moments cannot occur: the fake Tor dies only when exitmap
sends the request the scenario waits for (`MATRIX.md`, "Which moments can
occur on which tree"). Run with the published emulator, stem 1.8.2,
`--jobs 2`, with worktrees as in section 2:

    for c in 3c23d89 629df73 992621a 2eb2a1a 2227bd6 d02f923; do
        [ -d wt-$c ] || git -C exitmap worktree add --detach ../wt-$c $c
        python3 $EMU --exitmap wt-$c --jobs 2 @death > hist.$c.s182.death.txt
    done

Trees before !36 leave one `/tmp/pymp-*` directory per completed module run
(L4.20); remove the new ones afterwards.

| Tree | What | Hangs, of the moments that can occur | File |
| --- | --- | --- | --- |
| `3c23d89` | before !33 | 11 of 14 (incl. `F_die_creating`; `G_die_idle` can end, see 3.10; `GC_qr_prompt`, `GC_qr_hang_evt_blocked` and `Q_die_at_end` cannot occur yet) | `runs/history/hist.3c23d89.s182.death.txt` |
| `629df73` | !33 | 9 and 8 of 16 (two runs; a third, in `runs/history/fires.txt`, 8; see 3.10; `Q_die_at_end` cannot occur yet) | `runs/history/hist.629df73.s182.death.txt`, `...r2.txt` |
| `992621a` | !35 | 10 of 16 (`Q_die_at_end` cannot occur yet) | `runs/history/hist.992621a.s182.death.txt` |
| `2eb2a1a` | !36 | 11 of 17 | `runs/history/hist.2eb2a1a.s182.death.txt` |
| `2227bd6` | !53 | 11 of 17 | `runs/history/hist.2227bd6.s182.death.txt` |
| `d02f923` | !60 | 11 of 17 | `runs/history/hist.d02f923.s182.death.txt` |

About 2.5 minutes per tree with 11 hangs. `MATRIX.md` has every cell; a
moment that cannot occur is `n/a (no death)` there, and a chart must show it
as no death, never as an exit.

To see whether the fake Tor died in a moment, keep the files and read the
last line of each `faketor.log`: "dying as requested" (it died) or "control
connection closed, exiting" (it never died; exitmap ran a normal scan):

    python3 $EMU --exitmap wt-3c23d89 --keep k-3c23d89 GC_qr_prompt GC_qr_hang_evt_blocked Q_die_at_end
    tail -n 1 k-3c23d89/*/faketor.log

On `3c23d89` all three end with "control connection closed, exiting". The
same check on ten trees, every moment: `runs/history/fires.txt` (14 moments
can occur on `3c23d89`, 16 on `629df73` and `992621a`, all 17 on `2eb2a1a`,
`2227bd6`, `d02f923`, `6e6e3e24`, `f817b30d`, `477f2da5` and `3536731`).
`MATRIX.md`, "How to reproduce a column", has a command for every other
column of its tables.

### 3.9 gk's own #61 steps (`GK_steps`, newer emulator)

gk's steps (exitmap#61, note 3330854): one exit, a 5 s sleep before
`attach_stream()`, Tor killed during the sleep. `--gk-sleep` inserts the
sleep in the copy of the tree; `GK_steps` kills the fake Tor 2.5 s after the
first EXTENDCIRCUIT. The loop needs `$NEW` (section 3.2).

    for c in 3c23d89 629df73 992621a ba34476 2eb2a1a 2227bd6 d02f923 6e6e3e24 f817b30d 477f2da5 3536731; do
        [ -d wt-$c ] || git -C exitmap worktree add --detach ../wt-$c $c
        python3 $NEW --exitmap wt-$c --gk-sleep GK_steps > gk.$c.s182.txt
    done

Results (stem 1.8.2, one run each, `runs/gk-steps/`): HANG on `3c23d89`
(queue reader in `close_circuit()`); exit 0 after 2.8 s on `629df73`,
`992621a`, `ba34476`; HANG in `remove_event_listener()` on `2eb2a1a`,
`2227bd6`, `d02f923`, `6e6e3e24`; exit 1 after 2.7 to 2.8 s on `f817b30d`,
`477f2da5`, `3536731`. Under a minute in all, plus 31 s per hang.

### 3.10 Two races: `629df73` and `3c23d89`

`AT_evt_prompt_wait` hung in one of the three `@death` runs on `629df73`
(the third is in `runs/history/fires.txt`). To see how often:

    python3 $EMU --exitmap wt-629df73 --jobs 1 $(for i in $(seq 10); do printf 'AT_evt_prompt_wait '; done)
    python3 $EMU --exitmap wt-629df73 --jobs 2 $(for i in $(seq 20); do printf 'AT_evt_prompt_wait '; done)

Results: 0 of 10 one at a time; 1 of 20 two at a time; 0 of 10 one at a time
on `992621a` (`runs/history/race.629df73.*`, `race.992621a.*`). A second
batch of 20 two at a time,
made while the bundle was checked, gave 0 of 20
(`runs/history/race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt`): 2 of 43
two at a time in all, counting the three `@death` runs (one in
`runs/history/fires.txt`). The hung run's stacks
show the queue reader waiting for stem's msg lock in `get_circuit()`: its
`is_alive()` check passed after Tor had exited, before stem noticed
(`MATRIX.md`, "The race"). On a slower or busier machine the rate can
differ: report your counts with `--jobs`.

`G_die_idle` hung in all three full `@death` runs on `3c23d89`, but it
can end (LEARNINGS.md L4.1; `MATRIX.md`, "A second race"):

    python3 $EMU --exitmap wt-3c23d89 --jobs 1 $(for i in $(seq 10); do printf 'G_die_idle '; done)
    python3 $EMU --exitmap wt-3c23d89 --jobs 2 $(for i in $(seq 10); do printf 'G_die_idle '; done)

Results on 2026-12-03, two batches each: it ended in 1 of 20 one at a
time and in 3 of 20 two at a time, each time with exit 0 after 3.6 to
3.8 s and `traceback: stem.SocketClosed`
(`runs/history/race.3c23d89.G_die_idle.*`). A batch takes about 4
minutes one at a time and 2 two at a time. With `--keep DIR`, each
`DIR/*/faketor.log` shows the difference: in a hang, `CLOSECIRCUIT 10` comes
twice (both readers closing the last circuit) shortly before "dying as
requested"; in a run that ends, it never comes. The margin, from the first
`CLOSECIRCUIT 10` to "dying as requested", was 28 to 53 ms in these 36 hangs
(26 to 52 ms from the second), so on a slower or busier machine it may end
more often.

## 4. Counting: MR A and #46 (prepared, not filed)

### 4.1 MR A: count only our own circuits

Texts: `review/exitmap/mr19/` (`README.md`, `issue.md`, `mr-description.md`).
The reproducer feeds exitmap's `EventHandler` CIRC events like those Tor
0.4.9.15 sent in two scans, with made-up relays. No Tor needed. Run it from
the root of a tree; it imports `src/` and needs stem.

    cd ~/rerun/wt-477f2da5 && python3 -B $RB/exitmap/mr19/repro/own_circuits.py 2>/dev/null
    cd ~/rerun/wt-3536731  && python3 -B $RB/exitmap/mr19/repro/own_circuits.py 2>/dev/null

- `477f2da5`: case 1 `scan done: True (failed 2, built 0, of 2 circuits)`,
  so the scan ends while circuit 6 is still being built; case 2 raises
  `KeyError` and prints `scan done: False (failed 0, built 2, of 1
  circuits)`, so the scan never ends (`rerun/results/own_477f.txt`).
- `3536731`: `scan done: False (failed 1, built 0, of 2 circuits)` and
  `scan done: True (failed 0, built 1, of 1 circuits)`
  (`rerun/results/own_3536.txt`).
- Both outputs equal `review/exitmap/mr19/results/own_circuits.txt`, which
  was recorded on `d02f923` and on the single branch.
- `2>/dev/null` hides exitmap's log lines.

MR A on today's `main`, and its tests with and without the fix:

    git -C ~/rerun/exitmap worktree add --detach ../wt-mra 477f2da5
    git -C ~/rerun/wt-mra cherry-pick --no-commit 82de85c
    pip install pytest
    cd ~/rerun/wt-mra && python3 -m pytest -p no:cacheprovider -o addopts= -q test/test_eventhandler.py

    git -C ~/rerun/exitmap worktree add --detach ../wt-mra-tests 477f2da5
    git -C ~/rerun/wt-mra-tests checkout 82de85c -- test/test_eventhandler.py
    cd ~/rerun/wt-mra-tests && python3 -m pytest -p no:cacheprovider -o addopts= -q -rf test/test_eventhandler.py

- The cherry-pick applies without conflict: +12 lines in
  `src/eventhandler.py`, +81 in `test/test_eventhandler.py`.
- With the fix: 7 passed (`rerun/results/mra-tests-with-fix.txt`).
- Tests only: 4 failed, 3 passed (`rerun/results/mra-tests-without-fix.txt`):
  `test_new_circuit_ignores_conflux_legs` (`KeyError`),
  `test_new_circuit_ignores_other_tor_circuits`,
  `test_new_circuit_counts_timed_out_circuits_once` (2 failed circuits,
  not 1), `test_new_circuit_does_not_probe_timed_out_circuits`.
- `-o addopts=` drops the coverage options in `pyproject.toml`.
- The facts behind MR A depend on the Tor version: Tor reports a timed-out
  circuit a second time since 0.4.9.14 (tpo/core/tor#41412), and builds
  conflux legs since 0.4.8 (`review/exitmap/mr19/README.md`). A Tor-network
  rerun with Ubuntu 24.04's base package (0.4.8.10) would not show the
  second reports. Such a rerun is not part of this guide.

### 4.2 #46: the n-th connection of a probe is announced n times (mr17)

Texts: `review/exitmap/torsocks/` (`README.md`, `mr-description.md`). The
fix is `2e4e15a` ("Send each socket's name to the queue only once"),
reachable from the review branch. `count_msgs.py` needs no Tor: a local
server in another process answers SOCKS5 and then HTTP, and each
experiment runs in a probe process started as exitmap starts one. It
imports `src/` of the tree it is given and needs PySocks.

    git -C ~/rerun/exitmap worktree add --detach ../wt-2e4e15a 2e4e15a
    cd ~/rerun
    python3 -B $RB/exitmap/torsocks/scripts/count_msgs.py wt-477f2da5
    python3 -B $RB/exitmap/torsocks/scripts/count_msgs.py wt-2e4e15a

- `477f2da5`: the n-th connection of a probe puts n messages on the IPC
  queue (`p_socket_6`: 1, 2, 3, 4, 5, 6; the same for six `urlopen()`
  calls); after two `resolve()` calls the next two connections put 3 and 5
  (`rerun/results/count-msgs-477f2da5.txt`).
- `2e4e15a`: every connection puts 1 (`rerun/results/count-msgs-2e4e15a.txt`).
- Published: "1, 2, 3, 4, 5, 6 on upstream `main`, 1 each with the fix"
  (`review/exitmap/torsocks/README.md`).
- `-B` keeps `.pyc` files out of the tree. The first output line names the
  tree's path; the source ports differ from run to run.

## 5. stem

### 5.1 The reproducers (`review/stem/`)

They import whatever stem Python finds first: the venv's 1.8.2, or a
checkout put first with `PYTHONPATH`.

    cd ~/rerun
    python3 -u $RB/stem/reproduce_kill.py > kill-182.txt
    PYTHONPATH=~/rerun/stem python3 -u $RB/stem/reproduce_kill.py > kill-maint.txt

`reproduce_kill.py` starts its own tor (control port 28951, `DisableNetwork
1`) and kills it while a listener waits for a reply. 1.8.2: `listener:
still waiting for its reply`, `close(): still blocked`. maint: `listener:
SocketClosed`, `close(): returned`. Both exit 0, after 6 s and 4 s
(`rerun/results/stem-kill-1.8.2.txt`, `rerun/results/stem-kill-8d9a1241.txt`).

The other two need a running tor whose ControlPort asks for no password:

    : > empty.torrc && mkdir -p -m 700 tordata
    tor -f empty.torrc --defaults-torrc empty.torrc --ControlPort 29151 \
        --SocksPort 0 --DisableNetwork 1 --DataDirectory "$PWD/tordata" > tor.out 2>&1 &
    TORPID=$!
    sleep 3
    timeout 12 python3 -u $RB/stem/reproduce_quit.py 29151 > quit-182.txt     # macOS: gtimeout
    PYTHONPATH=~/rerun/stem python3 -u $RB/stem/reproduce_quit.py 29151 > quit-maint.txt
    timeout 15 python3 -u $RB/stem/reproduce_reconnect.py 29151 1.2 > rc-182.txt
    PYTHONPATH=~/rerun/stem timeout 15 python3 -u $RB/stem/reproduce_reconnect.py 29151 1.2 > rc-maint-1.2.txt
    PYTHONPATH=~/rerun/stem python3 -u $RB/stem/reproduce_reconnect.py 29151 0.9 > rc-maint-0.9.txt
    kill $TORPID

- `reproduce_quit.py`: 1.8.2 prints `listener: asking tor for
  traffic/read...` and `main: calling close()...`, then hangs (timeout
  exit 124). maint prints four lines, the last `main: close() returned
  (expected)`, in 3 s (`rerun/results/stem-quit-*.txt`).
- `reproduce_reconnect.py`, listener busy 1.2 s: returns on 1.8.2, hangs on
  maint. Busy 0.9 s: returns on maint (`rerun/results/stem-reconnect-*.txt`).
  This is the known cost of stem!11 (`review/stem/README.md`, "The cost").

### 5.2 The scenarios (`review/stem/scenarios/`)

They take a stem tree as an argument and never use the installed stem.
`-B` keeps `.pyc` files out of the trees.

    python3 -B $RB/stem/scenarios/notor.py ~/rerun/stem-1.8.2 5b
    python3 -B $RB/stem/scenarios/notor.py ~/rerun/stem 5b
    mkdir -p ~/rerun/sc
    python3 -B $RB/stem/scenarios/withtor.py ~/rerun/stem-1.8.2 5b 28761 ~/rerun/sc
    python3 -B $RB/stem/scenarios/withtor.py ~/rerun/stem 5b 28761 ~/rerun/sc

- `notor.py 5b` (fake tor on a socket pair): 1.8.2 `RESULT BLOCKED`, exit 1,
  6 s; maint `RESULT OK`, exit 0, 1 s (`rerun/results/notor-5b-*.txt`).
- `withtor.py 5b` (real tor on a ControlPort): the same verdicts, 6 s and
  2 s (`rerun/results/withtor-5b-*.txt`).
- `withsock.py` needs a short scratch path (7.2): `mkdir -p /tmp/sc`, then
  pass it, as in `python3 -B $RB/stem/scenarios/withsock.py ~/rerun/stem 5b
  28762 /tmp/sc`, or set `SCENARIO_SCRATCH=/tmp/sc`.
- Published totals: stem!11's description, "Tested" (35 scenarios, 994
  runs per tree).
- stem's own unit and integration tests are not covered here;
  `review/stem/README.md`, "How it was checked", lists what fails in a
  container without man pages or IPv6.

## 6. exitmap's own tests (tox)

    python3 -m venv ~/rerun/venv-tox && ~/rerun/venv-tox/bin/pip install tox virtualenv
    mkdir ~/rerun/tree-477f && git -C ~/rerun/exitmap archive 477f2da5 | tar -x -C ~/rerun/tree-477f
    cd ~/rerun/tree-477f && ~/rerun/venv-tox/bin/tox -e py310,py311,py312,py313,py314,flake8

- `tox.ini`: `py` runs `python -m pytest .` with coverage and live DEBUG
  logging (from `pyproject.toml`); `flake8` runs with max line length 127.
  Upstream CI runs `tox` in `python:3.10` to `3.13` images
  (`.gitlab-ci.yml` at `477f2da5`).
- `477f2da5`: 34 passed, 1 warning, on 3.13 and on 3.14; flake8 OK; 65 s
  (`rerun/results/tox-477f2da5-py313-py314.txt`). Upstream CI pipeline 437040 on
  the same commit: 34 passed on Python 3.10.22, 3.11.18, 3.12.16 and
  3.13.18, with stem 1.8.2 (job logs 1867969 to 1867972).
- `3536731`: 71 passed on 3.13 and on 3.14; flake8 OK; 64 s
  (`rerun/results/tox-3536731-py313-py314.txt`). Its commit `f6b8c67` adds 3.14 to
  the CI matrix.
- The one warning is "This test won't past if there's `~/.exitmaprc`"
  (sic). Move a `~/.exitmaprc` away while testing.
- 3.14 matters: the 34 tests pass there on `477f2da5`, but every emulated
  scan that builds a circuit hangs on 3.14 (7.1). Green unit tests on 3.14
  do not mean that scans work on 3.14.

## 7. Platform pitfalls

### 7.1 How module processes start (the big one)

exitmap starts one module process per built circuit with
`multiprocessing.Process` (`src/eventhandler.py:428` at `477f2da5`) and
relies on fork. Python's default start method:

- Linux: fork up to 3.13, forkserver since 3.14. Docs: "Changed in version
  3.14: On POSIX platforms the default start method was changed from fork
  to forkserver to retain the performance but avoid common multithreaded
  process incompatibilities." And: "Code that requires fork must explicitly
  specify that via get_context() or set_start_method()."
- macOS: spawn since 3.8. Docs: "Changed in version 3.8: On macOS, the
  spawn start method is now the default. The fork start method should be
  considered unsafe as it can lead to crashes of the subprocess as macOS
  system libraries may start threads." spawn is "The default on Windows
  and macOS."
- Source: https://docs.python.org/3/library/multiprocessing.html#contexts-and-start-methods

Without fork, Python pickles the process's arguments. A module without
destinations, such as every fake module of the emulator (`destinations =
None`) and modules like `dnsresolution`, gets an instance of
`UniversalSet`, a class defined inside `get_exits()`
(`src/relayselector.py:342`), which cannot be pickled. The commit message
of `f6b8c67` on `phase1-upstream` describes this in full.

- Upstream `main` without fork: `proc.start()` raises in stem's event
  thread, stem logs a warning per built circuit, no module process starts,
  and `wait()` never ends.
  - Python 3.14.6: `N_fakemod` HANG with `probes=0`; five warnings "Event
    listener raised an uncaught exception (Can't pickle local object
    <class 'relayselector.get_exits.<locals>.UniversalSet'>)"
    (`rerun/results/477f.py314.n2.txt`, `rerun/results/477f.py314.N_fakemod.log-extract.txt`).
  - Python 3.13.18 with spawn forced (`rerun/start-method/spawn`): the same hang.
    3.13 words it "Can't get local object
    'get_exits.<locals>.UniversalSet'" (`rerun/results/477f.spawn.normal2.txt`,
    `rerun/results/477f.spawn.N_fakemod.log-extract.txt`).
  - `N_zero_exits` builds no circuit and exits 0 in both.
  - To repeat the 3.14 runs (`uv python install 3.14`, section 2, puts
    `python3.14` into `~/.local/bin`):

        cd ~/rerun
        python3.14 -m venv venv314 && venv314/bin/pip install stem==1.8.2 PySocks dnspython
        python3 $EMU --exitmap wt-477f2da5 --python venv314/bin/python N_fakemod N_zero_exits
        PYTHONPATH=$BUNDLE/rerun/start-method/forkfirst python3 -B $EMU --exitmap wt-477f2da5 --python venv314/bin/python N_fakemod N_zero_exits

    `--python` runs exitmap with that interpreter. The first gives
    `N_fakemod` HANG with `probes=0` and `N_zero_exits` exit 0
    (`rerun/results/477f.py314.n2.txt`); the second, with fork forced,
    `N_fakemod` exit 0 after about 2.2 s with 5 probes
    (`rerun/results/forkfirst-py314-477f2da5.txt`). `-B` keeps Python from
    writing a `.pyc` file into `$BUNDLE`.
- `phase1-upstream`: `f6b8c67` requests fork in `bin/exitmap` "where it is
  available, except on macOS". On Linux with 3.14.6, `N_fakemod` exits 0
  with 5 probes (`rerun/results/3536.py314.n2.txt`). On macOS it does not request
  fork, and `dd0bbba` reports the failure. Emulated on Linux
  (`rerun/start-method/macos`: spawn, and the later request for fork skipped as
  on macOS): `N_fakemod` exit 1 after 1.8 s, 0 probes, one warning "Module
  processes are started with "spawn", not forked: ..." and five errors
  "Could not start module process for exit relay ...: Can't get local
  object 'get_exits.<locals>.UniversalSet'"
  (`rerun/results/3536.macemu.normal2.txt`, `rerun/results/3536.macemu.N_fakemod.log-extract.txt`).
- So on macOS, emulator results are not comparable with the Linux tables
  unless you force fork:

      PYTHONPATH=$BUNDLE/rerun/start-method/forkfirst python3 -B $EMU --exitmap wt-477f2da5 @death

  `rerun/start-method/forkfirst/sitecustomize.py` sets fork and ignores later requests.
  `run.py` keeps an existing `PYTHONPATH` and puts `--stem` in front of it.
  Check with `PYTHONPATH=... python3 -B -c "import multiprocessing as m;
  print(m.get_start_method())"`. Tested on Linux with 3.14.6 on both trees:
  `N_fakemod` exit 0, 5 probes (`rerun/results/forkfirst-py314-*.txt`). **Not
  tested on macOS.** If forked processes crash there with "may have been in
  progress in another thread when fork() was called", the usual workaround
  is `OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES` (untested here). Report macOS
  runs with and without forced fork, and say which.
- The other two helpers emulate macOS on Linux: `rerun/start-method/spawn`
  (spawn, as on macOS) and `rerun/start-method/macos` (spawn, and any later
  request for another method ignored, as `bin/exitmap` of
  `phase1-upstream` skips its request on macOS). Use them the same way,
  through `PYTHONPATH`.

### 7.2 Unix socket paths

A Unix socket path may have at most 107 bytes on Linux (`sun_path` is 108
bytes with the closing NUL, `man 7 unix`) and 103 on macOS (104). With a
126-byte path, tor failed with "Failed to bind one of the listener ports."
(`rerun/results/withsock-5b-longpath.txt`). `withsock.py` makes the socket
under its scratch directory: use `/tmp/sc`. On
macOS, `$TMPDIR` is a long `/var/folders/...` path; pass `/tmp/sc` there
too. exitmap and the emulator use TCP ports only (`ControlPort` and
`SOCKSPort` `auto` in `src/exitmap.py`).

### 7.3 tor

- A real tor is needed only for the stem reproducers and scenarios, always
  offline. The emulator never starts it: `run.py` puts `faketor/` first on
  `PATH`, and the fake tor answers `--version` with "Tor version
  0.4.8.10."
- `tor -f /dev/null` fails ("Unable to open configuration file
  "/dev/null"."). Use an empty file, as in 5.1.
- The Ubuntu package may start a system tor on port 9050. The scripts here
  use other ports: 28951 (`reproduce_kill.py`), and the 29151, 28761 and
  28762 chosen above.

### 7.4 Tools and output

- macOS has no `timeout` (`brew install coreutils` gives `gtimeout`), no
  `sha256sum` (use `shasum -a 256`) and no `/proc` (`sig_run.py` does not
  run).
- A script that `timeout` kills loses its buffered output when piped. Run
  Python with `-u` and redirect to a file; piped into `tail`,
  `reproduce_quit.py` showed nothing.
- `uv python install` puts interpreters into `~/.local/bin`; add it to
  `PATH` for tox.
- Python 3.10 reached its end of life in October 2026 (comment in upstream's
  `.gitlab-ci.yml`); upstream CI still tests it.

## 8. What I ran for this guide

All on 2026-12-02 (UTC), Ubuntu 24.04.5, Python 3.13.18 unless named.
`<work>` in the files stands for my scratch directory.

| File in `rerun/results/` | Run | Outcome | Time |
| --- | --- | --- | --- |
| `6e6e.s182.death.txt` | `@death`, `6e6e3e24`, 1.8.2, `--jobs 2` | 6 exit, 11 hang | 158 s |
| `6e6e.s8d9a.death.txt` | `@death`, `6e6e3e24`, maint, `--jobs 2` | 16 exit, 1 hang (`G_die_idle`) | 43 s |
| `f817.s182.death.txt` | `@death`, `f817b30d`, 1.8.2, `--jobs 2` | 11 exit, 6 hang | 87 s |
| `477f.s182.death.txt` | `@death`, `477f2da5`, 1.8.2 (fresh venv), `--jobs 1` | 16 exit, 1 hang (`H_die_in_getinfo`) | 80 s |
| `477f.s8d9a.death.txt` | `@death`, `477f2da5`, maint, `--jobs 2` | 17 exit | 17 s |
| `3536.s182.death.txt` | `@death`, `3536731`, 1.8.2, `--jobs 2` | 16 exit, 1 hang (`H_die_in_getinfo`) | 32 s |
| `3536.s8d9a.death.txt` | `@death`, `3536731`, maint, `--jobs 2` | 17 exit | 15 s |
| `477f.s182.normal.txt` | `@normal`, `477f2da5`, 1.8.2 | 14 exit | 16 s |
| `3536.s182.normal.txt` | `@normal`, `3536731`, 1.8.2 | 14 exit | 18 s |
| `477f.spawn.normal2.txt` | `N_fakemod N_zero_exits`, `477f2da5`, spawn forced | 1 hang, 1 exit | 41 s |
| `3536.macemu.normal2.txt` | the same, `3536731`, macOS emulated | 2 exit (`N_fakemod` exit 1) | 2 s |
| `477f.py314.n2.txt`, `3536.py314.n2.txt` | the same on Python 3.14.6 | `477f2da5` 1 hang; `3536731` 2 exit | 41 s |
| `forkfirst-py314-*.txt` | `N_fakemod`, 3.14.6, fork forced, both trees | exit 0, 5 probes | 2 s each |
| `3536.newemu.b5.txt` | newer emulator, 4 `@bound` scenarios, limit 5 s | 4 exit | 23 s |
| `patched-3536-bstuck.txt` | patched copy, `B_stuck`, limit 5 s | exit 0, 1 warning | 9 s |
| `sig-int-*.txt` | `sig_run.py`, SIGINT to the group at 2 s, stem `maint` (`--stem stem`) | exit 1 on both | 3 to 4 s |
| `own_477f.txt`, `own_3536.txt` | MR A's reproducer | as in section 4.1 | 1 s |
| `mra-tests-*.txt` | MR A's tests on `477f2da5` with and without `src/` | 7 passed; 4 failed, 3 passed | 1 s |
| `tox-*-py313-py314.txt` | tox on `477f2da5` and `3536731` | 34 and 71 passed on 3.13 and 3.14 | 65 s, 64 s |
| `stem-kill-*.txt`, `stem-quit-*.txt`, `stem-reconnect-*.txt` | stem reproducers | as in 5.1 | 3 to 15 s |
| `notor-5b-*.txt`, `withtor-5b-*.txt` | stem scenario `5b` | 1.8.2 blocked, maint OK | 1 to 6 s |
| `withsock-5b-longpath.txt` | `withsock.py` with a 126-byte socket path | tor did not start | under 1 s |

Each run was made once. One run does not rule out a rare other outcome
(published README).

Added by the bundle step (same machine, 2026-12-02, 19:07 to 19:29 UTC):

| File | Run | Outcome | Time |
| --- | --- | --- | --- |
| `runs/history/hist.<tree>.s182.death.txt` | `@death`, six upstream trees, published emulator, `--jobs 2` | 11 of 14, 9 of 16, 10 of 16, then 11 of 17 three times (hangs, of the moments that can occur) | about 2.5 min each |
| `runs/history/hist.629df73.s182.death.r2.txt` | `@death`, `629df73` again | 8 of 16 hangs | 2 min |
| `runs/history/race.*` | `AT_evt_prompt_wait` x10 (`--jobs 1`, `629df73` and `992621a`), x20 (`--jobs 2`, `629df73`) | 0/10, 0/10, 1/20 hang | 7 s, 7 s, 26 s |
| `runs/history/race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt` | the x20 batch again, made while the bundle was checked (20:15 UTC) | 0/20 hang | 7 s |
| `runs/gk-steps/gk.<tree>.s182.txt` | `GK_steps --gk-sleep`, eleven trees, `emulator-current/` | see 3.9 | 3 to 31 s each |
| `runs/smoke/cur.3536.b5.txt` | `B_stuck X_reader_dies Y_term_ignored`, `3536731`, `--exitmap-arg=--idle-timeout --exitmap-arg=5`, `emulator-current/` | 3 exit (as in 3.6) | about 14 s |
| `runs/smoke/cur.sig.477f.txt` | `sig_run.py`, `477f2da5`, stem `8d9a1241`, SIGINT to the group at 2 s | exit 1 after 2.1 s | 4 s |

Added later the same evening (same machine, Python 3.13.18, 21:44 to 22:05
UTC):

| File | Run | Outcome | Time |
| --- | --- | --- | --- |
| `rerun/results/count-msgs-*.txt` | `count_msgs.py` on `477f2da5` and `2e4e15a` (section 4.2) | n messages for the n-th connection; 1 each | under 1 s each |
| `runs/history/fires.txt` | `@death` with `--keep` on ten trees, one at a time (stem 1.8.2; `477f2da5` also with `8d9a1241`), published emulator, `--jobs 2`; the last line of every `faketor.log` | the fake Tor never dies in 3 moments on `3c23d89` and in 1 on `629df73` and `992621a`; the verdicts match `MATRIX.md` (`629df73`: 8 hangs this time) | 21 min in all |

The 3.14 commands of section 7.1 and the commands for columns 7, 8 and S3 in
`MATRIX.md` ("How to reproduce a column") were also run, at 22:07 to 22:10
UTC, with the same verdicts as the files they name; those outputs are not in
the bundle.

Added on 2026-12-03 by two checks of the bundle (Ubuntu 24.04.5, Python
3.13.18, stem 1.8.2, the published emulator, `--keep`, load at most 0.11):

| File | Run | Outcome | Time |
| --- | --- | --- | --- |
| `runs/history/race.3c23d89.G_die_idle.x10.txt`, `runs/history/race.3c23d89.G_die_idle.x10.r2.txt` | `G_die_idle` x10, `3c23d89`, `--jobs 1`, two batches (01:51 and 02:18 UTC) | 10/10, 9/10 hang | about 4 min each |
| `runs/history/race.3c23d89.G_die_idle.x10.jobs2.txt`, `runs/history/race.3c23d89.G_die_idle.x10.jobs2.r2.txt` | the same, `--jobs 2` (01:55 and 02:15 UTC) | 8/10, 9/10 hang | about 2 min each |

## 9. Sources

- exitmap merge requests: https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/62
  (and /63, /64, /65, /66); pipeline:
  https://gitlab.torproject.org/tpo/network-health/exitmap/-/pipelines/437040
- stem: https://gitlab.torproject.org/tpo/network-health/stem/-/merge_requests/11,
  https://gitlab.torproject.org/tpo/network-health/stem/-/work_items/11
- GitHub: https://github.com/1aeo/exitmap, branches `phase1-upstream`
  (`3536731`) and `claude/gallant-newton-bdte6o` (`f79dfaf`)
- This bundle: `MATRIX.md`, `runs/README.md`, `emulator-current/README.md`
- Published review folder: `review/README.md`,
  `review/exitmap/emulator/README.md`, `review/exitmap/phase1-review-report.md`,
  `review/exitmap/mr19/README.md`, `review/stem/README.md`
- Python: https://docs.python.org/3/library/multiprocessing.html#contexts-and-start-methods
- PyPI: https://pypi.org/project/stem/
