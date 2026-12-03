# emulator-current: the newer copy of the emulator

This is the emulator as it was used to verify the patch series on
2026-12-01, a superset of the published `review/exitmap/emulator/` at
`f79dfaf` (branch `claude/gallant-newton-bdte6o` of github.com/1aeo/exitmap).
Read the published `review/exitmap/emulator/README.md` first: it explains the
fake Tor, the 17 `@death`, 14 `@normal` and 10 `@bound` scenarios, and how to
read the output. This file only says what is different.

It is not Tor. A result shows how exitmap and stem handle one scripted
sequence of replies and events, not that Tor produces it.

## Set up: copy `data/` from the published emulator

`data/` is not in this folder. It is identical to the published one, which
holds Tor directory data from upstream exitmap's tests, including relay
operators' contact lines; we do not copy that here. Copy it in:

    git clone https://github.com/1aeo/exitmap.git
    git -C exitmap archive f79dfaf review/exitmap/emulator/data | tar -x --strip-components=3 -C <this folder>

The files must have these sha256 sums:

    adc1beb60400cde282a3760368cb3fe36b8b90b0a1a8b5d7b7615e2b923afafc  data/cached-consensus
    f825c0e255accfb9f7da6334f39d2a961053b6ee2d6a01c3b8f5eaad264bb796  data/cached-descriptors
    412d92d57c0141d4b4bb0067a4c4c7da589fa9601afdeccf8c6ca8a51b46bf6f  data/e10.txt
    4c7a58eddd68a389281ecd436da4dad56405bf731f8d60b3658a69a30fd9d30c  data/e2.txt
    b4bdfdaeb0839657cf157ecc2c448ebdca34cc46f9b8cc488710bc46ddcba1a5  data/e5.txt
    5d40f71ecd68de67f598d3d322b09669e33ec359acfb382e9104ccaf5b621af9  data/exits.txt
    02463195e4725dd49fb1456d1b680734452eaa25e4ff1029af45d9b77801375b  data/others.txt

Then run it like the published one (Python 3.10 to 3.13 on Linux; `python3`
must be on the `PATH` for the fake Tor; exitmap's interpreter needs stem and
PySocks). On Python 3.14 or later, or on macOS, read `RERUN.md` section 7.1
first.

## What is different

Nothing that the 17 `@death` and the 14 published `@normal` scenarios use has
changed: their tables, the fake Tor's behaviour for them and the fake
modules they use are the same. For those, the published emulator is enough.

### Options of `run.py`

| Option | What it does |
| --- | --- |
| `--exitmap-arg=ARG` (repeatable) | passes ARG to exitmap before the scenario's arguments, e.g. `--exitmap-arg=--idle-timeout --exitmap-arg=5` for a tree with MR E (`phase1-upstream` `3536731`) |
| `--pythonpath DIR` (repeatable) | adds DIR to the `PYTHONPATH` of the interpreter that runs exitmap, after `--stem` |
| `--gk-sleep` | inserts `time.sleep(5)` directly before `attach_stream()` in the copy of `src/eventhandler.py`, as gk's test patch for #61 does (GitLab exitmap#61, note 3330854); for `GK_steps` |
| `--idle-timeout N` | replaces the line `IDLE_TIMEOUT = <any number>` (the published copy replaces only `IDLE_TIMEOUT = 300`) and prints the value it replaced |

The give-up warning is counted in both wordings: mr16's "No message from a
module process ..." and MR C's "No message on the IPC queue ...".

### Scenarios

| Group | Scenarios |
| --- | --- |
| `@normal` (17 instead of 14) | adds `X_gap_sockmod` (7 s between circuits, every probe needs its stream attached), `X_one_exit_one_module`, `X_one_exit_slow` (one exit; a probe silent for 6 s) |
| `@extra` (16, also part of `@bound`, which has 26) | `X_lock_killed` (a probe dies holding the IPC queue's write lock), `X_reject551`, `X_reject551_slow`, `X_reject551_slow8` (Tor creates a circuit, then refuses the request with 551), `X_teardown_raises`, `X_setup_state`, `X_setup_state_dest` (what a probe inherits from the main process), `X_late_failed_two_modules`, `X_late_built_two_modules` (a circuit reported after the give-up, while the next module runs), and the 7 of `@y` |
| `@y` (7) | `Y_instant`, `Y_instant_551`, `Y_instant_two_modules` (circuit events before `new_circuit()` returns), `Y_late_last_circuit`, `Y_term_ignored` (a probe that ignores SIGTERM), `X_reader_dies`, `X_reader_dies_long` (the queue reader dies on an item it cannot handle) |
| in no group | `B_stuck_600` (`B_stuck` at the real 600 s limit, 645 s timeout), `X_slow_last_400` (the last circuit is built after 400 s), `X_slow_last_400_opt300` (the same with `--idle-timeout 300`, needs MR E), `GK_steps` (gk's #61 steps: one exit, run with `--gk-sleep`, Tor dies 2.5 s after the first EXTENDCIRCUIT) |

Most `@extra` and `@y` scenarios are made for a limit of 5 s
(`--idle-timeout 5`, or `--exitmap-arg=--idle-timeout --exitmap-arg=5` on a
tree with MR E).

### Fake Tor and fake modules

- `faketor/tor`: a new scenario key `slow`, `{"n": [delay, status]}`: report
  circuit n after `delay` seconds as BUILT or FAILED.
- New fake modules: `badmsg` (puts an item on the queue that the reader
  cannot handle), `badteardown` (`teardown()` raises), `lockmod` (dies
  holding the queue's write lock), `setupmod`, `setupdest` (report what
  `setup()` set and which log handlers the probe has; `setupdest` has
  destinations, so its arguments can be pickled).
- `boundmod`: a new role `termproof` (ignores SIGTERM and never returns).

### `sig_run.py`: signals (Linux only)

Sends a signal to exitmap during a scan against the fake Tor and reports the
exit status, the time after the signal, what is left in the process group,
whether `teardown()` ran, whether the statistics were logged, and whether
Tor's data directory is gone. It reads `/proc`, so it does not run on macOS.

    python3 -B sig_run.py --exitmap TREE --signal INT --target group --at 2 \
        --wait 20 --keep NEWDIR [--stem STEMDIR] [--exits e10] \
        [--module boundmod] [--delay 0.3] [--scenario JSON] [--dump-after S]

- `--target group` signals the whole process group, as Ctrl-C in a terminal
  does (Tor included); `--target main` signals exitmap only, as `kill PID`.
- `--scenario '{"desc_delay": 3}'` makes the fake Tor answer `GETINFO
  desc/id` only after 3 s, so that a callback is inside a request when the
  signal comes (the case of `P1U:ba99e59`).
- The Ctrl-C batch with ten probes behind `ba99e59`'s "3 of 40" and "none of
  50": `--signal INT --target group --at <1.22 + 0.02 n> --sleep 4 --delay
  0.05 --exits e10 --module boundmod --wait 20`, n = 1 to 40 (results:
  `../runs/signals/sigint10/`).

## Where it comes from

- Copied on 2026-12-02 from the session's working copy used for the plan's
  last verification stage on 2026-12-01. That copy merged three earlier
  copies; the results it produced are in `../runs/series/`,
  `../runs/python314/`, `../runs/signals/` and `../runs/gk-steps/`.
- Changes made for the bundle: comments that named private folders, internal
  stages or an internal document were reworded (no code changed);
  `sig_run.py` is the working copy's `sig_run_stem.py` (which added
  `--stem`, `--exits`, `--dump-after` and two more output lines), renamed,
  with its usage line updated; `data/` left out (see above).
- `../rerun/emulator-newer.patch` is an earlier form of the same thing, made
  by the rerun step and applied to the published folder: it lacks
  `X_slow_last_400_opt300`, `GK_steps`, `--gk-sleep` and the extra options of
  `sig_run.py` other than `--stem`. The rerun step's results with it are in
  `../rerun/results/` (`3536.newemu.b5.txt`, `patched-3536-bstuck.txt`,
  `sig-int-*.txt`). Four of its comments that named internal stages, and
  five that named an internal document, were reworded later, as here (no
  code changed; its sha256 is in `../RERUN.md`, section 3.2).

## Checked on 2026-12-02

With `data/` copied from `f79dfaf`, Python 3.13.18 and stem 1.8.2 (one run
each; outputs in `../runs/smoke/` and `../runs/gk-steps/`):

- `run.py --exitmap <3536731> --jobs 2 --exitmap-arg=--idle-timeout
  --exitmap-arg=5 B_stuck X_reader_dies Y_term_ignored`
- `sig_run.py --exitmap <477f2da5> --stem <stem 8d9a1241> --signal INT
  --target group --at 2 --wait 20 --keep DIR`
- `run.py --exitmap <tree> --gk-sleep GK_steps` on eleven trees, from
  `3c23d89` to `3536731`

The results are in `../MATRIX.md` (section "gk's own steps") and
`../runs/README.md`.
