# Run outputs behind the bundle

Raw outputs of emulator runs, first published in this bundle. Every file is the
unchanged output of one `run.py` or `sig_run.py` call, except that local
scratch paths are replaced by `<work>` (and `<local path>` in `today/`). The
exceptions are notes, extracts and summaries: `today/COMMANDS.txt`,
`today/py314_pickle_line.txt`, `python314/setup_state_extract.txt`,
`signals/sigint10/*-summary.txt` (one line per run) and `history/fires.txt`
(a summary of eleven runs). Each output starts with the tree (`exitmap:`),
the stem (`stem:`) and the Python (`python:`) that ran; `stem: 1.8.3 in
<work>/.../stem/final/stem`, `<work>/.../rerun/stem/stem`,
`<work>/.../stem-8d9a1241/stem` or (in `history/fires.txt`)
`<work>/stem/stem` is stem with the fix (the `stem/` package of `8d9a1241`,
checked identical), `stem: 1.8.3 in <work>/.../stem/base-maint/stem` is
`maint` before the fix (`0782931d`), and `1.8.2` is the release from PyPI.
All runs were made on Linux; times are UTC.

Folder names under `<work>` are scratch folders; they mean nothing outside
this note. What matters is the tree each one holds:

| Path in an `exitmap:` line | Tree (public commit) |
| --- | --- |
| `<work>/.../trees/t-<commit>` | that commit of upstream exitmap, or of `phase1-upstream` for `3536731` (via `git archive`) |
| `<work>/wt-<commit>` (in `history/fires.txt`) | that commit, as a worktree of the clone of `RERUN.md` section 2 |
| `<work>/.../work-fix/trees/P` | P = `ba99e59` on `phase1-upstream` (`bin/` and `src/` identical; checked with `diff -r`) |
| `<work>/.../work-fix/trees/Popt` | P+opt = `bf9077f` on `phase1-upstream` (identical `bin/`, `src/`) |
| `<work>/.../work-fix/trees/P-nofork` | P with the six lines of `bin/exitmap` that request fork removed (not a commit) |
| `<work>/.../work-vemu/trees/d02f923`, `<work>/.../upstream-1201/emu/trees/main6e6e`, `<work>/.../next-gitlab/emu/wt-477f2da5` | `d02f923`, `6e6e3e24`, `477f2da5` |
| `<work>/.../upstream-1201/emu/trees/P` | P = `ba99e59` (identical `bin/`, `src/`; checked with `diff -r`) |
| `<work>/.../work-hist/trees/t-07ae9a9`, `t-e842f99` | `07ae9a9` (the 17-patch series before the rebuild) and `e842f99` (the fork's `main`); both reachable from the review branch |
| `<work>/.../work-hist/trees/t-d02f923-fs`, `t-07ae9a9-fs` | those trees with two lines in `bin/exitmap` that force the forkserver start method on Python 3.13 (an experiment, not a commit) |
| `<work>/.../work-correctness/t-efree` | the path-2 prototype (`cf8a081` + mrE): **not published** |

## Folders

| Folder | What | Emulator | Made |
| --- | --- | --- | --- |
| `history/` | upstream's history, `@death`, one run per tree: `3c23d89`, `629df73`, `992621a`, `2eb2a1a`, `2227bd6`, `d02f923` (`hist.<tree>.s182.death.txt`); a second run on `629df73` (`.r2`); `AT_evt_prompt_wait` repeated on `629df73` and `992621a` (`race.*`; `race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt` is a second batch of 20, made while the bundle was checked); `G_die_idle` repeated on `3c23d89` (`race.3c23d89.G_die_idle.*`: four batches of 10, `x10` and `x10.r2` with `--jobs 1`, `x10.jobs2` and `x10.jobs2.r2` with `--jobs 2`, made while the bundle was checked); `fires.txt`: which of the 17 moments make the fake Tor die, from the kept `faketor.log` files of eleven `@death` runs on ten trees (14 can occur on `3c23d89`, 16 on `629df73` and `992621a`, 17 from `2eb2a1a` on) | published (`f79dfaf`), unchanged | 2026-12-02 19:07-19:29, `--jobs 2` (race x10: `--jobs 1`; race x20: `--jobs 2`); the second x20 batch 20:15; `fires.txt` 21:44-22:05; `race.3c23d89.*` 2026-12-03 01:51-02:22 |
| `history-earlier/` | the same trees, earlier runs (`@death`, `@normal`, `@bound` and more) | the published copy plus three `X_` scenarios | 2026-11-30 to 2026-12-01, `--jobs 4` |
| `today/` | `6e6e3e24`, `477f2da5` and `d02f923`: `@death`, `@normal`, three `@bound` scenarios, Python 3.14.6; `COMMANDS.txt` says how the `*.pub.*` files were made | published, unchanged (`*.pub.*`); newer copy (the others) | 2026-12-01 19:xx and 2026-12-02 15:31-18:00 |
| `series/` | the patch series: `07ae9a9` (+ fixed stem; `@bound` at 5 s), `e842f99`, P = `ba99e59` (`main` = `@death` + `@normal` + 3 extra; `bound5` = `@bound` incl. `@extra` at 5 s; `y5` = `@y` at 5 s; `real` = `B_stuck_600` and `X_slow_last_400` at the real 600 s), P+opt = `bf9077f` (`opt5` = `--idle-timeout 5` on exitmap's command line; `real300` = `X_slow_last_400_opt300`) | newer copy (= `emulator-current/`) | 2026-11-30 to 2026-12-01 |
| `python314/` | Python 3.14.6 and 3.15.0b4 runs: upstream `d02f923` and `6e6e3e24` (13 of 17 normal scenarios hang), P with and without its fork request; forkserver forced on 3.13; `setup_state_extract.txt` (what a probe inherits) | newer copy | 2026-12-01 |
| `gk-steps/` | `GK_steps` (gk's #61 steps) with `--gk-sleep`, one run per tree from `3c23d89` to `3536731`, and P twice per stem | `emulator-current/` | 2026-12-02 19:22-19:25; P: 2026-12-01 |
| `signals/` | `sig_run.py` on P = `ba99e59`, twice per stem (`s182` = 1.8.2, `final` = fixed stem): Ctrl-C variants (`SIG_*`) and a Tor that stops answering (`T8_*`); `sigint10/`: the Ctrl-C batch with ten probes (`c12old` = the build-stage commit before the fix, never published; `newP` = `ba99e59` with 1.8.2; `newPfix` = `ba99e59` with the fixed stem) | `emulator-current/sig_run.py` | 2026-12-01 |
| `path2/` | the path-2 prototype, `@death` and `@normal`, stem 1.8.2 | newer copy | 2026-12-01 |
| `smoke/` | checks that `emulator-current/` runs: three `@bound`/`@y` scenarios on `3536731` with `--idle-timeout 5`; SIGINT on `477f2da5` with stem `8d9a1241` | `emulator-current/` | 2026-12-02 19:25 |

The `command:` line of the `signals/` files names `sig_run_stem.py`: that
script is `emulator-current/sig_run.py` under its old name. In `T8_*` the
fake Tor stops answering the n-th `EXTENDCIRCUIT` or `SETEVENTS` without
closing the connection (`"hang": {..., "die_after": 9999}`); `ext3` / `set2`
/ `set3` name the request and its number; `set3s` is `set3` with probes of
0.5 s (`--sleep 0.5`), so the block comes in the normal `shutdown()`; `group`
or `main` says who got the SIGINT.

## How to repeat them

`RERUN.md` sets up the trees and stems. Then, from a copy of the emulator:

    run.py --exitmap <tree> --jobs 2 @death                    # history/, today/
    run.py --exitmap <tree> --jobs 2 --keep DIR @death         # history/fires.txt: then read DIR/*/faketor.log
    run.py --exitmap <tree> --jobs 2 --stem <stem 8d9a1241> @death
    run.py --exitmap <tree> --jobs 1 AT_evt_prompt_wait AT_evt_prompt_wait ...   # race (likewise G_die_idle)
    run.py --exitmap <tree> --gk-sleep GK_steps                # gk-steps/ (emulator-current)
    run.py --exitmap <ba99e59> --idle-timeout 5 @bound          # series/*bound5*
    run.py --exitmap <bf9077f> --exitmap-arg=--idle-timeout --exitmap-arg=5 B_stuck B_two_modules
    run.py --exitmap <ba99e59> B_stuck_600 X_slow_last_400      # series/*real* (about 11 minutes)
    run.py --exitmap <bf9077f> X_slow_last_400_opt300           # series/*real300*
    sig_run.py --exitmap <ba99e59> --signal INT --target group --at 2 --scenario '{"desc_delay": 3}' --keep DIR

For Python 3.14, use a 3.14 interpreter with `--python`, and see `RERUN.md`
section 7.1. One run is one sample: the scenarios depend on delays of 0.1 s
and more, so a busy machine can change a result (the two races in
`history/` are examples).
