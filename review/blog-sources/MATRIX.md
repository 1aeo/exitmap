# The 17 emulated Tor deaths: which tree hangs where

The emulator runs the real `bin/exitmap` and stem against a fake Tor that
exits at a chosen moment. These tables give, for each of the 17 moments
(rows) and each exitmap tree and stem version (columns), whether exitmap
ended or hung, or that the moment cannot occur on that tree. They are
emulated results, not the Tor network: the fake Tor shows how exitmap and
stem handle one scripted sequence, not that Tor produces it
(`review/exitmap/emulator/README.md`, "What the fake tor implements").

How to read a cell:

- `**HANG**`: exitmap still ran at the scenario's timeout (25 s; 40 s for
  `F_die_creating`), and was killed.
- `e0 9.3s`: exitmap ended on its own, with exit status 0, 9.3 s after the
  start. `e1`: with exit status 1.
- `(3/3)`: several runs, all with this result; times give the range.
  `mixed: 1 HANG, 1 exit`: the runs disagree (a race; see below).
- `n/a (no death)`: on this tree the fake Tor never dies in this moment,
  because exitmap never sends the request the scenario waits for; exitmap
  runs a normal scan and ends (see "Which moments can occur on which
  tree"). It is not a death that exitmap survived. A heat map or chart must
  show these cells as "no death", never as exits.
- Unless a column says otherwise: stem 1.8.2 (the newest release on PyPI),
  Python 3.13.18, Linux, `--jobs 2` (two scenarios at a time); the published
  files of columns 6 to 9 do not record `--jobs`. Columns 13 and 14 include
  runs with `--jobs 1` (`runs/today/*.pub.*`;
  `rerun/results/477f.s182.death.txt`).
- "stem fix": stem's `maint` with stem!11 (`8d9a1241`, merged 2026-12-02), or
  before the merge `maint` `0782931d` with the stem!11 patch applied; both
  have the same code (column 9's copy differs from `8d9a1241` only in a
  comment).
- Status: **public** = the output file is published on the review branch
  (`f79dfaf`); **bundle** = the output file is in this bundle (`runs/` or
  `rerun/results/`), made from public inputs, first published here.

The tables were generated from the output files by a small script that
reads each scenario's result line (`<name> HANG ...` or `<name> exit N after
S`); every cell can be checked against the file named for its column.

## The 17 moments (rows)

From `review/exitmap/emulator/README.md` (f79dfaf), table "The 17 scenarios
in which Tor goes away". Three exitmap threads send requests to Tor: the
main thread, stem's event thread (which calls exitmap's listener) and
exitmap's queue reader (which reads the probes' messages).

| Moment | Tor exits | Request without a reply | Main thread |
| --- | --- | --- | --- |
| `H_die_in_getinfo` | 0.5 s after the first EXTENDCIRCUIT | event thread: GETINFO desc/id, which takes 1 s here | inside stem with the next EXTENDCIRCUIT |
| `H2_die_in_getinfo_wait` | 0.8 s after the first EXTENDCIRCUIT | event thread: GETINFO desc/id, which takes 1 s here | waits for the scan to end |
| `H3_getinfo_prompt_iter` | when it gets the first GETINFO desc/id | event thread: that request | sleeps between two circuits |
| `AT_evt_prompt_wait` | when it gets the first ATTACHSTREAM | event thread: that request | waits for the scan to end |
| `AT_evt_prompt_iter` | when it gets the first ATTACHSTREAM | event thread: that request | sleeps between two circuits |
| `AT_evt_hang_qr_blocked` | 1 s after it got the first ATTACHSTREAM | event thread: that request; the queue reader waits behind it | waits for the scan to end |
| `H4_getinfo_hang_qr_blocked` | 1 s after it got the second GETINFO desc/id | event thread: that request; the queue reader waits behind it | waits for the scan to end |
| `CC_qr_prompt` | when it gets the first CLOSECIRCUIT | queue reader: that request | waits for the scan to end |
| `GC_qr_prompt` | when it gets the first GETINFO circuit-status | queue reader: that request | waits for the scan to end |
| `AT_qr_prompt` | when it gets the first ATTACHSTREAM | queue reader: that request | waits for the scan to end |
| `CC_qr_hang_evt_blocked` | 1 s after it got the first CLOSECIRCUIT | queue reader: that request; the event thread waits behind it | waits for the scan to end |
| `GC_qr_hang_evt_blocked` | 1 s after it got the first GETINFO circuit-status | queue reader: that request; the event thread waits behind it | waits for the scan to end |
| `AT_qr_hang_evt_blocked` | 1 s after it got the first ATTACHSTREAM | queue reader: that request; the event thread waits behind it | waits for the scan to end |
| `F_die_creating` | 0.1 s after the 4th of 10 EXTENDCIRCUIT | none | sleeps between two circuits |
| `G_die_idle` | 2 s after the last EXTENDCIRCUIT; circuits 4 and 5 of 5 never complete | none | waits for the scan to end |
| `J_die_modules_running` | 0.3 s after the last EXTENDCIRCUIT, while all probes run | none | waits for the scan to end |
| `Q_die_at_end` | when it gets the SETEVENTS that ends the scan | main thread: that request | sends that request |

"Waits behind it": the thread has a request of its own and waits for the
lock that stem holds until the earlier request has its reply. In the three
`*_qr_hang_evt_blocked` moments the fake Tor reports a circuit exitmap did
not ask for, with the build flag `NEED_CAPACITY`; upstream exitmap asks for
its descriptor, so the event thread waits. With MR A (mr19) exitmap ignores
that circuit, which is why those three end in about 2 s on the series
(table S). Not every moment can occur on the oldest trees: see the next
section.

The column "Main thread" describes the trees from !36 on, such as `d02f923`.
Before !36, `run_module()` returned right after its last circuit request
(there was no `wait()`): where the column says "waits for the scan to end",
the main thread had already returned on those trees, and the process lived
on only through exitmap's queue reader, a non-daemon thread (LEARNINGS.md
L4.1).

## Which moments can occur on which tree

The fake Tor dies on purpose only in `die()`, which logs "dying as
requested" (`faketor/tor` of the published emulator). A scenario's trigger
(`run.py`, table `DEATH`) is a timer after the n-th EXTENDCIRCUIT (`die`),
the n-th command that starts with a given text (`hang`: `GETINFO desc/id`,
`ATTACHSTREAM`, `CLOSECIRCUIT` or `GETINFO circuit-status`), or the
SETEVENTS that switches CIRC events off (`die_on_unlisten`). If exitmap
never sends that request, the fake Tor goes on until exitmap closes the
control connection, and its log ends with "control connection closed,
exiting". Two of these requests are newer than the oldest trees:

- `GETINFO circuit-status`, which the queue reader sends in `get_circuit()`
  since !33 (`git grep -n get_circuit <commit> -- src/`: no match at
  `3c23d89`; `src/eventhandler.py:253` at `629df73`). Without it,
  `GC_qr_prompt` and `GC_qr_hang_evt_blocked` cannot occur.
- the SETEVENTS of `remove_event_listener()` in `shutdown()`, since !36 (no
  `remove_event_listener` in `src/` at `ba34476`, the last merge before
  !36: LEARNINGS.md L4.13). Without it, `Q_die_at_end` cannot occur.

Checked by keeping every scenario's `faketor.log` (`run.py --keep`) on ten
trees (eleven runs), 2026-12-02, published emulator, stem 1.8.2 (`477f2da5`
also with stem `8d9a1241`), `--jobs 2`, one run per tree and stem
(`runs/history/fires.txt`, which also lists the commands):

| Tree | Moments that can occur | The fake Tor never dies in |
| --- | --- | --- |
| `3c23d89` (before !33) | 14 | `GC_qr_prompt`, `GC_qr_hang_evt_blocked`, `Q_die_at_end` |
| `629df73` (!33), `992621a` (!35) | 16 | `Q_die_at_end` |
| `2eb2a1a` (!36), `2227bd6` (!53), `d02f923`, `6e6e3e24`, `f817b30d`, `477f2da5` (also with stem `8d9a1241`), `3536731` | 17 | none |

Columns 7 to 9 have the `src/` of `f817b30d` and `2ac29b2e` (see the notes
on the columns), and the series of table S builds on `d02f923` and
`6e6e3e24` without removing either request. Where a tree has !62 and !61's
`bin/exitmap` (columns 12 to 14, S1 to S8), the exit status 1 of every
moment that ends also shows that exitmap saw Tor die (LEARNINGS.md L3.13).

So every count here is "N of the M moments that can occur on this tree":
11 of 14 on `3c23d89` (10 when `G_die_idle` ends: "A second race"
below), 8 or 9 of 16 on `629df73` ("The race on `629df73`" below), 10 of
16 on `992621a`, and N of 17 from !36 on. The published counts ("8 right
after !33", "10 right before !36", "11 since !36" in
`review/stem/README.md`) are out of all 17 scenarios. In tables A and E
the cells of moments that cannot occur say
`n/a (no death)`. **A heat map must show those cells as "no death", never
as exits.**

## The columns

| Col | exitmap tree | What it is | stem | Runs | Output file(s) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `3c23d89` | upstream `main` 2025-06-16; the code of the #61 hangs | 1.8.2 | 1 | `runs/history/hist.3c23d89.s182.death.txt` | bundle |
| 2 | `629df73` | !33 (juga), merged 2026-01-28 | 1.8.2 | 2 | `runs/history/hist.629df73.s182.death.txt`, `...death.r2.txt` | bundle |
| 3 | `992621a` | !35 (juga), merged 2026-03-02 | 1.8.2 | 1 | `runs/history/hist.992621a.s182.death.txt` | bundle |
| 4 | `2eb2a1a` | merge of !36 (1aeo), 2026-03-09 | 1.8.2 | 1 | `runs/history/hist.2eb2a1a.s182.death.txt` | bundle |
| 5 | `2227bd6` | !53, merged 2026-03-10 | 1.8.2 | 1 | `runs/history/hist.2227bd6.s182.death.txt` | bundle |
| 6 | `d02f923` | merge of !60, 2026-08-05; upstream `main` until 2026-12-01 | 1.8.2 | 1 | `review/exitmap/gitlab/mr03-mr05-results/death_up.txt` | public |
| 7 | `d02f923` + `9b3f83f` | !62 as filed on 2026-11-28 | 1.8.2 | 1 | `.../mr03-mr05-results/death_mr03.txt` | public |
| 8 | `d02f923` + `9b3f83f` + `54ab27e` | !62 and !63 as filed | 1.8.2 | 1 | `.../mr03-mr05-results/death_both.txt` | public |
| 9 | as 8 | | stem fix | 1 | `.../mr03-mr05-results/death_both_stemfix.txt` | public |
| 10 | `6e6e3e24` | merge of !61, 2026-12-01 | 1.8.2 | 1 | `rerun/results/6e6e.s182.death.txt` | bundle |
| 11 | `6e6e3e24` | | `8d9a1241` | 1 | `rerun/results/6e6e.s8d9a.death.txt` | bundle |
| 12 | `f817b30d` | merge of !62, 2026-12-02 | 1.8.2 | 1 | `rerun/results/f817.s182.death.txt` | bundle |
| 13 | `477f2da5` | merge of !66, 2026-12-02: upstream `main` now | 1.8.2 | 4 | `rerun/results/477f.s182.death.txt`; `runs/today/main477f.pub.s182.death.txt`; `runs/today/main477f.s182.death.txt`, `...death.r2.txt` | bundle |
| 14 | `477f2da5` | | `8d9a1241` | 4 | `rerun/results/477f.s8d9a.death.txt`; `runs/today/main477f.pub.s8d9a.death.txt`; `runs/today/main477f.s8d9a.death.txt`, `...death.r2.txt` | bundle |
| S1 | `07ae9a9` | `phase1-upstream` before its rebuild: `d02f923` + 17 patches, mr19 (MR A) among them | 1.8.2 | 1 | `runs/series/sweep-07ae9a9.txt` | bundle (summary counts public in the emulator README) |
| S2 | `07ae9a9` | | stem fix | 1 | `runs/series/sweep-07ae9a9-stemfix.txt` | bundle |
| S3 | `e842f99` | the fork's `main` | 1.8.2 | 1 | `runs/series/sweep-e842f99.txt` | bundle |
| S4 | `ba99e59` (P) | `phase1-upstream` up to MR D: !62, !63, MR A to MR D on `6e6e3e24` | 1.8.2 | 3 | `runs/series/P.s182.main.r1.txt` to `r3` | bundle |
| S5 | `ba99e59` (P) | | stem fix | 3 | `runs/series/P.sfix.main.r1.txt` to `r3` | bundle |
| S6 | `3536731` | `phase1-upstream` tip (adds MR E, !64 to !66, mr12, mr11) | 1.8.2 | 1 | `rerun/results/3536.s182.death.txt` | bundle |
| S7 | `3536731` | | `8d9a1241` | 1 | `rerun/results/3536.s8d9a.death.txt` | bundle |
| S8 | path-2 prototype | `cf8a081` + mrE: stem's event thread sends no request (not published) | 1.8.2 | 1 | `runs/path2/efree.s182.death.txt` | bundle; cannot be repeated from public inputs |

Notes on the columns:

- Columns 7 and 8 have the same `src/` as `f817b30d` and `2ac29b2e`; only
  `bin/exitmap` differs, by !61's exit-status change (`git diff --stat
  9b3f83f f817b30d -- src bin`). That is why they end with `e0` and columns
  12 to 14 with `e1`.
- `9b3f83f` and `54ab27e` (the filed heads of !62 and !63, both on
  `d02f923`), `07ae9a9`, `e842f99` and `cf8a081` are reachable from the
  public review branch; `ba99e59` and `3536731` are on `phase1-upstream`.
- `629df73` is !33's functional commit; !33's second commit, `b3bedb8`,
  only changes logging (`git diff --stat 629df73 b3bedb8`). `992621a` is
  !35's commit on `b3bedb8`, without !34 (`1676ec1`, a log-format fix),
  which `main` had after the merge `9f97806` (`git log --format='%h %p %s'
  3c23d89..9f97806`). The published "10" is for "right before !36"
  (`review/stem/README.md`).
- Columns 1 to 14 and S6, S7 used the published emulator (`f79dfaf`)
  unchanged, except `runs/today/main477f.s*.death*.txt`, which used an
  earlier state of the newer copy; S1 to S5 and S8 used the newer copy
  (`emulator-current/` or an earlier state of it). All copies have the same
  17 `@death` scenarios.
- Columns 1 to 5 were run on 2026-12-02 between 19:07 and 19:29 UTC; 10 to
  12 and S6, S7 between 18:14 and 18:56; 13 and 14 between 15:31 and 18:56;
  6 to 9 on or before 2026-11-28 11:20 UTC (first published in the review
  snapshot `f60f0b8`); S1 to S5 and S8 on 2026-11-30 and 2026-12-01.

## Table A: upstream's history, and the two exitmap fixes on `d02f923`

| Moment | 1 `3c23d89` | 2 `629df73` !33 | 3 `992621a` !35 | 4 `2eb2a1a` !36 | 5 `2227bd6` !53 | 6 `d02f923` !60 | 7 `d02f923` +!62 | 8 +!62 +!63 | 9 +!62 +!63, stem fix |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `H_die_in_getinfo` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | e0 2.2s |
| `H2_die_in_getinfo_wait` | **HANG** | e0 5.3s (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | e0 1.4s | e0 1.4s | e0 1.5s |
| `H3_getinfo_prompt_iter` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | e0 0.8s | e0 0.8s | e0 0.9s |
| `AT_evt_prompt_wait` | **HANG** | mixed: 1 HANG, 1 exit | e0 0.7s | **HANG** | **HANG** | **HANG** | e0 0.7s | e0 0.7s | e0 0.8s |
| `AT_evt_prompt_iter` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | e0 0.8s | e0 0.8s | e0 0.9s |
| `AT_evt_hang_qr_blocked` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | e0 7.4s | e0 2.8s |
| `H4_getinfo_hang_qr_blocked` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | e0 7.4s | e0 2.7s |
| `CC_qr_prompt` | e0 0.8s | e0 0.8s (2/2) | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.9s |
| `GC_qr_prompt` | n/a (no death) | e0 0.8s (2/2) | e0 0.8s | e0 0.7s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.9s |
| `AT_qr_prompt` | e0 0.9s | e0 0.9s (2/2) | e0 0.9s | e0 0.9s | e0 0.9s | e0 0.9s | e0 0.9s | e0 0.9s | e0 1.0s |
| `CC_qr_hang_evt_blocked` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | e0 7.4s | e0 2.9s |
| `GC_qr_hang_evt_blocked` | n/a (no death) | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | e0 7.4s | e0 2.9s |
| `AT_qr_hang_evt_blocked` | **HANG** | **HANG** (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | e0 7.4s | e0 3.0s |
| `F_die_creating` | **HANG** | e0 9.3s (2/2) | e0 9.3s | e0 9.3s | e0 9.3s | e0 9.3s | e0 2.3s | e0 2.3s | e0 2.4s |
| `G_die_idle` | **HANG** | e0 8.4-8.5s (2/2) | **HANG** | **HANG** | **HANG** | **HANG** | e0 4.5s | e0 4.5s | e0 4.6s |
| `J_die_modules_running` | e0 3.2s | e0 2.7s (2/2) | e0 2.7s | e0 3.2s | e0 3.2s | e0 3.2s | e0 2.0s | e0 2.0s | e0 2.0s |
| `Q_die_at_end` | n/a (no death) | n/a (no death) (2/2) | n/a (no death) | e0 2.2s | e0 2.2s | e0 2.2s | e0 2.2s | e0 2.2s | e0 2.3s |
| **hangs per run**, of the moments that can occur | 11 of 14 | 9, 8 of 16 | 10 of 16 | 11 of 17 | 11 of 17 | 11 of 17 | 6 of 17 | 1 of 17 | 0 of 17 |

`G_die_idle` on `3c23d89` (column 1) hung in this run and in the two other
full runs of that tree (E1, `runs/history/fires.txt`), but it ended in 4
of 40 repeats of the scenario alone: see "A second race" below.

## Table B: today's trees, after the merges

| Moment | 10 `6e6e3e24` | 11 `6e6e3e24`, stem `8d9a1241` | 12 `f817b30d` | 13 `477f2da5` | 14 `477f2da5`, stem `8d9a1241` |
| --- | --- | --- | --- | --- | --- |
| `H_die_in_getinfo` | **HANG** | e0 2.7s | **HANG** | **HANG** (4/4) | e1 2.1-2.2s (4/4) |
| `H2_die_in_getinfo_wait` | **HANG** | e0 2.2s | e1 1.4s | e1 1.4s (4/4) | e1 1.4-1.5s (4/4) |
| `H3_getinfo_prompt_iter` | **HANG** | e0 3.0s | e1 0.7s | e1 0.7-0.8s (4/4) | e1 0.8-0.9s (4/4) |
| `AT_evt_prompt_wait` | **HANG** | e0 1.7s | e1 0.7s | e1 0.7s (4/4) | e1 0.7-0.8s (4/4) |
| `AT_evt_prompt_iter` | **HANG** | e0 3.2s | e1 0.8s | e1 0.8s (4/4) | e1 0.8-0.9s (4/4) |
| `AT_evt_hang_qr_blocked` | **HANG** | e0 2.7s | **HANG** | e1 7.3-7.4s (4/4) | e1 2.7-2.9s (4/4) |
| `H4_getinfo_hang_qr_blocked` | **HANG** | e0 2.6s | **HANG** | e1 7.3-7.5s (4/4) | e1 2.6-2.7s (4/4) |
| `CC_qr_prompt` | e0 0.8s | e0 0.8s | e1 0.8s | e1 0.7-0.9s (4/4) | e1 0.8-0.9s (4/4) |
| `GC_qr_prompt` | e0 0.8s | e0 0.9s | e1 0.8s | e1 0.7-0.9s (4/4) | e1 0.8-0.9s (4/4) |
| `AT_qr_prompt` | e0 0.9s | e0 0.9s | e1 0.9s | e1 0.8-1.0s (4/4) | e1 0.9-1.0s (4/4) |
| `CC_qr_hang_evt_blocked` | **HANG** | e0 2.8s | **HANG** | e1 7.3-7.4s (4/4) | e1 2.8-2.9s (4/4) |
| `GC_qr_hang_evt_blocked` | **HANG** | e0 2.8s | **HANG** | e1 7.3-7.4s (4/4) | e1 2.8-2.9s (4/4) |
| `AT_qr_hang_evt_blocked` | **HANG** | e0 2.9s | **HANG** | e1 7.4s (4/4) | e1 2.9-3.0s (4/4) |
| `F_die_creating` | e0 9.3s | e0 9.4s | e1 2.2s | e1 2.3s (4/4) | e1 2.3-2.4s (4/4) |
| `G_die_idle` | **HANG** | **HANG** | e1 4.4s | e1 3.4-4.5s (4/4) | e1 4.5-4.6s (4/4) |
| `J_die_modules_running` | e0 3.3s | e0 3.2s | e1 1.9s | e1 2.0s (4/4) | e1 2.0-2.1s (4/4) |
| `Q_die_at_end` | e0 2.3s | e0 2.2s | e1 2.1s | e1 2.2-2.3s (4/4) | e1 2.2-2.3s (4/4) |
| **hangs per run**, of 17 (all can occur) | 11 | 1 | 6 | 1, 1, 1, 1 | 0, 0, 0, 0 |


## Table S: the patch series and the alternative design

| Moment | S1 `07ae9a9` | S2 `07ae9a9`, stem fix | S3 `e842f99` (fork main) | S4 P `ba99e59` | S5 P `ba99e59`, stem fix | S6 `3536731` | S7 `3536731`, stem `8d9a1241` | S8 path 2 prototype |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `H_die_in_getinfo` | **HANG** | e1 2.2s | **HANG** | **HANG** (3/3) | e1 2.1s (3/3) | **HANG** | e1 2.0s | e1 1.0s |
| `H2_die_in_getinfo_wait` | e1 1.3s | e1 1.5s | e1 1.4s | e1 1.4s (3/3) | e1 1.4s (3/3) | e1 1.4s | e1 1.3s | e1 1.0s |
| `H3_getinfo_prompt_iter` | e1 0.8s | e1 0.9s | e1 0.8s | e1 0.7-0.8s (3/3) | e1 0.8-0.9s (3/3) | e1 0.8s | e1 0.7s | e1 0.8s |
| `AT_evt_prompt_wait` | e1 0.7s | e1 0.8s | e1 0.7s | e1 0.7s (3/3) | e1 0.7-0.8s (3/3) | e1 0.7s | e1 0.7s | e1 0.7s |
| `AT_evt_prompt_iter` | e1 0.8s | e1 0.8s | e1 0.8s | e1 0.8s (3/3) | e1 0.8-0.9s (3/3) | e1 0.8s | e1 0.7s | e1 0.8s |
| `AT_evt_hang_qr_blocked` | e1 7.3s | e1 2.9s | e1 7.4s | e1 7.3-7.4s (3/3) | e1 2.8s (3/3) | e1 7.4s | e1 2.7s | e1 1.8s |
| `H4_getinfo_hang_qr_blocked` | e1 7.3s | e1 2.6s | e1 7.3s | e1 7.3-7.4s (3/3) | e1 2.6-2.7s (3/3) | e1 7.4s | e1 2.5s | e1 1.5s |
| `CC_qr_prompt` | e1 0.8s | e1 0.8s | e1 0.8s | e1 0.8s (3/3) | e1 0.9s (3/3) | e1 0.8s | e1 0.8s | e1 0.8s |
| `GC_qr_prompt` | e1 0.7s | e1 0.9s | e1 0.8s | e1 0.8-0.9s (3/3) | e1 0.8-0.9s (3/3) | e1 0.8s | e1 0.8s | e1 0.8s |
| `AT_qr_prompt` | e1 0.9s | e1 0.9s | e1 0.9s | e1 0.9s (3/3) | e1 0.9-1.0s (3/3) | e1 0.9s | e1 0.9s | e1 0.9s |
| `CC_qr_hang_evt_blocked` | e1 1.7s | e1 1.9s | e1 1.8s | e1 1.8s (3/3) | e1 1.8-1.9s (3/3) | e1 1.8s | e1 1.7s | e1 1.8s |
| `GC_qr_hang_evt_blocked` | e1 1.7s | e1 1.8s | e1 1.8s | e1 1.8s (3/3) | e1 1.8s (3/3) | e1 1.8s | e1 1.8s | e1 1.8s |
| `AT_qr_hang_evt_blocked` | e1 1.8s | e1 2.0s | e1 1.9s | e1 1.9s (3/3) | e1 1.9-2.0s (3/3) | e1 1.9s | e1 1.9s | e1 1.9s |
| `F_die_creating` | e1 2.3s | e1 2.4s | e1 2.3s | e1 2.3s (3/3) | e1 2.3-2.5s (3/3) | e1 2.2s | e1 2.3s | e1 2.3s |
| `G_die_idle` | e1 4.5s | e1 4.6s | e1 4.5s | e1 4.5s (3/3) | e1 4.5-4.6s (3/3) | e1 4.5s | e1 4.4s | e1 4.5s |
| `J_die_modules_running` | e1 1.9s | e1 2.0s | e1 2.0s | e1 1.9-2.0s (3/3) | e1 2.0-2.1s (3/3) | e1 2.0s | e1 1.9s | e1 2.0s |
| `Q_die_at_end` | e1 2.2s | e1 2.2s | e1 2.2s | e1 2.1-2.2s (3/3) | e1 2.2-2.3s (3/3) | e1 2.1s | e1 2.1s | e1 2.2s |
| **hangs per run**, of 17 (all can occur) | 1 | 0 | 1 | 1, 1, 1 | 0, 0, 0 | 1 | 0 | 0 |


## Table E: cross-checks (earlier runs of the same trees)

Earlier runs of the same trees (first published here), and the new run of `d02f923` with the published emulator (E6). The files, by column:

- E1 to E5: `runs/history-earlier/sweep-<tree>.txt` (2026-11-30 to 2026-12-01, `--jobs 4`, a copy of the published emulator plus three `X_` scenarios);
- E6: `runs/history/hist.d02f923.s182.death.txt`;
- E7, two runs: `runs/history-earlier/sweep-d02f923.txt` (as E1 to E5) and `runs/today/d02f923.s182.death.txt` (the newer copy of the emulator; `runs/README.md`, `today/`);
- E8: `runs/today/main6e6e.s182.death.txt` (the newer copy).

All copies have the same 17 `@death` scenarios, so the same moments cannot occur on the same trees.

| Moment | E1 `3c23d89` | E2 `629df73` | E3 `992621a` | E4 `2eb2a1a` | E5 `2227bd6` | E6 `d02f923` (new run) | E7 `d02f923` (earlier) | E8 `6e6e3e24` (earlier) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `H_die_in_getinfo` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `H2_die_in_getinfo_wait` | **HANG** | e0 5.3s | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `H3_getinfo_prompt_iter` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `AT_evt_prompt_wait` | **HANG** | e0 0.7s | e0 0.7s | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `AT_evt_prompt_iter` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `AT_evt_hang_qr_blocked` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `H4_getinfo_hang_qr_blocked` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `CC_qr_prompt` | e0 0.9s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.7s | e0 0.7-0.8s (2/2) | e0 0.7s |
| `GC_qr_prompt` | n/a (no death) | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.7s | e0 0.8s (2/2) | e0 0.8s |
| `AT_qr_prompt` | e0 0.9s | e0 0.9s | e0 1.0s | e0 0.8s | e0 0.8s | e0 0.8s | e0 0.9s (2/2) | e0 0.9s |
| `CC_qr_hang_evt_blocked` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `GC_qr_hang_evt_blocked` | n/a (no death) | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `AT_qr_hang_evt_blocked` | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `F_die_creating` | **HANG** | e0 9.4s | e0 9.5s | e0 9.3s | e0 9.3s | e0 9.3s | e0 9.3s (2/2) | e0 9.3s |
| `G_die_idle` | **HANG** | e0 8.5s | **HANG** | **HANG** | **HANG** | **HANG** | **HANG** (2/2) | **HANG** |
| `J_die_modules_running` | e0 3.2s | e0 2.7s | e0 2.7s | e0 3.2s | e0 3.2s | e0 3.2s | e0 3.1-3.2s (2/2) | e0 3.2s |
| `Q_die_at_end` | n/a (no death) | n/a (no death) | n/a (no death) | e0 2.1s | e0 2.2s | e0 2.2s | e0 2.1-2.2s (2/2) | e0 2.2s |
| **hangs per run**, of the moments that can occur | 11 of 14 | 8 of 16 | 10 of 16 | 11 of 17 | 11 of 17 | 11 of 17 | 11, 11 of 17 | 11 of 17 |


## The race on `629df73`: `AT_evt_prompt_wait`

In the first `@death` run on `629df73` (column 2, first file),
`AT_evt_prompt_wait` hung; in the earlier run of 2026-12-01 (table E), in
the second run and in a third (`runs/history/fires.txt`) it ended. Repeated
on 2026-12-02 with the published emulator:

| Tree | How | Result | File |
| --- | --- | --- | --- |
| `629df73` | `@death`, `--jobs 2`, two runs | 1 of 2 HANG | `runs/history/hist.629df73.s182.death.txt`, `...death.r2.txt` |
| `629df73` | `@death` with `--keep`, `--jobs 2`, a third run (one of the eleven `fires.txt` runs, 21:44 to 22:05 UTC) | exit 0 after 0.7 s | `runs/history/fires.txt` |
| `629df73` | the scenario 20 times, `--jobs 2` | 1 of 20 HANG, 19 exit 0 after 0.6-0.7 s | `runs/history/race.629df73.AT_evt_prompt_wait.x20.jobs2.txt` |
| `629df73` | the same again (20 times, `--jobs 2`), made while this bundle was checked (2026-12-02 20:15 UTC) | 0 of 20 HANG, 20 exit 0 after 0.7-0.8 s | `runs/history/race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt` |
| `629df73` | the scenario 10 times, `--jobs 1` | 0 of 10 HANG | `runs/history/race.629df73.AT_evt_prompt_wait.x10.txt` |
| `992621a` | the scenario 10 times, `--jobs 1` | 0 of 10 HANG | `runs/history/race.992621a.AT_evt_prompt_wait.x10.txt` |

In both hangs the queue reader waits for stem's msg lock in `get_circuit()`
(`GETINFO circuit-status`, the request !33 added before `close_circuit()`),
stem's event thread waits for the reply to its `ATTACHSTREAM`, and stem's
reader thread waits in `_close` for the event thread. The reader's
`is_alive()` check still returned True: Tor had exited, but stem had not
noticed yet. (The fake Tor dies on the first `ATTACHSTREAM` and never
answers it, so the probe's report that sends the reader into `get_circuit()`
comes after Tor's exit.) So the count "8 right after !33" (published) is 8
or 9, of the 16 moments that can occur there, depending on timing: an
`is_alive()` check before a request without a time limit leaves a window.
More runs would be needed for a rate; 2 of 53 here (2 of 43 with two
scenarios at a time, 0 of 10 one at a time).

## A second race, on `3c23d89`: `G_die_idle`

`G_die_idle` hung in all three full `@death` runs on `3c23d89` (column 1,
E1, `runs/history/fires.txt`). Repeated alone on 2026-12-03 with the
published emulator, stem 1.8.2, Python 3.13.18, Ubuntu 24.04.5 and
`--keep`:

| How | Result | File |
| --- | --- | --- |
| 10 times, `--jobs 1` | 10 HANG | `runs/history/race.3c23d89.G_die_idle.x10.txt` |
| 10 times, `--jobs 2` | 8 HANG, 2 exit 0 after 3.8 s | `runs/history/race.3c23d89.G_die_idle.x10.jobs2.txt` |
| 10 times, `--jobs 2`, again | 9 HANG, 1 exit 0 after 3.6 s | `runs/history/race.3c23d89.G_die_idle.x10.jobs2.r2.txt` |
| 10 times, `--jobs 1`, again | 9 HANG, 1 exit 0 after 3.6 s | `runs/history/race.3c23d89.G_die_idle.x10.r2.txt` |

So it ended in 4 of 40 (3 of 20 two at a time, 1 of 20 one at a time),
each time with `traceback: stem.SocketClosed`. Each hang shows two queue
reader threads waiting for a message and an empty `other:` line (the main
thread, which has returned and waits at exit: LEARNINGS.md L4.1).

Why: the fake Tor exits 2 s after the first module's last EXTENDCIRCUIT,
and that module's circuits 4 and 5 never complete. Before !36 exitmap
starts the second module at once, with its own Manager queue and queue
reader, and never removes the first module's listener, so both modules
start a probe for each circuit of the second module (`probes=13` for 8
built circuits) and both readers close it when their probe reports. The
files kept with `--keep` (not in this bundle) show the rest. In the 36 hangs
both readers closed the last circuit before the fake Tor exited: in
`faketor.log` the first `CLOSECIRCUIT 10` came 28 to 53 ms before "dying as
requested", the second 26 to 52 ms. The readers then waited on the queue, as
circuits 4 and 5 never build or fail and so the scan never ends. In the 4
runs that ended, the second module had started late (in `exitmap.log` its
`EventHandler`, which starts a Manager process, took 0.10 to 0.43 s instead
of at most 0.013 s), so the last reports came after Tor's exit: both readers
died of the uncaught `stem.SocketClosed` from `close_circuit()` (two
tracebacks in `output.txt`), and as the main thread had returned, no
non-daemon thread was left. Unlike the race on `629df73`, a late report here
ends a scan that otherwise hangs.

On `992621a` a late report would end `G_die_idle` too: its reader stops
when `is_alive()` is false after a message (`git show
992621a:src/eventhandler.py`, lines 230-252). That was seen only with the
start of the second module's Manager delayed on purpose by 0.3 s, in a
check not in this bundle (3 of 3 ended on `992621a`, 3 of 3 on
`3c23d89`). In 20 repeats two at a time on 2026-12-03, also not in this
bundle, the second module never started late on `992621a`, and all 20
hung.

## gk's own #61 steps (`GK_steps`)

gk's steps to reproduce #61 (GitLab exitmap#61, note 3330854): one exit, a
5 s sleep before `attach_stream()` (gk's test patch), and Tor killed by hand
during that sleep. Emulated with `emulator-current/run.py --gk-sleep
GK_steps` (the fake Tor exits 2.5 s after the first EXTENDCIRCUIT, during
the sleep). Stem 1.8.2, one run per tree on 2026-12-02 (19:22-19:25 UTC),
except P (two runs per stem on 2026-12-01).

| Tree | What | Result | Where the main thread or reader is stuck |
| --- | --- | --- | --- |
| `3c23d89` | before !33 | **HANG** | queue reader in `close_circuit()` (the spot of gk's instrumented log) |
| `629df73` | !33 | e0 2.8s | |
| `992621a` | !35 | e0 2.8s | |
| `ba34476` | the last merge before !36 | e0 2.8s | |
| `2eb2a1a` | !36 | **HANG** | main thread in `remove_event_listener()` <- `shutdown()` |
| `2227bd6` | !53 | **HANG** | the same, at the first line of `shutdown()` |
| `d02f923` | !60 | **HANG** | the same |
| `6e6e3e24` | + !61 | **HANG** | the same |
| `f817b30d` | + !62 | e1 2.7s | |
| `477f2da5` | today | e1 2.8s | |
| `3536731` | `phase1-upstream` | e1 2.7s | |
| `ba99e59` (P) | MR A to MR D | e1 2.8s (2/2 with 1.8.2; 2/2 with `maint` `0782931d`) | |

Files: `runs/gk-steps/gk.<tree>.s182.txt`, `gk.P-ba99e59.*.txt`. This is what
1aeo's public note on !62 (2026-12-02, note 3506551) summarises: "exitmap
exits after !33 (dead-controller check) and !35 (removed queue timeout), but
hangs again from my !36 (queue and shutdown) on, in
`remove_event_listener()`."

## Other results on the same trees

`@normal` (14 published scenarios), stem 1.8.2. The probes that ran to their
end, where upstream and the series differ:

| Scenario | `d02f923` | `6e6e3e24` | `477f2da5` | `3536731` |
| --- | --- | --- | --- | --- |
| `N_failed` (10 exits, 2 fail) | 6 | 6 | 6 | 8 |
| `N_two_modules` | 14 | 14 | 14 | 17 |
| `N_three_modules` | 13 | 13 | 13 | 14 |
| `N_reject` | 6 | 6 | 6 | 8 |
| `N_badmodule` | exit 0 | exit 0 | exit 0 | exit 1 |
| `N_firsthop`, `N_exitfile`, `N_setupexc` | exit 0 | exit 1 | exit 1 | exit 1 |

Files: `runs/today/d02f923.s182.normal.txt`, `main6e6e.s182.normal.txt`,
`main477f.pub.s182.normal.txt`; `rerun/results/477f.s182.normal.txt`,
`3536.s182.normal.txt`. Upstream stops waiting for one running probe per
failed circuit (LEARNINGS.md L5.1); `N_nodesc` varies with exitmap's shuffle
of the exits and is left out.

`@bound` (`run.py`'s `--idle-timeout 5` changes nothing on upstream, which
has no limit), stem 1.8.2: on `477f2da5` `B_stuck` and `B_killed` still
HANG with the main thread in `wait()`, and
`B_stuck_failed` ends after 3.4 s with 6 probes, cutting off a healthy one
(`runs/today/main477f.pub.s182.bound3.txt`). On P every `@bound` and
`@extra` scenario ends (`runs/series/P.s182.bound5.r1.txt`; `X_lock_killed`
and `X_teardown_raises` exit 1 by design).

Python 3.14 and 3.15 (default start method forkserver), `@normal`, stem 1.8.2:

| Tree | Python | Result | File |
| --- | --- | --- | --- |
| `477f2da5` | 3.14.6 | 10 of 14 HANG with `probes=0`; the 4 others end before any circuit | `runs/today/main477f.pub.py314.normal.txt`, `py314_pickle_line.txt` |
| `d02f923` | 3.14.6 | 13 of 17 HANG (newer copy, 3 more scenarios) | `runs/python314/d02f923-314.s182.normal.txt` |
| `6e6e3e24` | 3.15.0b4 | the same 13 of 17 HANG | `runs/python314/main6e6e-315b4.s182.normal.txt` |
| `d02f923` | 3.13.18, forkserver forced | the same failure | `runs/python314/sweep-d02f923-forkserver-on-3.13.txt` |
| `ba99e59` (P, requests fork) | 3.14.6 | 19 of 19 end as under fork | `runs/python314/P-314.s182.normal.txt` |
| `ba99e59` without the fork request | 3.14.6 | 19 of 19 end; every module without destinations exits 1, `probes=0` | `runs/python314/Pnf-314.s182.normal.txt` |
| `ba99e59` (P) | 3.15.0b4 | 19 of 19 end | `runs/python314/P-315b4.s182.normal.txt` |
| `ba99e59` (P) | 3.14.6, `@death` | as on 3.13: 1 HANG (`H_die_in_getinfo`) | `runs/python314/P-314.s182.death.txt` |

What a probe inherits without fork: `runs/python314/setup_state_extract.txt`.

## How to reproduce a column

`RERUN.md` section 2 sets up the names used here: one exitmap clone,
`~/rerun/exitmap` (github.com/1aeo/exitmap with all its branches, plus
upstream's `main` fetched as the remote `upstream`), a worktree `wt-<commit>`
next to it for each tree, Python with stem 1.8.2, a stem checkout at
`8d9a1241` (`stem`), the published emulator (`$EMU`) and
`emulator-current/` (`$NEW`, section 3.2). Where each tree comes from:

- upstream exitmap (https://gitlab.torproject.org/tpo/network-health/exitmap,
  `main`): `3c23d89`, `629df73`, `992621a`, `2eb2a1a`, `2227bd6`,
  `d02f923`, `6e6e3e24`, `f817b30d`, `477f2da5`, and `54ab27e` (the filed
  head of !63, merged as it was);
- github.com/1aeo/exitmap only: `9b3f83f` (the filed head of !62, before
  its rebase) and `07ae9a9`, reachable from the branch
  `claude/gallant-newton-bdte6o`; `e842f99`, the fork's `main` (also
  reachable from that branch); `ba99e59` and `3536731`, on
  `phase1-upstream`.

Make the worktrees once (section 2 already made `wt-d02f923`,
`wt-6e6e3e24`, `wt-f817b30d`, `wt-2ac29b2e`, `wt-477f2da5` and
`wt-3536731`):

    cd ~/rerun
    for c in 3c23d89 629df73 992621a 2eb2a1a 2227bd6 9b3f83f 07ae9a9 e842f99 ba99e59; do
        [ -d wt-$c ] || git -C exitmap worktree add --detach ../wt-$c $c
    done
    git -C exitmap worktree add --detach ../wt-9b3f83f-54ab27e 9b3f83f
    git -C wt-9b3f83f-54ab27e cherry-pick --no-commit 54ab27e     # !62 and !63 as filed

Then one command per column, from `~/rerun` (`--stem stem` is stem with
the fix, `8d9a1241`; without it the venv's stem 1.8.2 runs):

    python3 $EMU --exitmap wt-3c23d89 --jobs 2 @death                       # 1
    python3 $EMU --exitmap wt-629df73 --jobs 2 @death                       # 2
    python3 $EMU --exitmap wt-992621a --jobs 2 @death                       # 3
    python3 $EMU --exitmap wt-2eb2a1a --jobs 2 @death                       # 4
    python3 $EMU --exitmap wt-2227bd6 --jobs 2 @death                       # 5
    python3 $EMU --exitmap wt-d02f923 --jobs 2 @death                       # 6
    python3 $EMU --exitmap wt-9b3f83f --jobs 2 @death                       # 7
    python3 $EMU --exitmap wt-9b3f83f-54ab27e --jobs 2 @death               # 8
    python3 $EMU --exitmap wt-9b3f83f-54ab27e --jobs 2 --stem stem @death   # 9
    python3 $EMU --exitmap wt-6e6e3e24 --jobs 2 @death                      # 10
    python3 $EMU --exitmap wt-6e6e3e24 --jobs 2 --stem stem @death          # 11
    python3 $EMU --exitmap wt-f817b30d --jobs 2 @death                      # 12
    python3 $EMU --exitmap wt-477f2da5 @death                               # 13
    python3 $EMU --exitmap wt-477f2da5 --jobs 2 --stem stem @death          # 14
    python3 $NEW --exitmap wt-07ae9a9 --jobs 2 @death                       # S1
    python3 $NEW --exitmap wt-07ae9a9 --jobs 2 --stem stem @death           # S2
    python3 $NEW --exitmap wt-e842f99 --jobs 2 @death                       # S3
    python3 $NEW --exitmap wt-ba99e59 --jobs 2 @death                       # S4
    python3 $NEW --exitmap wt-ba99e59 --jobs 2 --stem stem @death           # S5
    python3 $EMU --exitmap wt-3536731 --jobs 2 @death                       # S6
    python3 $EMU --exitmap wt-3536731 --jobs 2 --stem stem @death           # S7

S8, the path-2 prototype, is not published and cannot be repeated. The
cherry-pick of column 8 gives the `src/` of `2ac29b2e`, the merge of !63
(`diff -r wt-9b3f83f-54ab27e/src wt-2ac29b2e/src` prints nothing), and
`wt-9b3f83f` has the `src/` of `f817b30d`; only `bin/exitmap` differs, by
!61. For columns 9, S2 and S5 ("stem fix"), `--stem stem` runs the same
stem code (see "How to read a cell"). The races and gk's steps:
`RERUN.md` 3.10 and 3.9. To see which moments can occur on a tree, add
`--keep DIR` and read the last line of each `DIR/*/faketor.log`
(`RERUN.md` 3.8).

Budget: a hang costs 25 s; a tree with 11 hangs takes about 2.5 minutes with
`--jobs 2`. Keep `--jobs` at 1 or 2: a busy machine changes timing-dependent
results, as the races show.

## What these tables do not show

- They are not the Tor network. No published measurement round reports a Tor
  death during a scan (round 5 states it for its 136 debug-level scans:
  `review/exitmap/production/README.md`, round 5 item 7), so none of these
  moments has been observed there by us; gk reported Tor dying on their
  scanner (#61, `data/gitlab/quotes.json` Q07 and Q08).
- One run per cell, except where `(n/m)` says otherwise. The published
  emulator README's summary counts are from at least five runs per row.
- A cell `n/a (no death)` is a moment that cannot occur on that tree, not a
  death that exitmap survived; show it as "no death" in any chart.
- The fake Tor dies in a few chosen ways. A Tor that stops answering without
  closing the connection is not among the 17 (it is `T8_*` in
  `runs/signals/`, run with `sig_run.py`).
