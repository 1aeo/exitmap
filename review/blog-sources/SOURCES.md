# Sources

Where every claim of `LEARNINGS.md` comes from, and the list of public
sources the bundle uses. State: 2026-12-02 (UTC).

## What is public, and where

| Source | Where | Notes |
| --- | --- | --- |
| Upstream exitmap | https://gitlab.torproject.org/tpo/network-health/exitmap (`main` = `477f2da5` since 2026-12-02 13:40:30 UTC) | clone it for `git show`, `git grep`, `git archive` |
| Upstream stem | https://gitlab.torproject.org/tpo/network-health/stem (`maint` = `8d9a1241` since 12:10:29 UTC) | PyPI's newest release is 1.8.2: https://pypi.org/pypi/stem/json |
| Tor | https://gitlab.torproject.org/tpo/core/tor, tag `tor-0.4.9.15` | tor#41412 (second reports since 0.4.9.14); tor#41204 is not readable anonymously |
| The fork on GitHub | https://github.com/1aeo/exitmap | branches below; check with `git ls-remote https://github.com/1aeo/exitmap` |
| Review branch | `claude/gallant-newton-bdte6o` at `f79dfaf` (2026-12-02 11:58:56 UTC): folder `review/` | published before the merges of 2026-12-02; its status lines are out of date |
| Patch series | `phase1-upstream` at `3536731` | 17 commits on `6e6e3e24`; the messages explain MR A to MR E |
| The fork's code | `main` at `e842f99` | upstream `d02f923` plus 22 commits (the series as of 2026-11-26/27, mr17, mr18, three fork-only commits, the port of mr19) |
| Python docs | https://docs.python.org/3/library/multiprocessing.html#contexts-and-start-methods | start methods; https://docs.python.org/3/library/threading.html#threading.excepthook for `SystemExit` in threads |
| The GitLab record as data | `data/gitlab/` in this bundle | anonymous GETs; see its README |

The other GitHub branches of the fork (all but `main`, `phase1-upstream`
and the review branch; `master` and `upstream/*` among them) were not
reviewed for privacy, and some name a domain of the user's services;
`upstream/mr-a-*` to `upstream/mr-e-*` have nothing to do with MR A to
MR E: do not use them. Nor the fork's own module
`src/modules/dnshealth.py` (on `main` and in the review branch's tree): its
defaults name a domain of the user's services and an IP address.

## Commits cited

Upstream exitmap (author dates, UTC):

| Commit | Date | Subject or role |
| --- | --- | --- |
| `e422bfd` | 2013-12-04 | Add an event handler class. |
| `cd18ff2` | 2014-07-25 | Improve control over subprocesses. |
| `95698a1` | 2014-09-02 | Close circuits once they are no longer used. |
| `c9cd2aa` | 2016-03-29 | Serialize calls to check_finished(). |
| `a9f6091` | 2016-03-29 | Tell probe() what destinations it can connect to via each exit. |
| `4d678bc` | 2020-09-01 | Adds initial Python3 support |
| `b7e9ef3` | 2022-09-27 | merge of !16 ("Delete tor's temporal directories on exit") |
| `3c23d89` | 2025-06-16 | Merge branch 'bug_60_v2' into 'main' |
| `629df73` | 2026-01-27 | Terminate when controller is not alive (!33) |
| `992621a` | 2026-03-02 | chg: Catch queue empty exception and (!35) |
| `626f237` | 2026-03-03 | Fix memory leak: replace Manager().Queue() with multiprocessing.Queue (!36) |
| `ba34476` | 2026-03-04 | merge of !40, the last merge before !36 |
| `2eb2a1a` | 2026-03-09 | merge of !36 |
| `2227bd6` | 2026-03-10 | Move event listener removal to start of shutdown (#67) (!53) |
| `c9e9676` | 2026-05-19 | Avoid logging error on acceptable exceptions (!60) |
| `d02f923` | 2026-08-05 | merge of !60 |
| `6e6e3e24` | 2026-12-01 | merge of !61 |
| `f817b30d` | 2026-12-02 | merge of !62 |
| `2ac29b2e` | 2026-12-02 | merge of !63 |
| `477f2da5` | 2026-12-02 | merge of !66 (upstream `main`) |

On github.com/1aeo/exitmap (author dates, UTC; "review" = reachable from the
review branch):

| Commit | Where | Date | Subject or role |
| --- | --- | --- | --- |
| `9b3f83f` | review | 2026-11-26 | Terminate scan early when Tor controller disconnects (!62 as filed on `d02f923`) |
| `54ab27e` | review | 2026-11-26 | Bound queue-reader shutdown in EventHandler (!63 as filed on `d02f923`) |
| `07ae9a9` | review | 2026-11-26 | Close Tor controller when --first-hop is absent from consensus (the tip of the 17-patch series before the rebuild) |
| `cf8a081` | review | 2026-11-28 | Count nothing once the scan of a module is over (mr18; the base of the path-2 prototype) |
| `2e4e15a` | review | 2026-11-28 | Send each socket's name to the queue only once (mr17, #46) |
| `697c1e9` | review | 2026-11-29 | Count only our own circuits, and each only once (mr19 on `d02f923`) |
| `ffdda25` | `main` | 2026-11-28 | fork(stats): attribute early circuit failures |
| `e842f99` | `main` | 2026-11-29 | Count only our own circuits, and each only once (the fork's port of mr19) |
| `f402c77` | `phase1-upstream` | 2026-11-26 | Terminate scan early when Tor controller disconnects (!62) |
| `d738df9` | `phase1-upstream` | 2026-11-26 | Bound queue-reader shutdown in EventHandler (!63) |
| `82de85c` | `phase1-upstream` | 2026-11-29 | Count only our own circuits, and each only once (MR A) |
| `f6b8c67` | `phase1-upstream` | 2026-12-01 | Request the fork start method for module processes (MR B) |
| `e7516a0` | `phase1-upstream` | 2026-11-27 | Do not fork module processes while a log message is written (MR B) |
| `dd0bbba` | `phase1-upstream` | 2026-12-01 | Report module processes which cannot start, and exit with 1 (MR B) |
| `2aa3a22` | `phase1-upstream` | 2026-12-01 | Stop waiting for module processes which never report back (MR C) |
| `dde2b17` | `phase1-upstream` | 2026-11-26 | Fix scan completion accounting in EventHandler (MR C) |
| `a43ee82` | `phase1-upstream` | 2026-12-01 | Do not hang at exit on module processes or the queue's feeder (MR D) |
| `efcbd11` | `phase1-upstream` | 2026-12-01 | End the scan when the thread reading from the IPC queue is gone (MR D) |
| `ba99e59` | `phase1-upstream` | 2026-12-01 | Do not wait for Tor or the queue reader after an exception (MR D; tree = P) |
| `bf9077f` | `phase1-upstream` | 2026-12-01 | Let the user set the time after which wait() gives up (MR E; tree = P+opt) |
| `48a2385`, `79be90d`, `598332e` | `phase1-upstream` | 2026-11-26 | copies of !64, !65, !66 |
| `3f8e4d6` | `phase1-upstream` | 2026-11-26 | Track and log failed circuits by exit relay fingerprint (mr12) |
| `3536731` | `phase1-upstream` | 2026-11-26 | Add --reliable-first-hop option using filtered guard selection (mr11; the tip) |

stem: `fa2aeb91` (2012-02-19, "Async event handling for BaseController"),
`0782931d` (`maint` before the fix), `afb81f63` (the fix, authored
2026-11-27), `8d9a1241` (`maint` with the fix), `5ef6911f` (merge of stem!4).

Tor at `tor-0.4.9.15`: `src/core/or/circuitstats.c` lines 775-790
(`circuit_build_times_mark_circ_as_measurement_only()`: FAILED event, then
purpose MEASURE_TIMEOUT); `src/core/or/circuituse.c` about line 1459
(`circuit_predict_and_launch_new()` skipped while DisablePredictedCircuits
is set); `src/core/or/conflux_pool.c` about lines 1495 and 1537
(`unlinked_circuit_closed()` -> `conflux_launch_leg()`);
`src/feature/control/control_cmd.c` line 817 (`origin_circuit_init(
intended_purpose, 0)` for `EXTENDCIRCUIT 0`).

stem 1.8.2 lines (as released on PyPI): `stem/control.py` 614 (msg lock),
663 (reply queue), 860-862 (the join in `_close()`), 929 and 934
(`setDaemon(True)`), 958-964 (the reader hands out `SocketClosed`),
1071-1074 (SIGHUP listener), 3253 (`remove_event_listener()`), 4040
(`_handle_event()` holds the listener lock); `stem/socket.py` 192 (`close()`
takes the send lock), 229, 290-293 (the reader closes under the send lock).

## Published review files used

All under `review/` at `f79dfaf`. Do not copy these lines:

- a local scratch path: lines 1 to 3 of the four `death_*.txt` files, lines
  3, 8 and 11 of `snippet_mr05.snip1.out` and `snippet_up.snip1.out`, line 1
  of `mr18/results/mutate18.txt`;
- commit e-mail addresses: `phase1-review-report.md` lines 191, 550 to 571,
  1066 to 1071 and 1228; `stem/README.md` lines 202 and 246;
  `mr18/README.md` line 11; `torsocks/README.md` line 9; line 2 of each
  `.patch` file; line 10 or 11 of each `gitlab/*/submitted.md`;
- names of AI models or coding tools: `phase1-review-report.md` lines 560
  and 1305, `stem/README.md` line 207 (README.md of this bundle, "Rules for
  the blog");
- deployment details (cron runs and their durations, sub-scans, the wrapper
  and its watchdog, settings such as `CircuitBuildTimeout`, exits per scan,
  deployed commits and dates): in `production/README.md`, `evidence.md` and
  the round briefs, and in `mr19/README.md` lines 42, 73 (also a scratch
  folder), 92 to 94 and 107 and `mr19/mr-description.md` line 9.

`emulator/data/cached-consensus` and `cached-descriptors` hold contact lines
of directory authorities and relay operators (upstream's test data).
`stem/README.md` lines 192 and 209 refer to gk with a gendered pronoun:
write "they". The held parts of `stem/` are listed in README.md of this
bundle, "Rules for the blog".

| File | Used for |
| --- | --- |
| `README.md` | what is on the review branch; patch names to GitLab numbers |
| `exitmap/phase1-review-report.md` | the superseding note of 2026-12-02 (read it first), findings, the outside review, how it was checked |
| `exitmap/phase1-upstream-issue-drafts.md` | issue texts (sections 2, 3, 5, 6, 7), with the corrections in the note above |
| `exitmap/emulator/` | the published emulator and its README (scenarios, expected results) |
| `exitmap/gitlab/mr03-mr05-results/` | the four `@death` runs of columns 6 to 9, the private-network runs, #71's snippets |
| `exitmap/gitlab/mr01/` ... `mr10/` | the texts as filed |
| `exitmap/production/README.md`, `evidence.md` | the only allowed source of Tor-network numbers (aggregates); both also describe the fork's deployment: use the numbers, not those details |
| `exitmap/production/round2.md` ... `round6.md` | the briefs (round 6: brief only, no published results); they describe the deployment (wrapper, schedule, settings): do not copy those details |
| `exitmap/mr18/`, `exitmap/mr19/`, `exitmap/torsocks/`, `exitmap/repro/` | the late-report guard, MR A, #46, fork while logging |
| `stem/issue.md`, `stem/merge_request.md`, `stem/README.md` | stem#11 and stem!11 as written; the fix, its cost, how it was checked |
| `stem/reproduce_*.py`, `stem/scenarios/` | reproducers and scenarios of the stem bug; use only those that `RERUN.md` section 5 names |

## Not public, or public only through this bundle

| What | Where | How to treat it |
| --- | --- | --- |
| Run outputs behind [bundle] claims | `runs/`, `rerun/results/` in this bundle | public with this bundle; reproducible from public inputs (RERUN.md) |
| The newer emulator | `emulator-current/` in this bundle | public with this bundle |
| The path-2 prototype | not in the bundle | its runs are in `runs/path2/`; the code is not published; ask the user |
| Session notes (history of hangs, plan, failure-mode catalogue, design) | not in the bundle | claims from them are marked [reported] |
| Four further stem issue drafts | not in the bundle | HOLD until filed |
| Round 6 | not available | left out unless its results are published in `review/exitmap/production/README.md` and the user agrees |
| Raw production logs and the server agent's reports | not in the bundle | never use; only the published aggregates |

## Claims, one row each

Generated from `LEARNINGS.md` (the start of each claim, its source and its
status): 168 claims; the ID L11.7 is not used. The full text is in
`LEARNINGS.md` under the same ID. The three fenced commands of
`LEARNINGS.md` (L4.13, L4.20, L9.4) are not copied here; their rows say
"command: see LEARNINGS.md" with the claim ID.

| ID | Claim (start) | Source | Status |
| --- | --- | --- | --- |
| L0.1 | gk's weekly DNS reports became spotty in autumn 2025 and stopped after 2025-10-27. gk opened #61 ... | GL #61 (description: "On 2025-10-27 we got a success mail but nothing afterwards." and "So, it's spotty."). | public |
| L0.2 | gk suspected Tor dying under a running scan, and wrote on 2026-01-26: "I think what happens ... | GL #61 note_3330817. | public |
| L0.3 | The hang is a deadlock inside stem: when Tor goes away, stem's reader thread waits for ... | RB:review/stem/issue.md "Cause"; GL stem#11. | public |
| L0.4 | Four changes merged in 2026 touched these paths (!33 and !35 by juga, !36 and !53 ... | RB:review/stem/README.md "Questions the maintainers may ask"; B:runs/history/ (`fires.txt` for the moments that can occur); MATRIX.md, "Which moments can occur on which tree". | public for 8/10/11; bundle for the rest |
| L0.5 | Two small exitmap merge requests and one stem merge request end all 17 emulated deaths together: ... | RB:review/exitmap/gitlab/mr03-mr05-results/ death_up.txt, death_mr03.txt, death_both.txt, death_both_stemfix.txt; GL stem!11 description; B:rerun/results/. | public |
| L0.6 | gk merged !61 to !66 and stem!11 on 2026-12-01 and 2026-12-02. stem!11 is not in a ... | GitLab API (TIMELINE.md); https://pypi.org/pypi/stem/json; B:runs/today/. | public; bundle for the run |
| L0.7 | Along the way the work found counting bugs that end scans too early or never: a ... | sections 5 and 6. | public |
| L0.8 | Python 3.14 changed the default start method on Linux from fork to forkserver. Upstream exitmap then ... | P1U:f6b8c67; section 7. | public; bundle for the runs |
| L0.9 | Five more merge requests (MR A to MR E) and mr17 are prepared on `phase1-upstream` and ... | RB:review/README.md; P1U:3536731; README.md of this bundle. | public |
| L1.1 | exitmap starts its own Tor and owns it (`take_ownership=True`). | UP:d02f923 `src/exitmap.py:87`. | public |
| L1.2 | For every circuit Tor reports as built, exitmap starts one module process ("probe") with `multiprocessing.Process`, from ... | UP:d02f923 `src/eventhandler.py:428-429` (`proc.daemon = True`, `proc.start()`). | public |
| L1.3 | A probe connects through Tor's SOCKS port. Tor holds each new stream unattached (`__LeaveStreamsUnattached`) until exitmap ... | UP:d02f923 `src/exitmap.py:81`; RB:review/exitmap/emulator/README.md "What the fake tor implements". | public |
| L1.4 | Four threads matter (code of UP:d02f923): 1. the main thread: `main()` -> `run_module()` -> `iter_exit_relays()`, which ... | UP:d02f923 `src/eventhandler.py`, `src/exitmap.py`; RB:review/stem/issue.md "Cause" (thread names). | public |
| L1.5 | stem's two threads are daemon threads. exitmap's queue reader was not a daemon thread until !63. | `STEM:control.py:929`, `:934` (`setDaemon(True)`); UP:d02f923 `src/eventhandler.py:226` (`daemon = False`); UP:477f2da5, same line (`daemon = True`). | public |
| L1.6 | Every stem request goes through `msg()`. It takes `_msg_lock`, sends, and waits for the reply in ... | `STEM:control.py:614` and `:663`. | public |
| L1.7 | Three exitmap threads send requests. The main thread sends `EXTENDCIRCUIT` (via stem's `new_circuit()`) and, at the ... | RB:review/exitmap/emulator/README.md "The 17 scenarios in which Tor goes away"; thread lines in RB:review/exitmap/gitlab/mr03-mr05-results/death_up.txt. | public |
| L1.8 | So a thread with a request "waits behind" another thread's request: it waits for the msg ... | RB:review/exitmap/emulator/README.md ("Waits behind it"). | public |
| L1.9 | The IPC queue is a `multiprocessing.Queue` since !36 (2026-03-09); before, it was a `Manager().Queue()` proxy. Producers: ... | UP:d02f923 `src/eventhandler.py`, `src/torsocks.py`; UP:626f237 (!36). | public |
| L1.10 | There is one consumer, the queue reader. It pairs each socket with Tor's STREAM event and ... | P1U:efcbd11 message ("Without the thread reading from the IPC queue, no stream of a module process can be attached to its circuit, as only that thread learns which circuit a connection belongs to, and no module process is counted when it reports back."). | public |
| L1.11 | `check_finished()` ends a module's scan when all circuits are built or failed (`failed + successful == ... | UP:d02f923 `src/eventhandler.py:291-333`. | public |
| L1.12 | The rule `finished >= successful - failed` dates from 2014 (UP:cd18ff2, "Improve control over subprocesses", 2014-07-25). ... | `git show cd18ff2` in a clone of upstream; P1U:dde2b17 message. | public |
| L2.1 | When Tor closes the control connection (it died, was restarted, or was sent `QUIT`), stem's reader ... | RB:review/stem/issue.md "Cause"; GL stem#11. | public |
| L2.2 | So an event listener that, at that moment, waits for the send lock, for a reply ... | GL stem#11 "Summary" and "Cause". | public |
| L2.3 | No listener of the application is needed: stem's own listener for SIGHUP takes the send lock ... | GL stem#11 "Cause". | public |
| L2.4 | In exitmap the whole chain looks like this: stem's event thread, inside exitmap's callback, waits for ... | thread lines in RB:review/exitmap/gitlab/mr03-mr05-results/death_up.txt (redact the first three lines if you copy that file: they hold a scratch path); for the main thread in `close()`, GL stem#11 "Cause" (`main stem/socket.py:192 close`). | public |
| L2.5 | The join that causes it dates from 2012 (stem commit `fa2aeb91`). stem's `maint` (`0782931d`) hung with ... | GL stem#11 "Summary". | public |
| L2.6 | stem#11 says: "I think this is the hang of tpo/network-health/exitmap#61." gk's instrumented stem pointed to `close_circuit()` ... | GL stem#11; GL #61 note_3326414, note_3330817; RB:review/stem/README.md "The bug" ("the log there fits, but there is no thread dump from those runs"). | public |
| L2.7 | stem!11 lets the reader thread wait for the event thread at most `EVENT_THREAD_JOIN_TIMEOUT = 1.0` seconds ... | GL stem!11; `git -C stem grep -n EVENT_THREAD_JOIN_TIMEOUT 8d9a1241 -- stem/control.py` (lines 301, 867, 877); RB:review/stem/README.md "The fix". | public |
| L2.8 | Size: `stem/control.py` 19 lines changed (+18, -1), of them five lines of code; a 48-line integration ... | `git -C stem diff --stat 0782931d 8d9a1241` (`stem/control.py \| 19`, `base_controller.py \| 48`); RB:review/stem/README.md "The fix". | public |
| L2.9 | Why one second: no wait at all fixes the hang but breaks an immediate reconnect whenever ... | RB:review/stem/README.md "Why one second" and "Questions the maintainers may ask". | public |
| L2.10 | It adds one deadlock that current stem does not have. It needs four things at once: ... | RB:review/stem/README.md "The cost"; RB:review/stem/reproduce_reconnect.py; B:rerun/results/ stem-reconnect-*.txt. | public |
| L2.11 | It announces "connection closed" earlier when a listener call is long: with a 2 s listener ... | RB:review/stem/README.md "The cost". | public |
| L2.12 | 35 scripted scenarios, 994 runs per stem tree: all against a fake Tor on a socket ... | GL stem!11 description ("Tested"). | public |
| L2.13 | Killing a real Tor at a random moment, with a listener that asks Tor on every ... | GL stem!11 ("Not covered") for the 13 of 480; for the 43 of 43 only, RB:review/stem/README.md "How it was checked" (the reviewer's rerun on current stem; its count with the fix is held: README.md of this bundle, "Rules for the blog"). | public |
| L2.14 | The new integration test fails after 10 s on unmodified `maint` and passes in 1 s ... | GL stem!11 ("Test"). | public |
| L2.15 | Rerun on 2026-12-02 with stem 1.8.2 against `maint` `8d9a1241`: `reproduce_kill.py` (kills a real offline Tor while ... | B:rerun/results/stem-kill-*.txt, stem-quit-*.txt, notor-5b-*.txt, withtor-5b-*.txt; RERUN.md section 5. | bundle |
| L2.16 | gk merged stem!11 into `maint` on 2026-12-02 at 12:10:29 UTC (merge commit `8d9a1241`, head `afb81f63`); stem#11 ... | GitLab API `/api/v4/projects/2128/merge_requests/11` (merged_at, merge_commit_sha); B:data/gitlab/timeline.tsv, inventory.tsv (`closed_with`). | public |
| L2.17 | No release has it. The newest tag is 1.8.3 (2024-02-08); the newest version on PyPI is ... | https://pypi.org/pypi/stem/json; `git -C stem for-each-ref refs/tags`; `git -C stem show maint:stem/__init__.py`. | public |
| L2.18 | exitmap names stem without a version (`requirements.txt`, `pyproject.toml`), so a fresh install gets 1.8.2, without the ... | UP:477f2da5 `requirements.txt`, `pyproject.toml`. | public |
| L2.19 | How the maintainers describe stem's maintenance, in their words: gk on stem!1 (2023-07-10): "We are essentially ... | GL stem!1 note_2920748; GL stem!7 note_3435509; GL #67 note_3364687. Do not infer reasons for the missing release. | public |
| L2.20 | stem#11 lists, in its section "Known, and not covered by that fix", four related lock problems, ... | GL stem#11; GL stem#11 note_3506656. | public, except the drafts |
| L2.21 | HOLD. The four further stem problems: until they are filed, write only what stem#11 and stem!11 ... | README.md of this bundle, "Rules for the blog" and "Ask the user first". | rule |
| L3.1 | `RB:review/exitmap/emulator/` holds a fake Tor (`faketor/tor`, a small Python program) and a driver (`run.py`) that runs ... | RB:review/exitmap/emulator/README.md "What the fake tor implements". | public |
| L3.2 | It is not Tor. It builds no circuit, passes no data, contacts no relay, and its ... | RB:review/exitmap/emulator/README.md. | public |
| L3.3 | Groups: 17 `@death` scenarios (the fake Tor exits at a chosen moment), 14 `@normal`, 10 `@bound`. ... | RB:review/exitmap/emulator/README.md, run.py. | public |
| L3.4 | The 17 moments differ in two ways: which of the three requesting threads has a request ... | RB:review/exitmap/emulator/README.md table "The 17 scenarios in which Tor goes away". | public |
| L3.5 | A newer copy of the emulator (`emulator-current/` in this bundle) adds 23 scenarios (among them a ... | B:emulator-current/README.md. | bundle |
| L3.6 | Every count in this table, with times, exit statuses and the file behind it, is in ... | MATRIX.md; for that cell RB:review/exitmap/emulator/README.md "Expected results", row 2 ("upstream main \| fixed \| 1 \| 16 \| G_die_idle", each row run at least five times). | public for the `d02f923` rows and the published summary counts; bundle for the others |
| L3.7 | !62 (#70) ended 5 of the 11 hangs on `d02f923`. `G_die_idle`: no thread is inside stem; ... | RB:review/exitmap/gitlab/mr03-mr05-results/ death_up.txt and death_mr03.txt; P1U:f402c77 message; GL !62. | public |
| L3.8 | !62 also cut `F_die_creating` from 9.3 s to 2.3 s: `d02f923` requested every remaining circuit after ... | death_up.txt, death_mr03.txt; P1U:f402c77 message; GL #61 note_3286040. | public |
| L3.9 | With !62 alone, 6 hang. In one (`H_die_in_getinfo`) the main thread is already inside a request. ... | death_mr03.txt thread lines; B:rerun/results/f817.s182.death.txt. | public |
| L3.10 | !63 (#71) makes the queue reader a daemon thread; `shutdown()` joins it for at most 5 ... | death_both.txt; P1U:d738df9 message; GL !63; B:rerun/results/ 477f.s182.death.txt. | public |
| L3.11 | With the stem fix as well, the same five end after 2.6 to 3.0 s because ... | death_both_stemfix.txt; B:rerun/results/477f.s8d9a.death.txt. | public |
| L3.12 | In the three `*_qr_hang_evt_blocked` moments, the fake Tor reports a circuit exitmap did not ask for, ... | RB:review/exitmap/emulator/README.md ("Waits behind it"); B:runs/series/P.s182.main.r1.txt. | public; bundle |
| L3.13 | !61 alone does not make a Tor death exit with 1: on `6e6e3e24` the six moments ... | B:rerun/results/6e6e.s182.death.txt, 477f.s182.death.txt; P1U:f402c77 message ("return 1 from main() rather than running the remaining modules"). | bundle; public for the code |
| L3.14 | Tor exits 0.5 s after the first EXTENDCIRCUIT, while stem's event thread waits 1 s for ... | RB:review/exitmap/gitlab/mr03-mr05-results/death_both.txt; B:runs/today/main477f.pub.s182.death.txt. | public |
| L3.15 | No exitmap check can help here: the main thread is already inside stem, past any `is_alive()` ... | B:rerun/results/477f.s8d9a.death.txt (2.1 s) and the other three runs of MATRIX.md column 14; B:runs/path2/efree.s182.death.txt; B:runs/signals/SIG_H_INT.s182.*.txt. | bundle |
| L3.16 | The stem fix alone, without !62 and !63, leaves `G_die_idle`: exitmap waits in its own `wait()`, ... | RB:review/exitmap/emulator/README.md "Expected results" (row "upstream main \| fixed \| 1 \| 16 \| G_die_idle"); B:rerun/results/ 6e6e.s8d9a.death.txt; death_both_stemfix.txt. | public |
| L3.17 | Upstream `main` `477f2da5` (after the merges of 2026-12-02), with the published emulator, Python 3.13.18: with stem ... | B:rerun/results/477f.s182.death.txt, 477f.s8d9a.death.txt; B:runs/today/main477f.pub.s182.death.txt, main477f.pub.s8d9a.death.txt, main477f.s182.death*.txt, main477f.s8d9a.death*.txt. | bundle |
| L3.18 | The same `main` still has the counting bug of L5.1 (`N_failed`: 6 of 8 probes) and ... | B:runs/today/main477f.pub.s182.normal.txt, main477f.pub.s182.bound3.txt. | bundle |
| L4.1 | Until 2026 exitmap did not handle a dead Tor. Depending on the thread that hit it: ... | `git show 95698a1` (2014, the reader's `close_circuit()`); `git show 3c23d89:src/eventhandler.py` (lines 122-125 and 228-231, the two `except` clauses; line 202, `daemon = False`); `git show 3c23d89:src/exitmap.py` (`run_module()` ends with `iter_exit_relays()`, line 452); stem 1.8.2 `control.py:929` and `:934` (`setDaemon(True)`); B:runs/history/hist.3c23d89.s182.death.txt, hist.629df73.s182.death.txt, hist.629df73.s182.death.r2.txt and hist.992621a.s182.death.txt (thread lines); B:runs/history/race.3c23d89.G_die_idle.*.txt (four batches of ten). | bundle; public for the code |
| L4.2 | On `3c23d89`, `CC_qr_prompt` and `AT_qr_prompt` "end" because the queue reader dies of an uncaught `stem.SocketClosed` ("Received ... | B:runs/history/hist.3c23d89.s182.death.txt; B:runs/history-earlier/sweep-3c23d89.txt; B:runs/history/fires.txt (the kept `faketor.log` of every moment on ten trees); RB:review/exitmap/ emulator/faketor/tor and run.py (the triggers); `git grep -n get_circuit <commit> -- src/` (no match at `3c23d89`) and L4.13's command (no `remove_event_listener` at `ba34476`). | bundle; public for the code |
| L4.3 | !33 (juga, `629df73`, "Closes #61", merged by gk on 2026-01-28 at 10:27 UTC) added `is_alive()` checks ... | GL !33; `git show 629df73:src/eventhandler.py` (lines 228-240). | public |
| L4.4 | It ended the emulated form of gk's one-exit reproduction (`GK_steps` exits 0 on `629df73`, L4.15). It ... | RB:review/stem/README.md ("8 right after !33"); B:runs/gk-steps/gk.629df73.s182.txt; B:runs/history/hist.629df73.s182.death.r2.txt (thread lines); B:runs/history-earlier/sweep-629df73.txt. | public for the count; bundle |
| L4.5 | A race: `AT_evt_prompt_wait` sometimes hangs on `629df73` too. On 2026-12-02, with the published emulator, it hung ... | B:runs/history/hist.629df73.s182.death.txt (thread lines), hist.629df73.s182.death.r2.txt, fires.txt, race.629df73.AT_evt_prompt_wait.x20.jobs2.txt, race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt, race.629df73.AT_evt_prompt_wait.x10.txt, race.992621a.AT_evt_prompt_wait.x10.txt; RB:review/exitmap/emulator/ run.py (`AT_evt_prompt_wait`: `hang("ATTACHSTREAM", 0)`) and faketor/tor (a SOCKS connection completes only after its `ATTACHSTREAM`); `git show 629df73:src/eventhandler.py` (lines 245-253); MATRIX.md "The race". | bundle |
| L4.6 | `H2_die_in_getinfo_wait` and `G_die_idle` ended on `629df73` only because the queue reader crashed of the uncaught `queue.Empty` ... | B:runs/history-earlier/sweep-629df73.txt (the reader's `_queue.Empty` traceback); B:runs/history/hist.629df73.s182.death.txt. | bundle |
| L4.7 | In their words: juga on !33: "The important part is the `break` inside `while True`, so ... | GL !33 note_3331355, note_3331368, note_3332573. | public |
| L4.8 | Our explanation of the "mystery" (ours, not theirs): no exception existed to print. The request never ... | L2.1; GL stem#11. | public; our reading |
| L4.9 | !33's code was `circ_id, sockname = self.queue.get(timeout=5)` with only `except EOFError`. The first 5 s without ... | `git show 629df73:src/eventhandler.py` (lines 236-239). | public |
| L4.10 | gk reported it on 2026-02-02 (#64): "However, while that does not affect a test for single ... | GL #64 (description), note_3357679; GL !35. | public |
| L4.11 | A plain `multiprocessing.Queue` raises the same `_queue.Empty`. Reproduce: `python3 -c 'import multiprocessing as m; m.Queue().get(timeout=0.2)'`. | the command. | public |
| L4.12 | !35 (`992621a`) fixed #64. It also brought back `G_die_idle` and `H2_die_in_getinfo_wait`, which `629df73` had ended only ... | B:runs/history/hist.992621a.s182.death.txt; B:runs/history-earlier/sweep-992621a.txt; `git show 992621a:src/eventhandler.py` (lines 237-238); GL #64 note_3357679. | bundle; public for the code and quote |
| L4.13 | !36 (1aeo, merged by gk on 2026-03-09 at 09:48 UTC) replaced the Manager queue and ended ... | `git grep` in a clone of upstream, with `ba34476` (no match) and `2eb2a1a` (four matches: `eventhandler.py` 329, 354, 358; `exitmap.py` 327) as `<commit>`; command: see LEARNINGS.md L4.13 | public |
| L4.14 | Two of them block when Tor dies while a callback uses the controller. `AT_evt_prompt_wait`, which ended ... | B:runs/history/hist.2eb2a1a.s182.death.txt; B:runs/history-earlier/ sweep-2eb2a1a.txt; B:runs/history/fires.txt. | bundle |
| L4.15 | gk's own #61 steps, emulated (one exit, gk's 5 s sleep before `attach_stream()`, Tor killed during ... | GL !62 note_3506551; gk's steps: GL #61 note_3330854; B:runs/gk-steps/ (scenario `GK_steps`, emulator-current `--gk-sleep`). | public; bundle for the runs |
| L4.16 | gk on !36 before merging: "@1aeo: I've been testing your patch for a while now." and ... | GL !36 note_3363353. | public |
| L4.17 | !53 (`2227bd6`, merged 2026-03-10) moved `remove_event_listener()` to the start of `shutdown()`, "so event callbacks don't race ... | GL !53; `git show 2227bd6` (message); B:runs/history/hist.2227bd6.s182.death.txt; P1U:ba99e59 message ("it only makes them fewer"). | bundle; public |
| L4.18 | !60 (juga, `c9e9676`, merged by gk on 2026-08-05) makes a module that raises, and a circuit ... | GL !60 note_3430611; `git show c9e9676`. | public |
| L4.19 | Before !36, `check_finished()` ended the scan with `sys.exit()` in whichever thread completed it. `SystemExit` in a ... | Python docs, `threading.excepthook` ("If exc_type is SystemExit, the exception is silently ignored."); `git show 626f237` (message and diff); GL !36 description (as edited on 2026-03-05), item 3; the scenario `N_two_modules` on `629df73` (`run.py --keep DIR --exitmap <629df73> N_two_modules`, then read `faketor.log` and `exitmap.log`). | public for the docs, the commit message and the description; reported for the emulated run |
| L4.20 | From 2014 to !36, every completed module run left one `/tmp/pymp-*` directory: `check_finished()` sent SIGTERM to ... | GL #64 note_3506547; two normal runs of `3c23d89` left 3 new directories, the same runs of `2eb2a1a` none (count `/tmp/pymp-*` before and after `run.py ... N_fakemod N_two_modules`); `git grep` at `ba34476`, the last merge before !36 (`active_children()` at lines 307 and 324, `teardown()` at 314-316 of `src/eventhandler.py`); command: see LEARNINGS.md L4.20 | public for the correction; reported for the count |
| L4.21 | !16 (merged 2022-09-27 at 09:13 UTC, a squash of petlix's !14 for #26) replaced `sys.exit(main())` with ... | `git diff b7e9ef3^1 b7e9ef3 -- bin/exitmap` in a clone of upstream. | public |
| L4.22 | juga had suggested that code in !14's review and added: "i'm not sure it actually exits ... | GL !14 note_2836110. | public |
| L4.23 | 1aeo reported it as #69 on 2026-11-28; !61 (+17/-4 in `bin/exitmap` and its test) was merged ... | GL #69, !61, !61 note_3506164; `git diff --shortstat d02f923 6e6e3e24`. | public |
| L4.24 | That !16 caused #69 is our reading of the diff in L4.21; no published text of ... | L4.21. | our reading |
| L4.25 | On the Tor network, when Tor did not finish bootstrapping within 300 s (4 of 44 ... | RB:review/exitmap/production/README.md, round 5 item 6. | public |
| L4.26 | gk's log of 2026-01-26 shows Tor dying while circuits were still being requested and a callback's ... | GL #61 note_3330817; MATRIX.md row `AT_evt_prompt_iter`; GL !62 note_3506551 ("the moment that matches your log of 2026-01-26 ... hangs before and after !33"). | public; bundle |
| L5.1 | `finished >= successful - failed` stops waiting for up to one running probe per failed circuit, ... | P1U:dde2b17 message. | public |
| L5.2 | Reproducer with one failed and one built circuit: "Scan finished after 0.0s with 0 of 1 ... | RB:review/exitmap/phase1-upstream-issue-drafts.md section 7; RB:review/exitmap/emulator/README.md table `@normal`; B:rerun/results/477f.s182.normal.txt, 3536.s182.normal.txt. | public; bundle |
| L5.3 | Tor network: without a build delay, 1 or 2 probes were lost in 6 of 16 ... | RB:review/exitmap/production/README.md round 5 item 4; P1U:dde2b17 message. | public |
| L5.4 | `new_circuit()` counts every BUILT or FAILED CIRC event. That includes Tor's own circuits (one-hop directory tunnels, ... | P1U:82de85c message; RB:review/exitmap/mr19/README.md. | public |
| L5.5 | MR A ignores the events of circuits whose purpose is not GENERAL or that carry build ... | P1U:82de85c message (last paragraph); the Tor source line. | public |
| L5.6 | Tor network: the one run of upstream `main` with `rtt` over 100 exits in round 1 ... | RB:review/exitmap/production/README.md round 1 item 2, round 5 item 3, and the superseding note; RB:review/exitmap/production/evidence.md (mr19). | public |
| L5.7 | The cost: a scan waits for its own last circuits instead of ending when the counts ... | RB:review/exitmap/production/README.md round 5 item 2. | public |
| L5.8 | Rerun on 2026-12-02: the reproducer `own_circuits.py` on `477f2da5` ends a scan while circuit 6 is still ... | B:rerun/results/own_477f.txt, own_3536.txt, mra-tests-*.txt; RB:review/exitmap/mr19/results/own_circuits.txt. | bundle |
| L5.9 | In 2021 gk wrote on #36: "Thus, full control over *all* circuits might be important for ... | GL #36 note_2749667; GL !12 note_2815609. | public; our reading |
| L5.10 | When Tor creates a circuit and then rejects the EXTENDCIRCUIT (reply 551), `iter_exit_relays()` counts the error ... | RB:review/exitmap/phase1-review-report.md, section "The outside review"; P1U:82de85c and P1U:dde2b17 messages; emulator-current scenario `X_reject551_slow8`; B:runs/series/P.s182.bound5.r1.txt (line 33: `X_reject551_slow8 ... probes=8`). | public; bundle for the emulated count |
| L5.11 | When `wait()` gives up, it counts pending circuits as failed and silent probes as finished. A ... | RB:review/exitmap/mr18/README.md, results/ctrlz_*.txt; P1U:2aa3a22 message. | public |
| L5.12 | A FAILED event that stem handles before `controller.new_circuit()` returns cannot be attributed to an exit. On ... | RB:review/exitmap/phase1-review-report.md finding 11 and "How this was checked"; `git show ffdda25` (branch `main` of 1aeo/exitmap). | public |
| L5.13 | `_Torsocket.__init__` wraps an entry of PySocks' class-level `_proxy_negotiators` dict, so each new socket wraps the previous ... | RB:review/exitmap/torsocks/README.md, mr-description.md; `git show 2e4e15a` (branch `mr17/send-queue-once` on the review branch's history). | public |
| L5.14 | Tor network (`rtt`, 100 exits, 3 scans each, both sides on top of our other patches, ... | RB:review/exitmap/production/evidence.md (mr17); RB:review/exitmap/torsocks/results/privnet_tally.txt. | public |
| L5.15 | gk on #46 in 2023: "Thanks for the great analysis. I think you are correct in ... | GL #46 note_2901015, note_2976536, note_2973022. | public |
| L6.1 | CircuitBuildTimeout counts only from a circuit's first cell, once the connection to the first hop is ... | P1U:2aa3a22 message ("Why ten minutes"); RB:review/exitmap/phase1-review-report.md superseding note. | public |
| L6.2 | Observed on the Tor network: circuits without a single hop failed with CHANNEL_CLOSED 134 s and ... | RB:review/exitmap/production/evidence.md (mr16); RB:review/exitmap/production/README.md round 3 item 2 and round 4 item 5. | public |
| L6.3 | Predicted circuits and prebuilt conflux sets come from `circuit_predict_and_launch_new()`, which is skipped while `DisablePredictedCircuits` is set ... | the Tor source; UP:d02f923 `src/exitmap.py:309`; RB:review/exitmap/mr19/README.md. | public |
| L6.4 | Since Tor 0.4.9.14, a circuit whose first hop does not answer within CircuitBuildTimeout may be reported ... | the Tor source; RB:review/exitmap/mr19/README.md; RB:review/exitmap/production/README.md round 3 item 4; tor#41412. | public |
| L6.5 | gk wondered why Tor died more often than in the past, and filed the underlying Tor ... | GL #61 note_3330821 (quote only that sentence, as in data/gitlab/quotes.json Q08), note_3333810. | public |
| L6.6 | No published round reports a Tor death during a scan; round 5 states it for its ... | RB:review/exitmap/production/README.md round 5 item 7. | public |
| L7.1 | Python's default start method on Linux was fork up to 3.13 and is forkserver since 3.14; ... | https://docs.python.org/3/library/multiprocessing.html#contexts-and-start-methods. | public |
| L7.2 | Without fork, Python pickles a process's arguments. A module without destinations (`dnsresolution`, `dnspoison`, `dnssec`, `rtt`) gets ... | P1U:f6b8c67 message; `git show d02f923:src/relayselector.py`. | public |
| L7.3 | Emulated on upstream `477f2da5` with Python 3.14.6 and stem 1.8.2: 10 of 14 normal scenarios hang ... | B:runs/today/ main477f.pub.py314.normal.txt, py314_pickle_line.txt; B:runs/python314/. | bundle |
| L7.4 | Modules with destinations still start, but without what their `setup()` prepared and without exitmap's logging configuration. ... | P1U:f6b8c67 message; B:runs/python314/ (the `X_setup_state*` lines). | public; bundle |
| L7.5 | MR B's fix requests fork in `bin/exitmap` where it is available, except on macOS, and warns ... | P1U:f6b8c67, P1U:dd0bbba; B:rerun/results/3536.py314.n2.txt, 3536.macemu.*.txt. | public; bundle |
| L7.6 | Side finding: the console script in `pyproject.toml` fails at import ("No module named 'src'"), so `bin/exitmap` ... | P1U:f6b8c67 message. | public |
| L7.7 | Upstream CI tests Python 3.10 to 3.13 only (`.gitlab-ci.yml` at UP:477f2da5). DocB wrote on stem!7 (2026-11-25): ... | UP:477f2da5 `.gitlab-ci.yml`; GL stem!7 note_3502796. | public; the 3.15 beta default: reported |
| L7.8 | With fork, exitmap forks every probe from stem's event thread. If another thread is writing a ... | P1U:e7516a0 message; RB:review/exitmap/repro/forklog.py, exitmap_forklog.py. | public |
| L7.9 | Standalone loop: 20 of 20 forked processes blocked on Python 3.10 to 3.13. Emulated scans with ... | RB:review/exitmap/phase1-review-report.md decision 1 and finding 5; RB:review/exitmap/phase1-upstream-issue-drafts.md section 5. | public; the scripts behind the emulated counts are not published |
| L7.10 | Not covered: writes that bypass logging handlers, such as the traceback Python prints when a thread ... | P1U:e7516a0 message (its first paragraph, "With the fork start method ...", and its last paragraph); RB:review/exitmap/production/README.md superseding note, item on finding 5 ("only with the fork start method, the default on Linux up to Python 3.13"). | public |
| L7.11 | At exit, `multiprocessing` terminates its daemonic children once more and then waits for each without a ... | P1U:a43ee82 message. | public |
| L7.12 | Emulated: a probe that ignores SIGTERM kept exitmap waiting at exit until it was killed from ... | P1U:a43ee82 message; B:rerun/results/3536.newemu.b5.txt (`Y_term_ignored`). | public; bundle |
| L7.13 | #71's third case (a module process terminated while its feeder held the queue's write lock, so ... | RB:review/exitmap/phase1-review-report.md superseding note (item on #71). | public |
| L7.14 | `tox` on `477f2da5`: 34 tests passed on Python 3.13 and on 3.14; upstream CI passed on ... | B:rerun/results/ tox-477f2da5-py313-py314.txt; GitLab pipeline 437040. | bundle; public |
| L8.1 | mr16 first gave up after 300 s without a message. The reasons given for 300 s ... | RB:review/exitmap/phase1-review-report.md superseding note. | public |
| L8.2 | The three longest waits on the Tor network whose logs were read (271.5, 270.8 and 260.9 ... | superseding note; RB:review/exitmap/production/README.md round 5 item 5. | public |
| L8.3 | Emulated: a last circuit built after 400 s was given up after 302.5 s with a ... | superseding note; P1U:2aa3a22 message; B:runs/series/ Popt.s182.real300.txt, P.s182.real.txt. | public; bundle |
| L8.4 | MR C uses 600 s: above Tor's one-stall worst case (about 471 s), and six times ... | P1U:2aa3a22 message; RB:review/exitmap/production/ README.md section 1 (the rule) and round 5 item 5. | public |
| L8.5 | The 300 s limit never gave up on the Tor network: 0 give-ups in 293 scans ... | RB:review/exitmap/production/README.md round 5 item 5 and round 3 item 1. | public |
| L8.6 | The price: a stuck scan ends 10 minutes after the last message, a healthy probe silent ... | P1U:2aa3a22 message. | public |
| L8.7 | Both restart with every message. #64's was 5 s on `queue.get()` in the reader thread, ran ... | P1U:2aa3a22 message ("Like the timeout which caused #64"). | public |
| L8.8 | MR E adds `--idle-timeout N` (or `idle_timeout = N` in the config file): whole numbers above ... | P1U:bf9077f message. | public |
| L8.9 | After the series: 0 when every module's scan ran to its end, by completion or by ... | P1U:dd0bbba, P1U:efcbd11, P1U:2aa3a22, P1U:f402c77 messages. | public |
| L8.10 | Ctrl-C sends SIGINT to the whole process group, Tor included, so Tor goes away just as ... | P1U:ba99e59 message. | public |
| L8.11 | Emulated with a reply delayed by 3 s and SIGINT at 2 s: exitmap hung in ... | P1U:ba99e59 message; RB:review/exitmap/phase1-review-report.md superseding note; B:runs/signals/SIG_INT_desc3.*.txt. | public; bundle |
| L8.12 | The code review found that the first version still waited 5 s for the reader after ... | P1U:ba99e59 message; B:runs/signals/sigint10/ (summaries). The "before" tree is a build-stage commit that was never published; the "after" tree is `ba99e59`. | public; bundle |
| L8.13 | On upstream `main` a SIGINT does not end a scan stuck in stem's deadlock while the ... | RB:review/exitmap/phase1-review-report.md superseding note (bullet on `timeout -s INT 8h`). | public |
| L8.14 | Rerun on 2026-12-02, with stem `maint` `8d9a1241` (the command in RERUN.md 3.7 passes `--stem stem`; the ... | B:rerun/results/sig-int-*.txt; B:runs/smoke/cur.sig.477f.txt. | bundle |
| L8.15 | Until a stem release has stem!11, `H_die_in_getinfo` (L3.14) still hangs on today's `main` with the stem ... | L3.17; https://pypi.org/pypi/stem/json. | bundle; public |
| L8.16 | Tor dies on its own between !62's `is_alive()` check and `remove_event_listener()` or `controller.close()` while a callback ... | P1U:ba99e59 message (last paragraph); GL #64 note_3506547 ("address most of that"). | inference |
| L8.17 | A Tor that stops answering but keeps the connection open blocks any stem request with `is_alive()` ... | P1U:ba99e59 message; B:runs/signals/T8_*.txt. | public; bundle |
| L8.18 | The lesson: an `is_alive()` check before a request without a time limit cannot close the window ... | L4.5, L8.16. | our reading |
| L9.1 | Path 1 is the series filed and planned: keep "check, then request" and add small fixes. ... | RB:review/README.md; P1U:3536731 (`git log --reverse 6e6e3e24..3536731`). | public |
| L9.2 | Five root causes behind every failure mode, as we summarised them: (a) stem's event thread is ... | session design notes (not published). | reported; our reading |
| L9.3 | Path 2 (prototype only): stem's event thread sends no request to Tor; the queue reader fetches ... | B:runs/path2/efree.s182.death.txt; session design notes. The prototype's code is not published. | bundle for the run; reported for the rest |
| L9.4 | Complexity, counted the same way on public commits (`check_finished_lock` blocks / `is_alive()` calls / `already_finished`): `6e6e3e24` ... | counted in a clone of 1aeo/exitmap with upstream fetched (re-run for this bundle; it prints `1 5 4 1 11 4 6 14 9`); command: see LEARNINGS.md L9.4 | public |
| L9.5 | Which path to take was the user's decision (1aeo, owner of the fork). Ask the user ... | README.md of this bundle. | rule |
| L10.1 | It showed in seconds which thread was stuck where, because `run.py` dumps every thread at a ... | RB:review/exitmap/emulator/README.md "How to read the output"; session verification notes. | public; reported for 890 |
| L10.2 | It cannot show real Tor timing, Tor's own circuits and second reports, or how often a ... | RB:review/exitmap/emulator/ README.md "What the fake tor implements"; RB:review/exitmap/mr19/README.md. | public |
| L10.3 | Scenario details matter. `N_nodesc` probes 6 or 7 exits upstream and 7 or 8 patched, depending ... | RB:review/exitmap/emulator/README.md table `@normal`. | public |
| L10.4 | mr16's first tests passed on 16 of 23 altered versions of the change, one of which ... | RB:review/exitmap/phase1-review-report.md finding 6 and "How this was checked"; RB:review/exitmap/mr18/results/mutate18.txt (line 1 holds a scratch path; redact if copied); RB:review/exitmap/mr19/results/ mutations.txt. | public |
| L10.5 | The review cut the 14 original patches from 1,653 added lines to 479. Examples: mr09 from ... | RB:review/exitmap/phase1-review-report.md "What the review changed". | public |
| L10.6 | An outside review raised six concerns; each was tested. A lock around mr16's give-up changed nothing ... | RB:review/exitmap/phase1-review-report.md, section "The outside review". | public |
| L10.7 | Every commit of `phase1-upstream` passed the unit tests on Python 3.10 to 3.13, 3.14.6 and 3.15.0b4; ... | RB:review/exitmap/phase1-review-report.md "How this was checked" (last bullet); session review notes. | public; reported for 55 |
| L10.8 | One machine, Tor 0.4.9.11, one directory authority and two relays, inside a network namespace with only ... | RB:review/exitmap/gitlab/mr03-mr05-results/ pn_creating.txt, pn_waiting.txt, privnet_death.py; RB:review/exitmap/torsocks/scripts/privnet.py. | public |
| L10.9 | Five measurement rounds ran from 2026-11-28 to 2026-12-01 on the fork's server from published briefs, with ... | RB:review/exitmap/production/README.md ("Rules for every run", round results); RB:review/exitmap/production/round2.md to round5.md (briefs; they describe the deployment: do not copy those details); RB:review/exitmap/production/evidence.md (intro). | public |
| L10.10 | They found a new upstream bug (L5.4), measured the silences at the end of scans (L8.2, ... | RB:review/exitmap/production/README.md "Not for upstream"; RB:review/exitmap/production/evidence.md. | public |
| L10.11 | Use only the published aggregates of these rounds. Round 6 is in progress and has no ... | README.md of this bundle, "Rules for the blog". | rule |
| L11.1 | Small merge requests, one issue each. gk on !34 (2026-03-02): "I think filing an issue and ... | GL !34 note_3357597, note_3361426; GL #68 note_3366223. | public |
| L11.2 | gk merged !61 to !66 and stem!11 locally, with a merge commit of the branch and ... | system notes of !61 to !66; `git log --first-parent main` in a clone of upstream; B:data/gitlab/inventory.tsv (column `merge_kind`). | public |
| L11.3 | Time from opening to merge: !61 3 d 8 h 35 min; !62 3 d 20 ... | GitLab API created_at and merged_at; B:data/gitlab/inventory.tsv. | public |
| L11.4 | gk has tried patches before merging them. On !36: "@1aeo: I've been testing your patch for ... | GL !36 note_3363353; GL !60 note_3430611. | public |
| L11.5 | Correct in public, with a new note, not by editing. 1aeo's #64 note of 2026-12-02: "A ... | GL #64 note_3506547; GL #67 note_3364597; GL stem#11 section "Not caused by !4, but its safety note missed the event thread". | public |
| L11.6 | Other public statements of ours that turned out false or imprecise (our verdicts): !36's description as ... | GL !36 description; GL #64 note_3361341, note_3506547; GL #21 note_3366142; L5.13 (`git show 2e4e15a`); for circuit `None`, `Attacher.prepare()` at UP:d02f923 (a stored partial `_attach()` called with `stream_id` only) [inference]; RB:review/exitmap/phase1-review-report.md superseding note. | public; our reading for the verdicts |
| L11.7 | not used. |  |  |
| L11.8 | Rules adopted after the corrections: call emulator numbers "emulated"; make no production claim without a log; ... | session plan (not published). | reported |
| L11.9 | gk's notes on the licence of an agent-written patch, on stem!4: "@1aeo: I assume your Cursor ... | GL stem!4 note_3365110, note_3366055. Whether and how the blog talks about tools is the user's choice. | public |
| L12.1 | Merged upstream: !61 (2026-12-01 16:41:45 UTC), !62 12:51:06, !63 13:02:03, !64 13:23:49, !65 13:29:34, !66 13:40:30 ... | GitLab API; TIMELINE.md. | public |
| L12.2 | Prepared, not filed: MR A (`82de85c`), MR B (`f6b8c67`, `e7516a0`, `dd0bbba`), MR C (`2aa3a22`, `dde2b17`), MR ... | P1U:3536731; RB:review/README.md. | public |
| L12.3 | Drafted, not filed: four stem issues (L2.20, L2.21). | GL stem#11 note_3506656 (gk's reply to the offer to file them). | public: the offer and gk's reply; the drafts are not |
| L12.4 | In progress, no published results: round 6 on the Tor network. | RB:review/exitmap/production/round6.md (the brief only; it describes the deployment: do not copy from it). | public |
| L12.5 | The published review texts on GitHub predate the merges of 2026-12-02; their status lines are out ... | RB:review/README.md ("gk merged !61 on 2026-12-01"). | public |

## Public GitLab items

The 50 items of the record (from `data/gitlab/inventory.tsv`), oldest relevance first as in the record. Times are UTC. Not listed: tpo/core/tor#41412 (https://gitlab.torproject.org/tpo/core/tor/-/issues/41412, "Circuit cross-cancellation can still blame channels", closed; according to `review/exitmap/mr19/README.md` its fix, in Tor 0.4.9.14, is why Tor now reports a timed-out circuit a second time; check the Tor changelog before you repeat that link) and tpo/core/tor#41204 (the underlying Tor issue gk filed, #61 note_3333810; 404 to anonymous readers on 2026-12-02, so do not describe its content).

| Ref | Title | Opened by | State | Opened (UTC) | Merged or closed (UTC) | Link |
| --- | --- | --- | --- | --- | --- | --- |
| #61 | DNS resolution check script does not report any relays with issues anymore | gk | closed | 2025-11-10 16:11 | 2026-01-28 10:27 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/61 |
| !33 | Terminate when controller is not alive | juga | merged | 2026-01-27 13:31 | 2026-01-28 10:27 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/33 |
| #62 | Stem WARNINGs show up since 2025-11-20 | gk | closed | 2026-01-13 08:59 | 2026-01-15 16:21 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/62 |
| #64 | Queue timeout breaks exitmap modules | gk | closed | 2026-02-02 07:45 | 2026-03-02 16:16 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/64 |
| !35 | chg: Catch queue empty exception and | juga | merged | 2026-03-02 15:55 | 2026-03-02 16:16 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/35 |
| !36 | Fix three bugs: race condition, regex warning, and memory leak | 1aeo | merged | 2026-03-03 07:12 | 2026-03-09 09:48 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/36 |
| #67 | "Error while receiving a control message (SocketClosed)" messages from stem | gk | closed | 2026-03-09 09:53 | 2026-03-11 08:39 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/67 |
| !53 | Move event listener removal to start of shutdown (#67) | 1aeo | merged | 2026-03-10 14:41 | 2026-03-10 14:58 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/53 |
| stem!4 | Fix SocketClosed log noise during close() | 1aeo | merged | 2026-03-10 14:38 | 2026-03-11 07:57 | https://gitlab.torproject.org/tpo/network-health/stem/-/merge_requests/4 |
| !60 | Avoid logging error on acceptable exceptions | juga | merged | 2026-06-25 09:29 | 2026-08-05 13:58 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/60 |
| #69 | bin/exitmap exits with status 0 after errors | 1aeo | closed | 2026-11-28 08:02 | 2026-12-01 16:41 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/69 |
| !61 | Preserve non-zero exit status and exceptions in bin/exitmap | 1aeo | merged | 2026-11-28 08:06 | 2026-12-01 16:41 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/61 |
| #70 | exitmap hangs or keeps creating circuits after the controller died | 1aeo | closed | 2026-11-28 15:57 | 2026-12-02 12:51 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/70 |
| !62 | Terminate scan early when Tor controller disconnects | 1aeo | merged | 2026-11-28 16:00 | 2026-12-02 12:51 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/62 |
| #71 | shutdown() can wait forever for the thread reading from the IPC queue | 1aeo | closed | 2026-11-28 15:57 | 2026-12-02 13:02 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/71 |
| !63 | Bound queue-reader shutdown in EventHandler | 1aeo | merged | 2026-11-28 16:01 | 2026-12-02 13:02 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/63 |
| #72 | An empty --exit-file makes exitmap scan all exit relays | 1aeo | closed | 2026-11-28 18:47 | 2026-12-02 13:23 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/72 |
| !64 | Do not scan all exit relays if the exit file is empty | 1aeo | merged | 2026-11-28 18:51 | 2026-12-02 13:23 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/64 |
| #73 | -e/--exit and -E/--exit-file do not accept lowercase fingerprints | 1aeo | closed | 2026-11-28 18:47 | 2026-12-02 13:29 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/73 |
| !65 | Accept lowercase fingerprints for -e/--exit and -E/--exit-file | 1aeo | merged | 2026-11-28 18:51 | 2026-12-02 13:29 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/65 |
| #74 | Boolean options in the config file are always true | 1aeo | closed | 2026-11-28 18:47 | 2026-12-02 13:40 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/74 |
| !66 | Parse boolean options from exitmaprc as booleans | 1aeo | merged | 2026-11-28 18:51 | 2026-12-02 13:40 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/66 |
| stem#11 | Controller deadlocks when tor disconnects while an event listener uses it | 1aeo | closed | 2026-11-28 04:38 | 2026-12-02 12:10 | https://gitlab.torproject.org/tpo/network-health/stem/-/issues/11 |
| stem!11 | Fix reader thread deadlock when tor disconnects | 1aeo | merged | 2026-11-28 04:43 | 2026-12-02 12:10 | https://gitlab.torproject.org/tpo/network-health/stem/-/merge_requests/11 |
| stem#12 | get_info memory leak | gk | opened | 2026-12-02 08:24 |  | https://gitlab.torproject.org/tpo/network-health/stem/-/issues/12 |
| stem#4 | Fix DeprecationWarning regarding `setDaemon()` | gk | opened | 2025-09-29 14:11 |  | https://gitlab.torproject.org/tpo/network-health/stem/-/issues/4 |
| stem#7 | stem tests fail with python 3.14 | anonticket | opened | 2026-07-02 12:11 |  | https://gitlab.torproject.org/tpo/network-health/stem/-/issues/7 |
| stem!7 | correct tests | DocB | merged | 2026-07-12 19:00 | 2026-07-15 15:30 | https://gitlab.torproject.org/tpo/network-health/stem/-/merge_requests/7 |
| stem!1 | add new line at the end of inner hs descriptor | trinity-1686a | closed | 2023-07-07 18:57 | 2023-07-10 09:01 | https://gitlab.torproject.org/tpo/network-health/stem/-/merge_requests/1 |
| stem!5 | CI: Replace deprecated apt-key with gpg --dearmor | 1aeo | merged | 2026-03-11 02:52 | 2026-03-11 07:33 | https://gitlab.torproject.org/tpo/network-health/stem/-/merge_requests/5 |
| #21 | Failed to attach stream because of unknown circuit | gk | closed | 2021-03-12 19:22 | 2026-11-26 19:35 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/21 |
| #26 | Remove temporal directories when exitmap exits | gk | closed | 2021-03-12 19:36 | 2022-09-27 09:13 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/26 |
| !14 | Updated bin/exitmap for solving issue 26 | petlix | closed | 2022-07-14 10:47 | 2022-09-27 09:15 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/14 |
| !16 | Delete tor's temporal directories on exit | juga | merged | 2022-09-27 09:13 | 2022-09-27 09:13 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/16 |
| #36 | exitmap hangs if it re-uses the data dir given with the -t argument and no consensus or new descriptors are downloaded | gk | closed | 2021-08-20 12:48 | 2022-06-22 17:18 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/36 |
| !12 | Remove tor config option that hangs bootstraping Tor | juga | merged | 2022-06-21 09:27 | 2022-06-22 17:18 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/12 |
| #45 | exitmap on macOS/Windows is busted | gk | closed | 2023-05-08 06:29 | 2023-05-16 07:26 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/45 |
| !21 | Wrap the exitmap binary main in an execution guard | art | merged | 2023-05-04 12:00 | 2023-05-15 17:49 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/21 |
| #46 | Support scanning multiple targets over the full exit list | art | opened | 2023-05-08 16:15 |  | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/46 |
| !1 | Initial Python3 support | kushal | merged | 2020-09-01 16:32 | 2020-11-23 16:26 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/1 |
| #22 | Log which circuits failed during scan | gk | opened | 2021-03-12 19:24 |  | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/22 |
| #28 | Exitmap fails when circuits are "overused" | gk | closed | 2021-03-12 19:39 | 2026-03-03 16:04 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/28 |
| #5 | exitmap breaks with stem > 1.8.3 | gk | closed | 2020-11-09 19:40 | 2026-03-04 08:18 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/5 |
| !40 | Replace DescriptorReader with stem.descriptor.parse_file() | 1aeo | merged | 2026-03-04 05:58 | 2026-03-04 08:18 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/40 |
| !34 | fix: DEBUG log_format - use logging.DEBUG constant and fix string concatenation | 1aeo | merged | 2026-02-24 08:23 | 2026-03-02 14:48 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/34 |
| #68 | dnsresolution: Add unique-per-relay DNS queries to avoid cached results | 1aeo | closed | 2026-03-11 05:58 | 2026-03-24 08:33 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/68 |
| !41 | Fix five Python 3 compatibility bugs | 1aeo | merged | 2026-03-05 05:27 | 2026-03-09 09:57 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/41 |
| !55 | Draft: chg: Warn on connection reset error | juga | closed | 2026-03-23 17:56 | 2026-03-25 08:23 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/55 |
| !57 | chg: Warn on connection reset error | juga | merged | 2026-03-24 16:22 | 2026-03-25 08:22 | https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/57 |
| #4 | Investigate circuit build errors in exitmap | gk | opened | 2020-11-08 22:09 |  | https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/4 |
