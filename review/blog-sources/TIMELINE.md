# Timeline (UTC)

Dated filings, merges, notes and experiments, with links. All times are UTC.
Merge times are GitLab's `merged_at`; commit dates are author dates
(`TZ=UTC git log --date=format-local:...`). The full list of 191 GitLab
events, each with its link, is `data/gitlab/timeline.tsv`.

Links: `#N` = https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/N,
`!N` = https://gitlab.torproject.org/tpo/network-health/exitmap/-/merge_requests/N,
`stem#N`, `stem!N` = the same under tpo/network-health/stem. Commits without a
project name are upstream exitmap commits; `P1U:` commits are on the branch
`phase1-upstream` of github.com/1aeo/exitmap; `RB` commits are on the branch
`claude/gallant-newton-bdte6o` of github.com/1aeo/exitmap.

## Before 2026: how the pieces got their shape

| When | What | Source |
| --- | --- | --- |
| 2012-02-19 | stem: "Async event handling for BaseController" (`fa2aeb91`). The join in `_close()` that stem#11 is about dates from here. | stem `git show fa2aeb91`; stem#11 "Summary" |
| 2013-12-04 | exitmap's first event handler: a Manager queue, a reader thread, one process per built circuit (`e422bfd`). | `git show e422bfd` |
| 2014-07-25 | "Improve control over subprocesses" (`cd18ff2`): the completion rule `finished >= successful - failed`; the reader becomes a non-daemon thread. | `git show cd18ff2` |
| 2014-09-02 | "Close circuits once they are no longer used" (`95698a1`): the queue reader calls `close_circuit()`. | `git show 95698a1` |
| 2016-03-29 | `check_finished_lock` (`c9cd2aa`); `UniversalSet`, a class defined inside `get_exits()` (`a9f6091`), which cannot be pickled. | `git show c9cd2aa a9f6091` |
| 2020-09-01 | Python 3 port (`4d678bc`, !1, merged 2020-11-23): the n-th connection of a probe is announced n times from here on (#46). | `git show 4d678bc`; RB:review/exitmap/torsocks/README.md |
| 2021-08-20 | #36 opened: bootstrap hangs with a reused data directory. | #36 |
| 2021-08-31 | dgoulet points at `__DisablePredictedCircuits` on #36. | #36 note_2749533 |
| 2022-06-22 | !12 merged: that option is set only after bootstrap. | !12; #36 |
| 2022-09-27 09:13 | !16 merged (for #26): `bin/exitmap` exits with 0 after every error from here on. | !16; `git diff b7e9ef3^1 b7e9ef3 -- bin/exitmap` |
| 2023-05-15 17:49 | !21 merged (art): main guard and a module-level `module_call()`, for spawn on macOS and Windows. | !21 |
| 2023-06-01 / 06-06 | stem 1.8.2 tagged / uploaded to PyPI (still the newest on PyPI on 2026-12-02). | stem tags; https://pypi.org/pypi/stem/json |
| 2024-02-08 15:31 | stem 1.8.3 tagged (never uploaded to PyPI). | stem tags |
| 2025-06-16 | `3c23d89`: the upstream code on which the #61 hangs happened. | `git show 3c23d89` |
| 2025-10-06 | gk's scanner logs 46 minutes of "could not be created" lines after Tor died. | #61 note_3286040 |
| 2025-11-10 16:11 | gk opens #61: weekly DNS reports stop arriving. | #61 |

## 2026, upstream

| When | What | Source |
| --- | --- | --- |
| 2026-01-15 16:20 | gk's instrumented stem points to `close_circuit()` ("Indeed we get stuck there it seems:"). | #61 note_3326414 |
| 2026-01-26 15:01-15:33 | gk: "I think what happens is Tor dying on us and the controller channel getting dysfunctional but `exitmap`/`stem` is not dealing with that scenario properly but just keeps hanging."; "I think we can work around that by checking `is_alive()` before sending our commands to the controller."; posts steps to reproduce (one exit, a 5 s sleep before `attach_stream()`, kill Tor). | #61 note_3330817, note_3330821, note_3330854 |
| 2026-01-28 10:27 | !33 (juga) merged; #61 closed with `629df73`. | !33; #61 |
| 2026-01-29 16:29 | gk files the underlying Tor issue as tor#41204 (not readable anonymously). | #61 note_3333810 |
| 2026-02-02 07:45 | gk opens #64: !33's queue timeout breaks network scans. | #64 |
| 2026-03-02 14:51 | gk on !34: "I think filing an issue and then providing a branch with all the commits might be the smoothest way forward." | !34 note_3357597 |
| 2026-03-02 16:16 | !35 (juga) merged; #64 closed. | !35; #64 |
| 2026-03-05 03:53 | 1aeo edits !36's description (opened 2026-03-03): it now calls !36 the "Root-cause fix for #64" and says cleanup "is bypassed" (corrected on 2026-12-02). | !36 system note 3361331; `data/gitlab/quotes.json` Q72 |
| 2026-03-05 03:58 | 1aeo's #64 note blames the Manager queue (corrected on 2026-12-02). | #64 note_3361341 |
| 2026-03-09 09:48 | !36 (1aeo) merged: plain queue, end of scan in the main thread, four waits without a limit. | !36; `git grep` in LEARNINGS.md L4.13 |
| 2026-03-09 09:53 | gk opens #67: SocketClosed messages after !36. | #67 |
| 2026-03-10 04:52 | 1aeo's #67 analysis: "No deadlock." (corrected in stem#11). | #67 note_3364597 |
| 2026-03-10 14:58 | !53 merged: listener removal moved to the start of `shutdown()`. | !53 |
| 2026-03-11 07:57 | stem!4 merged into stem `maint` (not released). | stem!4 |
| 2026-07-15 15:30 | stem!7 merged (tests for Python 3.14; stem#7 later reopened). | stem!7; stem#7 |
| 2026-08-05 13:58 | !60 (juga) merged (`d02f923`): a raising module and a circuit without descriptor report back. | !60 |
| 2026-11-25 09:59 | DocB: openSUSE plans Python 3.15 as default in Tumbleweed before Christmas 2026. | stem!7 note_3502796 |
| 2026-11-26 19:03-19:35 | 1aeo's #21 check-in; gk closes #21. | #21 note_3504112, note_3504152 |

## 2026-11-26 to 2026-12-02: this work

| When | What | Source |
| --- | --- | --- |
| 2026-11-26 to 27 | The upstream-bound patches are written, reviewed adversarially and ordered; the fork's `main` is rebased onto them (old state kept as tag `archive/pre-rebase-main-20261126`). | RB:review/exitmap/phase1-review-report.md; `git ls-remote --tags https://github.com/1aeo/exitmap` |
| 2026-11-27 10:14 | stem fix commit `afb81f63` authored. | stem `git show afb81f63` |
| 2026-11-28 04:38 / 04:43 | stem#11 and stem!11 filed. | stem#11; stem!11 |
| 2026-11-28 05:01 | First review snapshot on GitHub (RB `a645eee`): patches, review report, emulator, stem material. | `git log` of the review branch |
| 2026-11-28 08:02 / 08:06 | #69 and !61 filed (exit status). | #69; !61 |
| 2026-11-28 15:57-16:01 | #70, #71 and !62, !63 filed (Tor dies; bounded reader wait). | #70; #71; !62; !63 |
| 2026-11-28 18:47-18:51 | #72 to #74 and !64 to !66 filed (exit file, lowercase fingerprints, booleans). | #72-#74; !64-!66 |
| 2026-11-28 | Measurement round 1 on the Tor network: an upstream scan never ends (103 counted for 100 circuits). | RB:review/exitmap/production/README.md "Round 1 results" |
| 2026-11-29 | Round 2; the bug of Tor's own circuits (mr19, later MR A) is written up (RB `ff91c20`, 19:26). | RB:review/exitmap/production/README.md "Round 2 results"; RB:review/exitmap/mr19/ |
| 2026-11-30 | Rounds 3 and 4 (RB `52a3357` 05:30, `022b80c` 15:36). | RB:review/exitmap/production/README.md |
| 2026-11-30 08:08-08:10 | gk assigns !61-!66 and stem!11 to 1aeo and requests their own review. | system notes; data/gitlab/timeline.tsv |
| 2026-12-01 | Round 5; history review of all hangs since 2013; the plan's series (P) is built and verified in the emulator. | RB:review/exitmap/production/README.md "Round 5 results"; LEARNINGS.md section 10 |
| 2026-12-01 16:41:45 | gk merges !61 (`6e6e3e24`); CI pipeline 436751 passes; gk thanks for the tests (16:43). | !61; !61 note_3506164 |
| 2026-12-01 20:33:56 | !62's branch is rebased onto `6e6e3e24` (system note "added 3 commits"). | !62 system notes |
| 2026-12-02 04:42 | RB `9d32197`: the superseding note (300 s withdrawn; MR A to E). | `git log` of the review branch |
| 2026-12-02 06:40 | `phase1-upstream` rebuilt on `6e6e3e24` (tip `3536731`, committer date). | `git log -1 --format=%cd 3536731` |
| 2026-12-02 07:47 / 07:50 | Correction note on #64; context note on !62 ("hangs again from my !36"). | #64 note_3506547; !62 note_3506551 |
| 2026-12-02 11:42:21 | gk on stem#11: "Please do, thanks!" (the reply to the offer to file the four related deadlocks). | stem#11 note_3506656 |
| 2026-12-02 11:58:56 | RB `f79dfaf`: the review snapshot as published now. | `git log` of the review branch |
| 2026-12-02 12:10:29 | gk merges stem!11 into `maint` (`8d9a1241`); stem#11 closed. | stem!11 |
| 2026-12-02 12:51:06 | !62 merged (`f817b30d`), #70 closed. | !62 |
| 2026-12-02 13:02:03 | !63 merged (`2ac29b2e`), #71 closed. | !63 |
| 2026-12-02 13:23:49 / 13:29:34 / 13:40:30 | !64, !65, !66 merged; upstream `main` = `477f2da5`; CI passed after each merge (pipelines 437022, 437023, 437031, 437033, 437040). | !64-!66; https://gitlab.torproject.org/tpo/network-health/exitmap/-/pipelines/437040 |
| 2026-12-02 15:31-15:37 | First emulation of `477f2da5`: 1 hang with stem 1.8.2, 0 with `8d9a1241` (two runs each). | runs/today/main477f.*.death*.txt |
| 2026-12-02 17:51-18:00 | Same with the published emulator, unchanged; Python 3.14.6 run. | runs/today/COMMANDS.txt |
| 2026-12-02 18:14-18:56 | Rerun guide written and checked on Ubuntu 24.04.5. | RERUN.md; rerun/results/ |
| 2026-12-02 19:07-19:29 | Upstream history re-run with the published emulator; gk's #61 steps on eleven trees; race check on `629df73`. | runs/history/; runs/gk-steps/ |
| 2026-12-02 20:15 | While the bundle was checked: the race on `629df73` again, 20 runs with two at a time, no hang. | runs/history/race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt |
| 2026-12-02 21:44-22:05 | Which death moments can occur on which tree: `@death` on ten trees with every `faketor.log` kept. On `3c23d89` three moments never make the fake Tor die, on `629df73` and `992621a` one; from `2eb2a1a` on all 17 can occur. | runs/history/fires.txt |

## Open on 2026-12-02 (UTC evening)

| Item | State | Source |
| --- | --- | --- |
| stem release with stem!11 | none; PyPI has 1.8.2 | https://pypi.org/pypi/stem/json |
| MR A (count only exitmap's own circuits) | prepared, not filed (`82de85c`) | P1U:82de85c |
| MR B to MR E | prepared, not filed | P1U:f6b8c67 ... bf9077f |
| mr17 (#46) | prepared, not filed (`2e4e15a`) | RB:review/exitmap/torsocks/ |
| Four further stem deadlocks | drafted, not filed (gk replied "Please do, thanks!" to the offer) | stem#11 note_3506656 |
| Round 6 on the Tor network | in progress, no published results | RB:review/exitmap/production/round6.md (the brief only; it describes the deployment: do not copy from it) |
