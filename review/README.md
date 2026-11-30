# Review material

This folder exists only in the snapshot on `claude/gallant-newton-bdte6o`.
It is not part of your `main`.

## exitmap

The 17 patches for upstream are the branch `phase1-upstream`: one commit
each on upstream `main`, most important first, optional last. The fourth,
mr19, is the new fix for circuits which Tor builds on its own or reports
twice; the sixth, mr16, is the bound on waiting for probes that never report
back. Submitted
on 2026-11-28: mr01 as #69 with the merge request !61, mr03 as #70 with !62,
mr05 as #71 with !63, mr08 as #72 with !64, mr09 as #73 with !65 and mr10 as
#74 with !66.

- `exitmap/phase1-review-report.md`: the order and the reasons for it, what
  was found in each patch, what changed, what is left for you to decide, and
  the git commands for GitHub. Start here.
- `exitmap/phase1-upstream-issue-drafts.md`: one draft issue per patch, in
  the same order, with reproducers.
- `exitmap/gitlab/`: what was sent to GitLab, as sent (`mr01/`, `mr03/`,
  `mr05/`, `mr08/`, `mr09/`, `mr10/`, each with a `submitted.md`), and the
  runs behind the numbers of mr03 and mr05 (`mr03-mr05-results/`).
- `exitmap/production/`: what would help to measure on your server for the
  next merge requests, the results of rounds 1 to 4, the briefs for rounds
  2 to 4 (`round2.md`, `round3.md`, `round4.md`), `evidence.md` with the
  paragraphs for the merge requests of mr16, mr02, mr17 and mr19, and
  `scan_gaps.py`, which summarizes exitmap's debug logs.
- `exitmap/torsocks/`: the separate fix for upstream issue #46 (mr17), with
  the text for its merge request, the comment for #46 and the scripts behind
  its numbers. It has its own README.
- `exitmap/mr18/`: the separate follow-up to mr16 that counts nothing once
  the scan of a module is over, with its merge request text, a reproducer
  without Tor, and the scripts and results of its review. It has its own
  README.
- `exitmap/mr19/`: a new issue found on our server: Tor's own circuits, and
  a second report about one of ours, are counted, so a scan of upstream
  `main` can hang or end early. The issue and merge request texts, the
  patch, a reproducer without Tor, and the test and mutation results. It
  has its own README.
- `exitmap/repro/`: the two reproducers for mr15 and the one for mr16.
- `exitmap/emulator/`: a small stand-in for Tor that can die at a chosen
  moment, with the scenarios behind the table in decision 4 of the report
  and the ones for mr16. It has its own README.

## stem

Filed on 2026-11-28 as tpo/network-health/stem#11 (issue) and
tpo/network-health/stem!11 (merge request).

- `stem/README.md`: the fix, what it costs, the decisions, how it was
  submitted and how it was checked.
- `stem/issue.md`, `stem/merge_request.md`: the texts as written, with `#N`
  where GitLab now has #11.
- `stem/0001-Fix-reader-thread-deadlock-when-tor-disconnects.patch`: the
  commit, for `git am` on stem's `maint`; the one in the merge request ends
  with `Closes: #11.`.
- `stem/reproduce_*.py`: two reproducers of the bug and one of the fix's
  known cost.
- `stem/reserve/`: one reproducer for each of the four related deadlocks the
  fix does not cover, and a spare unit test.
- `stem/scenarios/`: the scripted scenarios and the random-kill test behind
  the numbers in the merge request. It has its own README.

## How the snapshot is built

Its tree is your `main` plus this folder. Its first parent is `main`
(`e842f99`): upstream exitmap, the 16 patches as they were before mr19,
mr17, mr18, the three fork-only commits and the port of mr19, in one line.
The rebuilt `phase1-upstream` (`07ae9a9`, mr19 fourth) gives the same code
with mr17, mr18 and the fork commits on top. The other parents are the
single-commit branches mr01 to mr17 (mr01 also as submitted, `cb56066`;
mr03 with its corrected message, `f64ddd3`), mr18 (one commit on the
rebuilt `phase1-upstream`, which it brings along), mr19 (one commit on
upstream `main`) and the snapshot before this one. The stem commit is not
in this repository; it is the patch file above and the merge request on
GitLab.
