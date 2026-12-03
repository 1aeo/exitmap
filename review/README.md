# Review material

> **2026-12-02:** parts of this folder are superseded or corrected; read the note at the top of `exitmap/phase1-review-report.md` first.

This folder exists only in the snapshot on `claude/gallant-newton-bdte6o`.
It is not part of your `main`.

## exitmap

The patches for upstream are the branch `phase1-upstream`, rebuilt on
2026-12-02 (`3536731`) on upstream `main` `6e6e3e24`, in 17 commits. It
holds !62 and !63 as filed, then MR A (mr19, count only exitmap's own
circuits; one commit), MR B (start module processes reliably, with mr15;
three commits), MR C (wait for every module process, but give up after
600 s without a message: mr16 at 600 s with mr18's guard, and mr02; two
commits), MR D (never hang at the end of a run, in place of mr04; three
commits) and MR E (an option for MR C's limit, `--idle-timeout`, 600 s by
default; one commit), in the order in which they are to be filed, then mr08
to mr10 (!64 to !66), mr12 and mr11. Until then it held the 17 patches which
`exitmap/phase1-review-report.md` describes (`07ae9a9`, on `d02f923`).
Submitted on 2026-11-28: mr01 as #69 with the merge request !61, mr03 as #70
with !62, mr05 as #71 with !63, mr08 as #72 with !64, mr09 as #73 with !65
and mr10 as #74 with !66. gk merged !61 on 2026-12-01.

- `exitmap/phase1-review-report.md`: the order and the reasons for it, what
  was found in each patch, what changed, what is left for you to decide, and
  the git commands for GitHub. Start here.
- `exitmap/phase1-upstream-issue-drafts.md`: one draft issue per patch, in
  the same order, with reproducers.
- `exitmap/gitlab/`: what was sent to GitLab, as sent (`mr01/`, `mr03/`,
  `mr05/`, `mr08/`, `mr09/`, `mr10/`, each with a `submitted.md`), and the
  runs behind the numbers of mr03 and mr05 (`mr03-mr05-results/`).
- `exitmap/production/`: what would help to measure on your server for the
  next merge requests, the results of rounds 1 to 5, the briefs for rounds
  2 to 6 (`round2.md` to `round6.md`), `evidence.md` with the
  paragraphs for the merge requests of mr16, mr02, mr17 and mr19, and
  `scan_gaps.py`, which summarizes exitmap's debug logs.
- `exitmap/torsocks/`: the separate fix for upstream issue #46 (mr17), with
  the text for its merge request, the comment for #46 and the scripts behind
  its numbers. It has its own README.
- `exitmap/mr18/`: the separate follow-up to mr16 that counts nothing once
  the scan of a module is over, with its merge request text, a reproducer
  without Tor, and the scripts and results of its review. It has its own
  README. Superseded on 2026-12-02: its change is part of MR C, and it is
  not filed on its own.
- `exitmap/mr19/`: a new issue found on our server: Tor's own circuits, and
  a second report about one of ours, are counted, so a scan of upstream
  `main` can hang or end early. The issue and merge request texts, the
  patch, a reproducer without Tor, and the test and mutation results. It
  has its own README. Filed on 2026-12-03 as MR A: exitmap#75 and !67, with
  reworded texts and comments; the code is the same.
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
  fix does not cover, and a spare unit test. The four are filed as stem#13 to
  stem#16 (2026-12-03), whose scripts are the final versions.
- `stem/scenarios/`: the scripted scenarios and the random-kill test behind
  the numbers in the merge request. It has its own README.

## blog-sources

Added on 2026-12-03: `blog-sources/`, the sources for a blog post about
this work (the 17 emulated Tor deaths, which fix ends which hang, the
threads and locks across exitmap, stem and Tor, the counting bugs, Python
3.14 and how it was tested), with `PROMPT.md`, the brief for the agent that
writes the post. Start with its `README.md`.

## How the snapshot is built

Its tree is your `main` plus this folder. Its first parent is `main`
(`e842f99`): upstream exitmap, the 16 patches as they were before mr19,
mr17, mr18, the three fork-only commits and the port of mr19, in one line.
`phase1-upstream` before its rebuild of 2026-12-02 (`07ae9a9`, mr19 fourth)
gives the same code with mr17, mr18 and the fork commits on top; the
rebuilt branch (`3536731`) holds the new series instead (see the note at the
top of `exitmap/phase1-review-report.md`), whose code `main` does not have.
The other parents are the single-commit branches mr01 to mr17 (mr01 also as
submitted, `cb56066`; mr03 with its corrected message, `f64ddd3`), mr18 (one
commit on `07ae9a9`, which it brings along), mr19 (one commit on
`d02f923`) and the snapshot before this one. Two of them are superseded
since 2026-12-02 and are not to be filed: `d33d69d` (mr16, with the old
300 s rationale) and `cf8a081` (mr18); both are folded into MR C. The
branches of mr02 and mr15 are not filed on their own either (mr02 is folded
into MR C, mr15 into MR B), mr04's is replaced by MR D and mr07's is
dropped, and mr06, mr13 and mr14 stay on our fork; mr19's branch
(`697c1e9`) is MR A's code, and mr17's (`2e4e15a`) stays. The stem commit
is not in this repository; it is the patch file above and the merge request
on GitLab.
