# Blog sources: exitmap, stem and Tor

Sources for a public blog post about the work on exitmap (the Tor Project's
scanner for exit relays) and stem (the Python library exitmap uses to talk
to Tor) from 2026-11-26 to 2026-12-02: the 17 emulated Tor deaths, which
merge request ends which hang and why, the deadlock between exitmap's and
stem's threads when Tor dies, the counting bugs, Python 3.14, and how all of
it was tested. Compiled on 2026-12-02 and revised on 2026-12-03; all times
are UTC.

Published on 2026-12-03 as `review/blog-sources/` on the GitHub branch
`claude/gallant-newton-bdte6o` of 1aeo/exitmap, with the user's go.

## Update, 2026-12-03 (afternoon, UTC)

- MR A is filed: exitmap!67, "Count only our own circuits, and each only
  once", which closes exitmap#75. MR B to MR E and mr17 are still
  prepared, not filed.
- The four further stem deadlocks are filed, each with its reproducer:
  stem#13 (the application closes the controller while an event listener
  uses it), stem#14 (tor disconnects during a send), stem#15 (a
  `State.CLOSED` listener and a pending request) and stem#16 (`reconnect()`
  after a disconnect). stem#11 links to all four.
- So the hold on the four in "Rules for the blog" is over for what the
  four filed issues say: cite them. For anything else about them, such as
  drafts or runs, ask the user first, as before.
- Everything else below is as of 2026-12-02.

## Status on 2026-12-02 (evening, UTC)

- **Merged upstream:** !61 (2026-12-01 16:41:45), !62 to !66 (2026-12-02
  12:51 to 13:40). Upstream exitmap `main` is `477f2da5`.
- **Merged, not released:** stem!11 (into stem's `maint`, 2026-12-02
  12:10:29, `8d9a1241`). PyPI still serves stem 1.8.2, which has the
  deadlock.
- **Prepared, not filed:** MR A (count only exitmap's own circuits), MR B
  (start module processes reliably), MR C (wait for every probe, give up
  after 600 s), MR D (never hang at the end of a run), MR E
  (`--idle-timeout`), all on the branch `phase1-upstream` (`3536731`); mr17
  for #46.
- **Drafted, not filed:** four further stem deadlocks; gk replied "Please
  do, thanks!" to the offer to file them on stem#11. Hold: see "Rules for
  the blog".
- **In progress, no published results:** round 6, a measurement round on
  the Tor network (see "Rules for the blog").
- The texts published on the review branch (`f79dfaf`) predate the merges
  of 2026-12-02; their status lines (for example "once those two are
  merged", about !62 and !63) are out of date. No published note records
  the merges yet.

## How to use this bundle

1. `PROMPT.md`: the brief for the agent that writes the blog post.
2. Read this file to the end: rules, what to ask the user first, what is
   left out.
3. `LEARNINGS.md`: the story by topic, one claim per bullet, each with its
   source and a status tag ([public], [bundle], [reported], [inference],
   [our reading], [rule]; defined at its top).
4. `MATRIX.md`: the 17 Tor-death moments against 22 tree and stem columns,
   with the file behind each column and the command that reproduces it;
   which moments can occur on the older trees; also two races (`629df73`,
   `3c23d89`) and gk's own #61 steps on eleven trees.
5. `TIMELINE.md`: dated filings, merges, notes and experiments, with links.
6. `SOURCES.md`: every claim ID with its source; the public GitLab items;
   the commits, stem and Tor lines cited; which review files to use and
   which lines not to copy.
7. `RERUN.md`: how to repeat the experiments on Ubuntu or macOS (the
   machine for the blog may run more).
8. Folders: `runs/` (raw outputs, first published here, with a README),
   `rerun/` (outputs of the rerun guide's checks, start-method helpers, an
   earlier patch form of the newer emulator), `emulator-current/` (the newer
   emulator; copy `data/` from the published one), `data/gitlab/` (the
   public GitLab record as data: 73 verified quotes, 191-event timeline,
   inventory, cross-links).

## Rules for the blog

- Public only. No home, server or scratch paths (write `<work>`; `run.py`
  and `sig_run.py` print local paths in their first lines), host names, IP
  addresses, domains of the user's services, e-mail addresses, local times
  or time zones (UTC only), and not the user's real name. The account name
  1aeo is public.
- No names of AI models or coding tools without the user's OK. The review
  files name some (`review/exitmap/phase1-review-report.md` line 560 and
  line 1305, the heading of "The outside review"; `review/stem/README.md`
  line 207), and so do gk's quote Q27 (`LEARNINGS.md` L11.9) and the branch
  name. Link GitHub files at a commit
  (`https://github.com/1aeo/exitmap/blob/<commit>/<path>`), not by branch
  name.
- Times: git prints some author dates with a local UTC offset. Convert every
  git time to UTC (`TZ=UTC git log --date=format-local:'%Y-%m-%d %H:%M'`),
  as `TIMELINE.md` does, and never quote an offset or a local clock time.
- Production numbers only as published in
  `review/exitmap/production/README.md` and `evidence.md`, or in aggregate.
  Do not add deployment details (wrapper, schedule, paths, scan frequency).
- Every GitLab quote the bundle uses is in `data/gitlab/quotes.json` with
  its link; a quote that is not there may be used only if it is taken
  exactly from the public note or description itself, with its link.
  `data/gitlab/README.md` names texts to quote only from `quotes.json`.
- gk, juga, 1aeo and the user are "they". Quote the maintainers exactly and
  keep their hedges. Never present our reading of their views as theirs. No
  public note of gk's or juga's says whether they favour or oppose a
  restructuring of exitmap (path 2; checked up to 2026-12-02): write nothing
  about their preference.
- Emulator results are emulated. Say "in the emulator" every time, and that
  one run is one sample.
- Present MR A to MR E, mr17 and the four stem issues as prepared, not
  merged.
- Round 6 is left out unless its results are published in
  `review/exitmap/production/README.md` and the user agrees.
- Four further stem problems, listed under "Known, and not covered by that
  fix" in stem#11, are being filed as separate issues. Until they are
  filed, write only what stem#11 and stem!11 say about them; use no draft,
  reproducer, scenario or run of them, and ask the user before anything
  more. Of `review/stem/`, use only `README.md`, `issue.md` and
  `merge_request.md` (the texts of stem#11 and stem!11) and what `RERUN.md`
  section 5 names, and not these held parts: `reserve/`; in `README.md`,
  "What it does not fix", the row "9 from the first three of the four
  cases" of the table in "How it was checked" with the sentences on one of
  those 9 below it, and reviewer reruns of those cases; in
  `scenarios/README.md`, "Scenarios: not covered by the fix" and what
  "Measured results" says about those scenarios, `x1` and `p3`.
- Every number in the blog needs a pointer (a public file, a commit, a
  GitLab URL, or a run in this bundle).
- Plain English, short sentences, concrete.

## Ask the user first

Open decisions for the user are kept outside this folder. Ask the user
before you write about:

- the four further stem problems, beyond what stem#11 and stem!11 say;
- path 2 and the choice between the two paths (`LEARNINGS.md` section 9);
- how much to say about our own mistakes (`LEARNINGS.md` L4.13 to L4.15,
  L4.20, L11.5, L11.6);
- process details: tools (names of AI models or coding tools among them),
  and who did what.

## Index

| Path | What |
| --- | --- |
| `README.md` | this file |
| `PROMPT.md` | the brief for the agent that writes the blog post |
| `LEARNINGS.md` | the story by topic, 168 claims with sources |
| `MATRIX.md` | the 17 moments x 22 columns, two races, gk's steps, other results, commands |
| `TIMELINE.md` | dated events, 2012 to 2026-12-02, with links |
| `RERUN.md` | the rerun guide for Ubuntu and macOS |
| `SOURCES.md` | claim-to-source table; public sources; review files and lines not to copy; GitLab items |
| `emulator-current/` | the newer emulator (23 more scenarios, `--gk-sleep`, `--exitmap-arg`, `sig_run.py`); README says how it differs |
| `runs/` | 142 files and a README that indexes them: 135 raw run outputs (history, today's trees, the series, Python 3.14/3.15, gk's steps, signals, path 2, smoke tests), six notes, extracts and summaries, and `history/fires.txt` (which death moments can occur on which tree) |
| `rerun/results/` | 42 outputs of the rerun guide's checks (2026-12-02 18:14-18:56; the two `count-msgs-*` files 21:45) |
| `rerun/start-method/` | `sitecustomize.py` helpers that force spawn, emulate macOS, or force fork |
| `rerun/emulator-newer.patch` | an earlier patch form of `emulator-current/`, used for three of the rerun results |
| `data/gitlab/` | the public GitLab record as data, with a README |

## What was left out, and why

- The four stem issue drafts, their reproducers and results: not filed.
- Round 6: in progress; nothing from it is used (see "Rules for the
  blog").
- Raw production logs, per-scan tables and the server agent's reports:
  private by rule; only the published aggregates are used.
- The session's own notes (the history of hangs since 2013, the plan, the
  failure-mode catalogue, the design of path 2): they hold private paths
  and our verdicts. Their facts are in `LEARNINGS.md` with public sources
  where they exist, otherwise tagged [reported].
- `emulator-current/data/`: identical to the published `data/`, which holds
  relay operators' contact lines; copy it from there (sha256 sums in
  `emulator-current/README.md`).
- The raw GitLab dumps (all note bodies): only the verified excerpts are in
  `data/gitlab/`.
- The path-2 prototype's code and MR A's build on today's `main`: local
  only, never published.
- tor#41204's content: not readable anonymously.
- The fork's other GitHub branches (all but `main`, `phase1-upstream` and
  the review branch; `master` and `upstream/*` among them): not reviewed
  for privacy, and some name a domain of the user's services.
  `upstream/mr-a-*` to `upstream/mr-e-*` have nothing to do with MR A to
  MR E.
- The fork's own module `src/modules/dnshealth.py`, on `main` and in the
  review branch's tree: its defaults name a domain of the user's services
  and an IP address.

## How this bundle was made

From four inventories made on 2026-12-02 (the public GitHub state; the
session's learnings; the public GitLab record; a rerun of the key
experiments on Ubuntu 24.04.5) and new emulator runs made for this bundle
(upstream's history with the published emulator, gk's #61 steps on eleven
trees, race checks, smoke tests of `emulator-current/`, which death moments
can occur on which tree). Checked for this bundle: the 75 quote excerpts
from notes, word for word against the fetched notes, and the description
excerpts added last (Q01's second, Q72) against the fetched descriptions;
the stem 1.8.2 and Tor 0.4.9.15 line numbers; the code facts against the
commits named; every review-branch path and commit cited exists. A privacy
scan found no scratch paths (they read `<work>`), no e-mail addresses and no
IP addresses except Tor version numbers, `127.0.0.1` and the documentation
address `192.0.2.1`. Two reviews of the bundle (one for accuracy against the
sources, one for publication) and a test of its use by a reader new to it
were applied on 2026-12-02; a second round of all three, made later on
2026-12-02, was applied on 2026-12-03, after the GitLab texts were fetched
again (2026-12-02 23:44 to 23:46). A final check, made and applied on
2026-12-03, corrected five more points; a second final check, also on
2026-12-03, found that `G_die_idle` on `3c23d89` sometimes ends (four run
files added to `runs/history/`) and two smaller points. A third final check,
also on 2026-12-03, made one timing figure for `G_die_idle` exact
(MATRIX.md, RERUN.md 3.10). Nothing was pushed, posted or filed.
