# Prompt: write the blog post on exitmap, stem and Tor

You will write a public, technical blog post. You can read the Tor Project's
public GitLab and only the branches `claude/gallant-newton-bdte6o`,
`phase1-upstream` and `main` of github.com/1aeo/exitmap (not
`src/modules/dnshealth.py`; README, "What was left out"), and run
experiments on a machine (Ubuntu or macOS). Where this prompt or the bundle
says "ask the user", ask and wait.

## Goal and audience

The subject, in the user's words: "all the experiments and learnings ...,
i.e. the 17 emulator crashes and how some MR fix some but not others and the
complex dependency between exitmap, stem, and tor for all the event handling
and locking and threading." Readers are Tor and Python developers. Explain
the mechanism: which thread waits for which lock or reply when Tor dies, and
why each merge request ends some emulated hangs and not others. The
counting bugs, Python 3.14 and the testing methods are shorter sections.
Plain English, short sentences, concrete numbers.

## Where to start

1. The bundle: branch `claude/gallant-newton-bdte6o`, folder
   `review/blog-sources/` (if missing, ask the user). Read
   `README.md` (rules), `LEARNINGS.md` (168 claims, sourced and tagged),
   `MATRIX.md` (the 17 moments against 22 trees and stems),
   then `TIMELINE.md`, `SOURCES.md`, `RERUN.md` and `data/gitlab/`.
2. Then, on that branch: `review/stem/README.md` and `issue.md`;
   `review/exitmap/emulator/README.md`;
   `review/exitmap/phase1-review-report.md` (its superseding note at the
   top first); `review/exitmap/production/README.md` and `evidence.md`.
3. Branch `phase1-upstream` (no e-mail, UTC):

       TZ=UTC git log --reverse --date=format-local:'%Y-%m-%d %H:%M UTC' --format='%h %ad%n%B' 6e6e3e24..3536731

   Its commit messages best explain MR A to MR E.
4. GitLab, read anonymously: the items in `SOURCES.md`, above all
   exitmap #61, #64, !33, !35, !36, !62, !63 and stem#11, stem!11.

## Proof points to feature

Each has its source and reproducing command in the bundle.

1. The deadlock in stem: on disconnect, stem's reader thread joins the event
   thread while it holds the send lock, and only then hands `SocketClosed`
   to waiting requests (L2.1 to L2.4; stem#11 "Cause"; RERUN.md 5.1).
2. The history in the emulator, of the moments possible on each tree:
   10 or 11 of 14 hang before !33, 8 or 9 of 16 after it, 10 of 16 after
   !35, 11 of 17 from !36 to 2026-12-02 (L0.4, L4.1 to L4.17; MATRIX.md
   table A and "Which moments can occur"; !36: ask first).
3. Which fix ends which hang: !62 takes 11 to 6, !63 takes 6 to 1, stem!11
   takes 1 to 0; stem!11 alone leaves `G_die_idle`, the exitmap fixes alone
   leave `H_die_in_getinfo` (L0.5, L3.7 to L3.16; RERUN.md 3.4).
4. Today's upstream `main` with the stem that `pip` installs still hangs in
   `H_die_in_getinfo` (L3.14, L3.17, L8.15).
5. The race on `629df73`, and why a check before a request without a time
   limit cannot close the window (L4.5, L8.18; MATRIX.md "The race"; path
   2: ask first).
6. gk's own #61 steps, emulated on eleven trees (L4.15; !36: ask first).
7. Counting bugs: the 2014 completion rule, Tor's own circuits, #46 (L5.1 to
   L5.14; RERUN.md 3.4 and 4).
8. Python 3.14: unit tests pass, emulated scans hang (L0.8, L7.1 to L7.5,
   L7.14).
9. Optional: Ctrl-C and signals (L8.10 to L8.14); the idle limit, 300 s
   withdrawn and 600 s chosen (L8.1 to L8.8).

## Re-verify before you write numbers

- Follow `RERUN.md`. At least: section 3.3's first five commands (about 7
  minutes), 3.8 (history), 3.9 (gk's steps), 3.10 (the races), 5.1 (stem
  reproducers) and 6 (tox). Record OS, Python, stem, `--jobs` and load.
- The tables are from Linux, Python 3.13 (the published emulator README's
  first table also with 3.10 to 3.12). On Python 3.14 or later, and on
  macOS, module processes do not start by fork and results differ: read
  RERUN.md section 7 first. On macOS, run with and without fork forced
  (`rerun/start-method/forkfirst`, untested there) and report both.
  `sig_run.py` runs on Linux only.
- Keep `--jobs` at 1 or 2. One run is one sample; races need repeats.
- Re-run every [reported] number you use, or drop it.
- Where a public source and the bundle disagree, the public source wins.

## State that may have moved since 2026-12-02

Check, then update every number and status it touches:

- A stem release with stem!11 (https://pypi.org/pypi/stem/json; stem tags).
  If there is one, re-run `@death` on today's `main` with it.
- New merges on exitmap `main`, and whether MR A to MR E or mr17 were filed
  or merged (`GET https://gitlab.torproject.org/api/v4/projects/590/merge_requests?state=all&per_page=100`).
- Whether the four further stem problems are filed as stem issues
  (`/api/v4/projects/2128/issues?state=all`).
- Round 6 is left out unless its results are published in
  `review/exitmap/production/README.md` and the user agrees.

## Privacy

The post is public. Follow the bundle README's "Rules for the blog": no
local paths (write `<work>`; `run.py` and `sig_run.py` print them in their
first lines), host names, IP addresses, the user's domains or real name,
e-mail addresses or local times (`git log` prints both; use UTC), or AI
model or tool names without the user's OK. Link GitHub files at a commit,
not by branch name. Production numbers only from
`review/exitmap/production/README.md` and `evidence.md`; no deployment
details. Do not copy the lines that `SOURCES.md` and `data/gitlab/README.md`
mark.

## Fairness to the maintainers

gk, juga, 1aeo and the user are "they". Quote GitLab only as README's rule
allows (exactly, with the link; `data/gitlab/quotes.json`), and keep the
maintainers' hedges ("I think", "it seems"). Never present our reading of
their views as theirs; write nothing about their preference on restructuring
exitmap. Describe what each change did and why; do not grade anyone. Two of
the four changes that touched these paths, !36 and !53, were 1aeo's own.
Credit their reviews and merges.

## What not to claim

- Emulator results are not the Tor network: say "in the emulator". No
  published measurement round reports a Tor death during a scan (L6.6).
- That stem#11 is the hang of #61 is plausible, not proven (L2.6).
- MR A to MR E and mr17 are prepared, not filed; stem!11 is merged, not
  released (unless that changed).
- The four further stem problems: until they are filed, write only what
  stem#11 and stem!11 say about them; use no draft, reproducer, scenario or
  run of them, and ask the user before anything more. Of `review/stem/` use
  only what README's rule allows (not its held parts), and
  `reproduce_reconnect.py`'s results only as stem!11's documented cost ("The
  cost" in `review/stem/README.md`).
- Path 2's prototype code is not public, so its runs cannot be repeated.
- Ask the user before you write about anything on README's "Ask the user
  first" list (path 2, our own mistakes, process details, the four stem
  problems).

## Suggested structure and figures

The symptom (#61); the moving parts (processes, four threads, stem's locks);
the deadlock, step by step; seventeen ways for Tor to die; why each fix ends
which hangs, and why neither side alone is enough; 2014 to 2026 and the
race; counting bugs; Python 3.14; how it was tested; what is still open.

Figures: a thread and lock diagram (LEARNINGS.md 1.6); a sequence diagram
of `H_die_in_getinfo` (L3.14); the matrix as a heat map (MATRIX.md tables A
and B), showing "n/a (no death)" cells as no death, never as exits; a
timeline. Keep each figure's source (Mermaid, Graphviz or SVG).

## Deliverables

In a local folder:

- `draft.md`: the post in Markdown;
- `figures/`: sources, data and rendered images;
- `proof-points.md`: every number in the post, with a permalink (a GitHub
  URL at a commit, or a GitLab URL) and the command that reproduces it;
- `rerun-log.md`: what you ran, where, and how it compared with the bundle;
- `unverified.md`: everything you could not verify, and why.

## Do not publish

Do not publish, post or comment anywhere, and leave all GitLab interaction
to the user. Push only if the user allows it, and only to a new branch such
as `blog/exitmap-stem-tor`. Hand the draft to the user for review.
