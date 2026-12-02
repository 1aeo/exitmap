# Phase 1 review: the 17 patches for upstream exitmap

> **Superseded in part (2026-12-02).** Our plan of 2026-12-01 and 2026-12-02
> supersedes what this file decides or recommends on mr02, mr04, mr07, mr15,
> mr16, mr18 and the 300 s limit of `wait()`. In their place comes the
> series now on `phase1-upstream`, rebuilt on 2026-12-02 (`3536731`) on
> upstream `main` `6e6e3e24`, which is `d02f923` with !61 (gk merged !61 on
> 2026-12-01): !62 and !63 as filed; then, to be filed one at a time once
> those two are merged, MR A, count only exitmap's own circuits (mr19);
> MR B, start module processes reliably (the fork start method on Python
> 3.14 too, mr15, and an error for a module process that cannot start);
> MR C, wait for every module process, but give up after 600 s without a
> message on the IPC queue (mr16 at 600 s with mr18's guard, and mr02);
> MR D, never hang at the end of a run (in place of mr04; mr07 is dropped);
> and MR E, an option for MR C's limit (`--idle-timeout N`, or
> `idle_timeout = N` in the configuration file: N seconds, a whole number
> above 0, 600 by default, so nothing changes unless it is set; decided on
> 2026-12-02); then mr08 to mr10 (!64 to !66), mr12 and mr11. mr17 (#46),
> which shares no file with the series, also waits until !62 and !63 are
> merged. mr06, mr13 and mr14 stay on our fork. The statements below were
> wrong or are out of date; paths are relative to `review/exitmap/`.
>
> - `phase1-review-report.md`, decision 1, "Why this shape": "That is the
>   failure of #64." Wrong: #64 was the 5 s timeout which !33 put on the
>   queue reader's `queue.get()` without catching `queue.Empty`; the reader
>   died at the first 5 s without a message, and from then on no stream was
>   attached and nothing was counted (fixed by juga's !35 on 2026-03-02).
>   Correct: "Without the reset, the build delay counts, and the last exit
>   is given up while its probe runs. #64's timeout also counted during the
>   build delay, which is what the two have in common."
> - The same place: "An option for the limit invites a value below Tor's
>   own timeouts, which loses circuits" is not wrong, but no longer a
>   reason against an option: MR E keeps 600 s as the default, so only an
>   operator who sets a shorter limit takes that risk, which MR E's commit
>   message names.
> - The same place: "The constant is 300 because that is what exitmap gives
>   Tor to start, and well above the 40 seconds Tor has for a circuit and
>   the two minutes it keeps an unattached stream";
>   `phase1-upstream-issue-drafts.md`, section 6, "Why five minutes", and
>   the sentences for it in `production/evidence.md` (mr16, "For 'Why five
>   minutes'"). Wrong reasons: the time exitmap gives Tor to start has
>   nothing to do with the end of a scan (and is 90 s on our fork);
>   `CircuitBuildTimeout` counts only once the connection to the first hop
>   is open, and `SocksTimeout` bounds an unattached stream, not a circuit.
>   A circuit whose first hop does not finish its handshake fails when Tor
>   closes that connection, 299 to 301 s after its last write
>   (`KeepalivePeriod`), and each write restarts that time; with one stalled
>   step Tor needs about 431 s to fail such a circuit or 471 s to build it
>   (estimated from Tor's code). Five minutes is therefore about as long as
>   Tor's own wait, not well above it.
> - `production/evidence.md` (mr16, "For 'Why five minutes'") and
>   `production/README.md` (round 2, item 1): "about five minutes" should
>   read "299 to 301 s after its last write on that connection
>   (`KeepalivePeriod`); each write restarts that time, so a circuit can
>   stay pending for longer than five minutes".
> - The advice to keep 300 s (`phase1-review-report.md`, decision 1, "What
>   is left to decide", and finding 6; the note at the end of the mr16
>   section of `production/evidence.md`; `production/README.md`, round 4,
>   item 7) is withdrawn. In our scans on the Tor network the longest waits
>   at the end of a scan were for circuits: the three longest whose logs we
>   read, 271.5, 270.8 and 260.9 s without a message, ended when Tor failed
>   the scan's last circuit, 294, 304 and 297 s after the last circuit
>   request. `wait()`'s clock stayed lower only because, without a build
>   delay, the last probes reported 22.5 to 36 s after that request. At
>   exitmap's default build delay that margin is gone: in round 5's scans at
>   that delay the wait without a message took all but 0 to 4.6 s of the
>   time from the last request to the end of the scan (up to 270.3 of
>   274 s). The longest such wait measured is 277.5 s, in a scan without a
>   build delay. At 300 s, `wait()` races Tor and can count as failed a
>   circuit which Tor would still build (emulated: a last circuit built
>   after 400 s was given up after 302.5 s with 300 s, and probed with
>   600 s). Our own rule (`production/README.md`, section 1: a silence above
>   about 200 s needs a larger limit) was met and not applied. MR C applies
>   it with 600 s, six times the longest silence measured while a probe ran
>   (97 s, `rtt`); the price is that a stuck scan ends ten minutes after the
>   last message instead of five.
> - `phase1-review-report.md`, decision 1, "What it costs": "A healthy scan
>   is not changed." Correct: "With mr02, a healthy scan with failed
>   circuits waits for its last probes instead of terminating them, so none
>   is lost, and it can take longer. The limit changes a healthy scan only
>   if its last circuit waits about five minutes for its first hop, or a
>   probe stays silent for five minutes at the end, with no message from any
>   probe in that time" (ten minutes with MR C).
> - The same decision, "What is left to decide": "the maintainers lost weeks
>   of reports to scans that never ended (#61)" as a reason for mr16. #61's
>   hang was a deadlock inside stem after Tor died (gk's instrumented log
>   ends in `close_circuit()` in the queue reader), which no limit on
>   `wait()` ends: "mr16 ends scans in which a probe never reports back; the
>   Tor-death hangs of #61 are for !62, !63 and stem!11."
> - The same place: "The bound covers `wait()` only, not a main thread stuck
>   inside stem while circuits are being created". Incomplete: "The bound
>   covers `wait()` only: not a thread stuck inside stem (the main thread
>   while circuits are created; the queue reader, which !63 leaves behind
>   after 5 s), and not a Tor that stops answering without closing the
>   connection. Keep the outer timeout."
> - The same place: "use `timeout -s INT 8h bin/exitmap …`". On upstream
>   `main` a SIGINT does not end a scan stuck in stem's deadlock after Tor
>   died while the main thread was inside a request (emulated: still hung
>   20 s later), and with our patches before MR D a SIGINT that also stops
>   Tor while an event callback waits for a reply can deadlock the shutdown
>   (emulated: 3 of 3 runs, with a reply delayed by 3 s). MR D makes no
>   request to Tor and does not wait for the queue reader after an
>   exception, so one SIGINT ends such a run (emulated: exit 1 within
>   0.11 s); stem!11 removes the deadlock. Use
>   `timeout -s INT -k 2m <hours>`, whose SIGKILL ends a run that SIGINT
>   does not.
> - `phase1-review-report.md`, "The order": "with mr03 in 6 or 7" should
>   read "with mr03 in 6".
> - Finding 3 (mr05): "the three confirmed ways" holds now that the third
>   has been reproduced (see the item on #71 below). "The second of the
>   three (Tor died) is only cured together with mr03" should read: "With
>   mr03, exitmap exits 5 s after `shutdown()` gives up on the reader, which
>   stays blocked inside stem until exit; stem!11 releases it."
> - Finding 5 (mr15), "The bug is in upstream today", and
>   `phase1-upstream-issue-drafts.md`, section 5, "exitmap forks a process
>   for every probe": only with the fork start method, the default on Linux
>   up to Python 3.13.
> - `phase1-upstream-issue-drafts.md`, section 7 (mr02): "Every scan with
>   failed circuits (3–6% is normal, see #4) silently loses the results of
>   the exits probed last" is overstated. Correct: "With F failed circuits
>   it stops waiting for up to F of the probes still running at the end. On
>   the Tor network that cost 1 or 2 probes in 6 of 16 scans without a build
>   delay (none of 16 with the fix), and `main` at its default build delay
>   lost a running probe in 7 of 16 scans; no scan with the fix has run at
>   that delay." The counts in `production/README.md` (round 1, item 3) and
>   `production/evidence.md` (mr02), with none lost at `-d 2`, stay true;
>   they do not mean that only scans without a build delay lose probes.
> - `phase1-review-report.md`, "How this was checked": "There was no access
>   to the Tor network" is out of date. Correct: this session had no access
>   to the Tor network; the measurements of rounds 1 to 5 come from our
>   server, and Tor's timing was checked against its source (tag
>   tor-0.4.9.15).
> - `mr18/README.md` ("Not changed"; the same in `mr18/mr-description.md`,
>   "Not changed here"): "After a give-up, that needs a circuit to stay
>   pending for longer than the five minutes of the give-up" understates it.
>   Correct: "After a give-up on a circuit which waits for its first hop,
>   Tor usually reports it within seconds, often after the next module has
>   added its listener." With MR C's 600 s it takes a circuit which Tor
>   reports more than 600 s after its request.
> - `../stem/README.md`, "Questions the maintainers may ask", first answer:
>   "!36 added one place, `remove_event_listener()` in `shutdown()`" and
>   "exited before !36" are imprecise. Correct: "!36 added `wait()`, the
>   reader's join and `controller.close()` without limits, and
>   `remove_event_listener()` in `shutdown()`; that one call is why the case
>   of gk's own steps, which exited between !33 and !36, hangs again"
>   (emulated).
> - `phase1-review-report.md`, finding 2 (mr03): "Tor dying while the main
>   thread is inside `new_circuit()`" means stem's
>   `Controller.new_circuit()`, which `iter_exit_relays()` calls, not
>   `EventHandler.new_circuit()`.
> - `phase1-upstream-issue-drafts.md`, section 6 (mr16), "Fix" ("once no
>   module process has sent a message for five minutes"), and the report's
>   decision 1, "What mr16 does": the clock is the time since the later of
>   `wait()`'s start and the last item read from the IPC queue; those items
>   include the main process's own report for a circuit without a
>   descriptor, and circuit events do not reset it.
> - `torsocks/issue46-comment.md`: "We could only test off the public
>   network" is out of date; `production/evidence.md` (mr17) has the numbers
>   from the Tor network and the sentences to use instead.
> - `phase1-review-report.md`, "The order" (row 4 and the point on mr19):
>   round 3's "at least 16 of 43 scans" is not wrong, but the deployment's
>   numbers supersede it: at least 38 of 78 scans ended with circuits
>   unresolved before mr19, none of 48 with it (rounds 4 and 5).
> - `phase1-upstream-issue-drafts.md`, section 3, case 3, the text of #71 as
>   filed, which stays as it is: "terminated while it was writing to the
>   queue and still holds the queue's write lock" should read "terminated
>   while its feeder thread held the queue's write lock, which then stays
>   taken". The case has been reproduced since, with the real `EventHandler`
>   and writers terminated in a loop: 12 of 12 `shutdown()` calls hung on
>   upstream's code; with !63, 6 of 6 returned after 5 s with its warning.
> - `phase1-review-report.md`, "What changes on your `main`", the point on
>   mr18: "no report from a module process and no circuit event that arrives
>   after the end of a module's scan is counted" is too broad: a circuit
>   event of an earlier module that arrives after the next module of the run
>   has added its listener is counted by that module (emulated). mr18's
>   merge request text names this limit.

The patches exist in two forms.

- **One branch for upstream.** `phase1-upstream` held all 17 as single
  commits on `d02f923` (upstream `main` from 2026-08-05 until gk merged !61
  on 2026-12-01), most important first, until its rebuild of 2026-12-02
  (see the note above). Every commit passed the tests and flake8 on its own,
  so upstream could stop taking them at any point.
- **One branch per patch.** `mr01/…` to `mr16/…` and `mr19/…` each hold one patch alone on
  `d02f923` (upstream `main` until 2026-12-01), for separate merge requests.
  Their names still carry the old numbers; the order is the table below.
  They exist as branches only in this session; on GitHub they are parents of
  the snapshot (see "The snapshot branch, your `main` and `phase1-upstream`").

Every one of these commits has `1aeo <tor@1aeo.com>` as author and committer,
is unsigned and carries no trailer (decision 3). Two more fixes are ready as
branches of their own and are not part of `phase1-upstream`: mr17 for the
open upstream issue #46 (see "Separate: the torsocks fix") and mr18, which
removes a limit of mr16 and goes after it (see "Separate: mr18"; since the
rebuild of 2026-12-02 it is part of MR C).

**Submitted so far** (2026-11-28): mr01 as #69 with the merge request !61,
mr03 as #70 with !62, mr05 as #71 with !63, mr08 as #72 with !64, mr09 as
#73 with !65, mr10 as #74 with !66, and the stem fix as stem#11 with
stem!11. Each exitmap merge request carries your note `@gk to review`.
Nothing else was pushed to GitLab from this session. gk merged !61 on
2026-12-01, unchanged; upstream `main` is now `6e6e3e24`.

**Changed on 2026-11-29.** mr19 (Tor's own circuits and second reports,
found in the measurements on our server, see `mr19/`) entered the series as
number 4, after the submitted mr05. `phase1-upstream` was rebuilt
(`07ae9a9`, replaced on 2026-12-02): mr19 was its fourth commit, and the
commits after it differ from the earlier ones only where mr19 touches them:
mr02's message and its comment on the exit-relay check, and `purpose` and
`build_flags` on the circuit events in the tests of mr02 and mr13 (and of
mr18, now `cf8a081`). Your `main` is `e842f99`, the earlier `main` plus the
port of mr19, moved as a fast-forward with your approval. Its code is the
same as that series (`07ae9a9`) with mr17, mr18 and the fork commits on
top, file by file. Test runs and numbers below which name `a212bd7` were
made before this change.

On GitHub, this session pushes the snapshot `claude/gallant-newton-bdte6o`,
which holds everything: `main`, the single branches and this folder. On
2026-11-29 it also moved `main` to `e842f99`, a fast-forward, with your
approval. You created `phase1-upstream` and deleted the old `mrNN` branches;
`phase1-upstream` was moved to the rebuilt `07ae9a9` on 2026-11-30, as you
asked, and twice on 2026-12-02, each time with your approval: to
`6fa72da`, rebuilt on upstream `main` `6e6e3e24`, and then to `3536731`,
the same series with MR E added after MR D (see "The snapshot branch,
your `main` and `phase1-upstream`").

In the table under "What the review changed", "before" is the branch as it
was on GitHub until you deleted it on 2026-11-28, and "after" the revised
commit. Sizes are `git diff --shortstat`
against upstream.

## The order

| # | Patch | Tier | Without it | Needs |
|---|---|---|---|---|
| 1 | mr01 exit status | required | `bin/exitmap` exits with status 0 after every failure and drops the traceback | |
| 2 | mr03 dead controller | required | When Tor dies during a scan, exitmap hangs, or keeps requesting circuits for hours and then exits with 0 | 1 for the exit status |
| 3 | mr05 queue reader | required | exitmap cannot exit while the queue reader thread is stuck, which it is in part of the Tor deaths and when `teardown()` raises | 1; completes 2 |
| 4 | mr19 own circuits | required | Tor's own circuits and, since Tor 0.4.9.14, a second report about one of ours are counted: on the Tor network one of four scans of upstream hung and one ended before its last circuit was built, and at least 16 of 43 scans of our patches without it ended with circuits unresolved | |
| 5 | mr15 fork while logging | required | A probe forked while another thread writes a log line blocks forever at its own first log line, and its exit is not scanned. Rare | |
| 6 | mr16 bound on the wait | required | exitmap waits forever for a probe that never reports back (blocked, killed, not started): today when fewer circuits failed than probes are missing, after 7 always | after 2 and 4 |
| 7 | mr02 scan completion | required | Every scan stops waiting for up to as many running probes as circuits failed, and kills them | 4, 5 and 6 |
| 8 | mr08 empty exit file | required | An empty `-E` file scans every exit instead of none | |
| 9 | mr09 lowercase fingerprints | required | Exits given in lowercase are skipped without a message | |
| 10 | mr10 config booleans | required | `bad_exits = false` in `~/.exitmaprc` counts as true | |
| 11 | mr12 failed circuits | recommended | The log says how many circuits failed, not for which exits (upstream #22) | after 2 |
| 12 | mr11 reliable first hop | recommended | The first-hop filters merged with !44 cannot be switched on | 10 |
| 13 | mr06 teardown without exits | optional | `teardown()` is skipped when no exit is selected | 1 |
| 14 | mr13 first hop to probe | optional | A module cannot see which first hop its circuit used | |
| 15 | mr14 statistics to teardown | optional | `teardown()` cannot see the scan statistics | 1 and 3; carries two lines for 13 |
| 16 | mr04 reap children | optional | No visible symptom | |
| 17 | mr07 controller close | optional | No visible symptom | |

Required means: scan results are lost, a scan hangs or ends as a silent
failure, the wrong relays are scanned, or the configuration is misread.
Recommended: nothing breaks without it, but an upstream issue asks for it.
Optional: an extension for module authors, or tidying.

**How the order came about.** Three independent rankings (as an operator, as
the maintainers judging from their own comments on GitLab, and by
dependencies and risk) put every one of the first 15 patches in the same
tier. mr16 and mr19 did not exist yet; they were placed afterwards (the last
two bullets). Inside the required
tier they differ; there the order above is the one that two of the three
prefer for each pair:

- mr01 is first: two lines, and everything after it relies on the exit
  status.
- mr03 and mr05 come next. They finish what the maintainers started for
  their own issue #61 and change nothing in a healthy scan. Against the
  emulated Tor that dies at 17 different moments, upstream hangs in 11, with
  mr03 in 6 or 7, and with mr03 and mr05 in 1 (the deadlock in stem,
  decision 4).
- mr15 and mr02 follow. mr02 has the largest effect on scan results. On its
  own it has a price: exitmap then waits forever for a probe that never
  reports back. mr15 removes one cause of such probes.
- The three small input fixes close the tier.
- mr19 came later, from the measurements on our server (2026-11-29). It is
  required: on the Tor network, two of four scans of upstream `main` hung or
  ended early because of it, and so did at least 16 of 43 scans of our
  patches without it (round 3). It needs no other patch. It goes directly
  after mr01, mr03 and mr05 and before mr15, mr16 and mr02: the commits of
  mr16 and mr02 on `phase1-upstream` sit on it, and their texts and mr18's
  no longer have to describe circuits which exitmap did not create.
- mr16 is the bound you asked for on 2026-11-27 (decision 1). Three
  independent design studies each put it directly before mr02: then no
  commit of the branch makes exitmap wait without a limit where it did not
  before, and mr02 has no price left
  that a reviewer has to accept.

Before mr03 and mr05 were submitted, mr15, mr16 and mr02 could have gone
ahead of them if lost probes weigh more than hangs; now that they are
submitted, that choice is moot. In the
optional tier the branch follows the maintainer ranking; the other two had
mr13 ahead of mr06, and nothing depends on that.

**Rules for the order.** The first five are musts, the last three are strong
preferences. Each except the rule on mr19, which is about the texts, was
tested by at least one of the rankers or designers against the emulator or
with the real `bin/exitmap`:

- mr16 before mr02. With mr02 and without mr16 a probe that never reports
  back hangs the scan for good, and mr02's commit message describes the
  behaviour with mr16.
- mr15 before mr02. A probe that blocks on the log lock is such a probe: it
  hung 4 of 90 fast scans with debug logging to a file under mr02 alone, and
  none of 90 with mr15. With mr16 the scan would end, five minutes late and
  without that exit.
- mr01 before mr05, mr06 and mr14. Each of them can end a run with an
  exception that only mr01 makes visible: a `teardown()` that raises (mr05,
  mr06) or that does not accept `stats` (mr14). Without mr01 such a run ends
  with status 0 and no message.
- mr05 before mr14. Without it, a module outside the tree with
  `def teardown():` makes exitmap hang at exit.
- mr10 before mr11. Without it, `reliable_first_hop = false` in the
  configuration file switches the option on.
- mr03 directly before mr05, and before mr12 and mr16. mr05 alone changes
  none of the 17 Tor-death outcomes. mr12 without mr03 logs every remaining
  exit as a failed circuit after Tor died. mr16 on the branch adds its check
  to the loop that mr03 gives `wait()`.
- mr19 before mr16, mr02 and mr18 (a strong preference). Their texts assume
  it: mr02's message says that `new_circuit()` already ignores Tor's own
  circuits, and mr16's and mr18's limits name only circuits counted twice.
  With mr19 later, those texts need their caveats about circuits which
  exitmap did not create back.
- mr06 and mr14: whichever comes second has to carry `stats=stats` for the
  call mr06 adds, and the stricter assertion in mr06's test. On the branch
  that is mr14.

**Where upstream can stop.** After 1; after 3 (Tor's death ends the scan with
status 1 in 16 of 17 emulated moments); after 4; after 7; after 10
(everything required); after 12 (everything recommended). Any other stop is safe too: no
prefix of the branch breaks one of the rules above.

**The torsocks fix (mr17) is not numbered.** By importance it is
recommended, next to mr12 and mr11: upstream issue #46 reports what it
fixes, and neither the DNS modules nor dnshealth are affected. It shares no
file with the 17 and no rule involves it, so send it as its own merge
request at any time; I would send it with the first group. Since 2026-12-01
our plan holds it back until !62 and !63 are merged (see the note at the
top). See "Separate: the torsocks fix".

**What I would not offer.** mr04 and mr07 (16 and 17) have no effect anyone
can observe, and each would cost the maintainers an issue and a review. All
three rankings say to leave them out. They were last so that you could cut
them with `phase1-upstream~2`; since the rebuild of 2026-12-02 the branch
has neither: mr07 is dropped, and MR D replaces mr04 (see the note at the
top). mr13 and mr14 (14 and 15) are extensions nobody upstream asked for, and
each can break a module outside the tree: a `probe()` without `**kwargs`, a
`teardown()` without parameters. Your dnshealth module uses both, which was
the reason to offer them; since the rebuild of 2026-12-02 they stay on our
fork, as does mr06 (see the note at the top).

## Four things to decide

### 1. The bound on waiting for probes (mr16)

You asked whether "a probe that never reports back blocks the scan" is how
exitmap works today, and then for the bound as a patch. It is written: the
sixth commit of `phase1-upstream` (before the rebuild of 2026-12-02; now
the first commit of MR C, at 600 s), and alone on upstream `main` as the
branch `mr16/bound-module-wait` (superseded since 2026-12-02).

**How exitmap behaves without it.**

- **Upstream today** stops waiting for up to as many probes as circuits
  failed. That is the bug mr02 fixes, since it cuts off healthy probes as well. A
  full scan always has failed circuits (3 to 6%; 177 of 2,764 in gk's run in
  !36), so a probe that never reports back is killed with the others at the
  end. Upstream only hangs when more probes are stuck than circuits failed,
  for example in a small scan without failures.
- **With mr02 and no bound** the count is right, and one such probe makes
  exitmap wait forever: `teardown()` does not run, and no `scan_stats.json`
  or `circuit_failures.json` is written. Emulated with two failed circuits
  and one probe that never ends: upstream ended in 5 of 5 runs, having
  probed 6 of 8; with mr02 it hung in 4 of 6 (in the other two the stuck
  exit's circuit happened to be one of the failed ones).
- **Your production code** (tag `archive/pre-rebase-main-20261126`) kept
  upstream's rule. `shutdown()` then gave the processes still running a
  grace period (`EXITMAP_GRACE_TIMEOUT`, 10 seconds by default), terminated
  the rest, logged "Terminated N stalled relays" and passed their
  fingerprints to `teardown()`, where dnshealth recorded them as timeouts.
  The current `main` on GitHub already has mr02 and no grace period.

Where such probes come from:

- A process forked while another thread writes a log message inherits the
  locked log stream and blocks at its own first log message. This is in
  exitmap itself, and mr15 fixes it; that is why mr15 comes before mr02. It
  needs the other thread to log within about a millisecond of the fork:
  - In emulated scans with 0.05 s between circuits, 16 of 240 scans never
    finished without the fix (with `-v debug`, or with `-v info` and a log
    file), and none of 190 with it.
  - With 0.5 s or more between circuits it did not happen in about 20,000
    forked processes. With `-v info` and upstream's defaults it is
    practically unreachable. With `-v debug` and a log file a ranker counted
    18 blocked probes in 15,000 at about 80 probes per second and 1 in
    12,000 at about 19 per second. gk's runs in #61 log at debug level with
    one second between circuits, so for the maintainers it is rare, not
    unreachable.
  - Your deploy wrapper, when it was last in this repository (January), ran
    with `--build-delay 0` and sent stderr to a file. That is the worst
    case, and it was not measured separately. "Terminated N stalled relays"
    in your production logs may well have been these processes; I could not
    check that.
- A probe process that is killed from outside.
- A module without timeouts. In the tree `cloudflared` opens its connection
  without one. Your dnshealth has its own hard timeout.
- A fork that fails, or an exception in the event callback after the circuit
  was counted. A ranker simulated it with two failed circuits: upstream
  ends, mr02 without a bound waits.

**What mr16 does.** The thread that reads the probes' messages notes when it
read the last one. Once all circuits are requested, `wait()` looks once a
second and gives up when no probe has sent a message for 300 seconds. A
probe sends a message whenever it opens a connection over Tor and when it is
done. So the clock measures the silence of all probes together, not the
length of a probe or of the scan. When it gives up, exitmap

- logs one warning, for example `No message from a module process for 300
  seconds.  No longer waiting for 0 circuit(s) and 1 module process(es).`;
- counts those circuits as failed and those probes as finished, because all
  modules of a run share the counters and the next module would wait for
  them again;
- returns. `shutdown()` then terminates the processes still running,
  `teardown()` runs, the summary is logged and the next module starts. The
  exit status stays 0, as it does when circuits fail.

On `main` it counts the probes the way `check_finished()` does there, one
less per failed circuit; mr02 changes that line along with its own rule.

**How it was checked.**

- Against a real Tor: a private network on this machine (Tor 0.4.9.11, one
  directory authority and two relays, all exits, inside a network namespace
  with only loopback) and the real `bin/exitmap`. With the shipped 300
  seconds a probe blocked in `recv()` was given up 300.9 seconds (mr16 on
  `main`) and 301.0 seconds (the series) after the last message: exit status
  0, `teardown()` ran, the summary was logged. Upstream `main` was still
  waiting after 421 seconds, when it was stopped. A healthy scan took 7.6
  seconds with and without the patch (three runs each), and a probe that
  waited 114 seconds for Tor's `SocksTimeout` was not cut off.
- The same with the limit lowered to 20 seconds in a copy, three runs each
  on both forms: healthy and chatty probes (14 messages over 48 seconds)
  never warned; a probe silent for 45 seconds was cut off (the cost above);
  stuck and killed probes ended the scan 20.9 seconds after the last
  message; with two modules and a stuck probe in the first, the second
  module ran in full and there was one warning.
- The emulator: ten scenarios with the limit at 5 seconds, 3 to 14 runs per
  cell, on upstream `main`, on mr16 alone and on the series, all as
  expected. One of them, two modules with two stuck probes and one failed
  circuit in the first, shows the review's change: the version before the
  review lost 1 of the second module's 10 probes, the final version none.
  The scenarios are in `review/exitmap/emulator/`.
- None of this is the Tor network: three relays on one machine, circuits in
  under 0.1 seconds, three probes per scan. On the Tor network (rounds 1 to
  4, 2026-11-28 to 30), `wait()` gave up in none of 35 scans with mr19 and
  none of 110 without it; the longest wait was 271.5 s (see "6. mr16" under
  "Findings per patch").


**What it costs.**

- With mr02, five minutes at the end of a scan in which something is stuck.
  A healthy scan is not changed.
- A healthy probe is terminated if it sends nothing for five minutes while
  no other probe sends anything either. That can only happen to the probes
  still running at the end of the scan. In the tree it would take a
  download of more than five minutes in `patchingCheck` or `cloudflared`.
  dnshealth ends every probe after 180 seconds on its own
  (`DNS_HARD_TIMEOUT`), so it is not affected unless you raise that limit
  to about 300.
- The warning gives numbers, not the exits. Your production code logged a
  count too, but passed the fingerprints to `teardown()`, where dnshealth
  wrote a timeout result for each of those exits. One of the three design
  studies built that (eight more lines and a table of running probes). I
  left it out to keep the patch small; it can follow as its own patch, for
  upstream or only for your fork.
- After exitmap gave up, `failed_circuits` includes circuits that never got
  a result and `finished_streams` includes the abandoned probes. In
  dnshealth such circuits end up in `unresolved_failures`.
- The exit status stays 0. A wrapper learns of abandoned probes only from
  the warning.
- The five minutes also pass while exitmap is stopped, e.g. with Ctrl-Z. If
  that lasts five minutes or more during the final wait, exitmap gives up on
  the running probes as soon as it continues.

**Why this shape.** Three independent design studies built the alternatives
and ran them against the emulator with the limit at 5 seconds:

- Watching the counters only, a deadline per probe, and a fixed time for
  the whole wait each cut off a healthy probe that resolved names for about
  20 seconds. With a module like `rtt`, whose probes can run for minutes,
  that would hit the last probes of every scan.
- Detecting dead processes without a time limit cannot see a process that
  blocks. It also ended healthy scans early when the control port was slow,
  because exitmap counts a circuit as built before it starts the probe.
- Without the reset when `wait()` starts, the time between two circuits
  counts: with 7 seconds between circuits the last exit was given up while
  its probe ran. That is the failure of #64.
- An option for the limit invites a value below Tor's own timeouts, which
  loses circuits (5 seconds against a circuit that takes 7). The constant
  is 300 because that is what exitmap gives Tor to start, and well
  above the 40 seconds Tor has for a circuit and the two minutes it keeps
  an unattached stream.

**What is left to decide.**

- Whether to offer it. I recommend it: with it mr02 has no price, and the
  maintainers lost weeks of reports to scans that never ended (#61). They
  also removed a timeout once (#64), so expect questions; the commit
  message and the issue draft answer the ones I could foresee. If they
  decline, mr02 goes in as on its single branch `mr02/fix-check-finished`,
  whose message says "now blocks the scan", and what you said before
  applies: keep it for now. That branch is for a `main` without mr19 as
  well; once mr19 is merged, it needs the comment, the second and third
  paragraph of the message, and the circuit-event fields in its test of its
  commit on `phase1-upstream`, which can be done when it is sent.
- Whether to keep 300 s: it is now about as long as Tor's `KeepalivePeriod`,
  and the longest wait on the Tor network stayed 28.5 s below it. I recommend
  keeping it (see "6. mr16" under "Findings per patch").
- An outer timeout around your scans stays sensible either way. The bound
  covers `wait()` only, not a main thread stuck inside stem while circuits
  are being created (decision 4). In a ranker's emulated run a blocked scan
  ended cleanly on Ctrl-C (SIGINT: `teardown()` ran, the summary was
  logged, status 1), but not on SIGTERM. So use
  `timeout -s INT 8h bin/exitmap …`; `timeout` then reports status 124
  unless you add `--preserve-status`.

### 2. One issue and the branch, or one issue per patch

Decided: one issue per patch, as you wanted. mr01 went in that way on
2026-11-28 (#69, !61), and mr03 and mr05 the same day as a pair (#70, !62
and #71, !63); what was sent is in `review/exitmap/gitlab/`. gk merged !61 on 2026-12-01. What follows is how this was set out before.

The branch and the 17 issue texts are prepared; the text of one issue that
covers the whole branch is not written. `phase1-upstream` is what gk
suggested in !34: "filing an issue and then providing a branch with all the
commits". They added that "a piecemeal approach for the MRs" could work as
well, and one issue per merge request is what you announced there; the
drafts are written that way, in the order of the table. If you go patch by
patch, each commit needs `Closes #n.` at the end of its message once its
issue exists.

### 3. Commit identity

Done as you said on 2026-11-27: all 16 upstream-bound commits, on
`phase1-upstream` and on the 16 single branches, have
`1aeo <tor@1aeo.com>` as author and committer. They are unsigned. mr15 and
mr16 have the same identity although I wrote them, and so have mr19 and the
commits of `phase1-upstream` rebuilt for it on 2026-11-29.

No commit made in this work carries an attribution trailer
(`Co-Authored-By`, session lines or similar), as you asked on 2026-11-28: not
the 17 upstream-bound commits, not mr17 or mr18, not the fork-only commits of
the new `main`, not the snapshot. The only line git parses as a trailer is
`Closes: #11.` at the end of the stem commit, written the way stem's
maintainers write it (`Closes: #5.`, `Closes: #9.`). For reference: no commit in upstream exitmap names a tool in a
trailer, but eleven of your merged commits there have "Cursor Agent" as
committer and fifteen end with
`Co-authored-by: 1aeo <1aeo@users.noreply.github.com>`; no maintainer
commented on either. On stem!4 gk asked about the licence.

The GitHub-only commits have `1aeo <github@1aeo.com>` as author and
committer, as you said on 2026-11-28: the three fork-only commits of the new
`main`, the snapshot, and the six older ones it still holds through the
snapshot before it (three earlier snapshots, and the earlier plan's merge
into `main` with its two fork commits, none of them in the new `main`). On GitLab your commits are mixed: 22 of your 31 exitmap
commits use `tor@1aeo.com` and 9 `github@1aeo.com`, among them the three
latest; both stem commits use `tor@1aeo.com`. The earlier snapshots on
`claude/gallant-newton-bdte6o`, which carried trailers, are gone from it:
the branch was replaced by the new snapshot (force push, at your request).

### 4. One fix belongs in stem

The hang that mr03 cannot prevent is a deadlock inside stem: Tor dies while
the main thread is in the middle of a request and an event callback uses the
controller. The fix is a separate small merge request for stem, and it is
filed: issue tpo/network-health/stem#11 and merge request
tpo/network-health/stem!11 (2026-11-28; the pipeline in your fork passed
against Tor stable and nightly). `review/stem/README.md` has the details. It
does not depend on any of the 17 exitmap patches.

Against the emulated Tor that dies at 17 different moments (the emulator is
in `review/exitmap/emulator/`):

| | stem as released | stem with the fix |
| --- | --- | --- |
| upstream exitmap | exits in 6, hangs in 11 | exits in 16, hangs in 1 (exitmap's own wait, which mr03 fixes) |
| all 17 patches (also the 16 before mr19) | exits in 16, hangs in 1 | exits in all 17 |

## What upstream asks for (from 60 MRs and 68 issues on GitLab)

- An issue first. See decision 2; gk did not reply to your announcement and
  later merged !47, !48, !52 and !56 without an issue. Commit messages end
  with `Closes #n.`; gk merges by hand and squashes fixups.
- Small diffs that are easy to check. gk on #68: "making it as easy as possible
  for the reviewer to avoid overlooking mistakes". None of your 17 merged MRs
  added a test (!39 repaired an existing one); the suite still has upstream's
  27.
- Crutches over machinery: "exitmap + stem is not the future as we move to
  arti ... checking for aliveness might be a sufficient crutch" (gk, !33).
- Lazy logging arguments (juga, !28/!33), naming that cannot be misread
  (`require_measured_relays`, !44), `doc/HACKING.md` updated when `probe()`
  changes (!23), flake8 clean on Python 3.10–3.13.
- A clean commit identity is your own practice, not a request from upstream
  (see decision 3).

## What the review changed

| # | Patch | Before | After | What changed |
|---|---|---|---|---|
| 1 | mr01 exit status | +43/−2 | +17/−4 | Same 2-line fix; test rewritten as two real `bin/exitmap` runs |
| 2 | mr03 dead controller | +107/−1 | +64/−3 | One check instead of two; two new guards against a stem deadlock; mock-heavy `main()` test dropped |
| 3 | mr05 queue reader | +102/−4 | +6/−2 | No-op pieces removed; kept daemon thread, bounded join, `cancel_join_thread()` |
| 4 | mr19 own circuits | — | +114 | New |
| 5 | mr15 fork while logging | — | +11/−1 | New |
| 6 | mr16 bound on the wait | — | +87/−1 | New |
| 7 | mr02 scan completion | +98/−4 | +65/−4 | Same three coupled changes; tests halved and extended; limits disclosed |
| 8 | mr08 empty exit file | +14/−2 | +7/−2 | Only the empty-list fix; case handling moved to mr09 |
| 9 | mr09 fingerprints | +237/−20 | +15/−2 | Validation subsystem replaced by `.upper()` |
| 10 | mr10 config booleans | +33/−1 | +26/−1 | Public argparse API instead of `parser._actions`; invalid values are an error |
| 11 | mr12 failed circuits | +308/−7 | +60/−3 | Registry plus one log line per failure; no lock, no CLOSED accounting |
| 12 | mr11 reliable first hop | +250/−11 | +72/−2 | Flag plus the production filter and a fallback if it matches fewer than two relays; config/CLI conflict is an explicit error |
| 13 | mr06 teardown | +159/−42 | +17 | `run_module()` rewrite replaced by 4 lines |
| 14 | mr13 first hop to probe | +87/−6 | +50/−4 | Commit body added; docs corrected |
| 15 | mr14 stats to teardown | +60/−2 | +41/−2 | Docs corrected; compatibility note |
| 16 | mr04 reap children | +121/−2 | +32 | Deadline/SIGKILL machinery replaced by one `join()` |
| 17 | mr07 controller close | +34/−7 | +7/−7 | Pure block move; test dropped |

Total for the 14 that were yours: 1,653 added lines before, 479 after.

## Findings per patch

In the order of the branch.

### 1. mr01 — Preserve non-zero exit status and exceptions in bin/exitmap
- The fix was right. `or 0` did nothing (`main()` always returns an int).
- The test loaded `bin/exitmap` through importlib and patched three things in a
  loop of five cases. Now it runs the real script twice: once where `main()`
  returns 1 and once where it calls `sys.exit(1)`. It also checks that Tor's
  data directory is gone afterwards. Reverting either half of the fix, or
  cleaning up only when no exception is raised, makes it fail.
- The commit message named "missing Tor consensus" as a case of `main()`
  returning 1; that path is a `sys.exit(1)`. Reworded.

### 2. mr03 — Terminate scan early when Tor controller disconnects
- Removed the second aliveness check inside the `except` branch (the check at
  the top of the loop covers it) and the `main()` test that needed five patches
  for four lines.
- New: `remove_event_listener()` and `controller.close()` are skipped when the
  controller is dead. If Tor dies while an event callback waits for a reply,
  stem deadlocks and both calls block forever. Against the emulator this was
  the difference between hanging and exiting in 11 of 11 runs.
- Still not fixed, and said so in the message: Tor dying while the main thread
  is inside `new_circuit()`. That deadlock is in stem, and the fix for it is
  prepared in `review/stem/` (decision 4).
- On its own this change still ends with exit status 0; the status becomes 1
  with mr01.
- If Tor dies exactly while a circuit is being requested and stem does not
  deadlock, that one circuit is counted as failed (and, with mr12, logged)
  before the scan stops. The original version's second check avoided that.
- Corrected on 2026-11-28, before submitting: the hang of `wait()` needs Tor
  to die after all circuits were requested (current `main` checks the
  controller once at that point). The single branch (`f64ddd3`) and its
  texts in `review/exitmap/gitlab/mr03/` say so; the commit on
  `phase1-upstream` (`b56db8b`) kept the earlier sentence, with the same
  code, until the rebuild of 2026-12-02: its copy there now (`f402c77`)
  has the message of `9b3f83f`, as filed.

### 3. mr05 — Bound queue-reader shutdown in EventHandler
- `put(None, timeout=1.0)` was a no-op on an unbounded queue, and the guard
  around the descriptor-missing `put()` had no reachable trigger. Removed.
- My first trim also removed `cancel_join_thread()`. The independent review
  showed that was wrong (Python joins the queue's feeder thread at exit), so
  it is back.
- The commit message lists the three confirmed ways the thread fails to
  terminate. With mr03 plus this, exitmap exited in 25 of 25 Tor-death runs
  where mr03 alone hung in 3 of 13 (the earlier review's runs, a different
  set from the 17 moments under "The order").
- The second of the three (Tor died) is only cured together with mr03: on its
  own this change never reaches the bounded join there. The message says so.
  Without mr01, a `teardown()` that raises ends in exit status 0 and no
  message instead of a hang.
- No test: a real one costs the 5-second timeout, a fast one only asserts mocks.

### 4. mr19 — Count only our own circuits, and each only once (new)
- Found in the measurements on our server, not in the review. Of four scans
  of upstream `main` on the Tor network (Tor 0.4.9.15), one hung after counting
  a conflux leg and two second reports (103 built or failed for 100
  circuits), and one ended while a circuit was still being built,
  after Tor had reported another one as failed twice. The issue draft, the
  merge request text and the evidence are in `mr19/`.
- Round 4 (2026-11-30) ran mr19 on the Tor network: of three scans of
  upstream `main`, two ended with one or two of exitmap's circuits neither
  built nor failed (one after a `KeyError` for a conflux leg), and none of
  three with mr19. Our deployment, moved to `e842f99` with your approval:
  before, at least 38 of 78 scans had ended with 1 to 3 circuits unresolved;
  in the 16 scans of its first cron run with mr19, none. The merge request
  text has both.
- Round 3 (2026-11-30) counted Tor's second reports in all 50 scans with
  exitmap's debug log: 28, in 21 scans. In at least 17 of them, 16 with our
  patches, the scan ended while some of exitmap's circuits were neither
  built nor failed. In rounds 1 and 2 the waits measured for mr16 came
  from 43 of these 50 scans, all without mr19; round 4 measured them with it
  (see mr16 below and `production/evidence.md`).
- Checked in four checks against Tor's source at tag tor-0.4.9.15 and in
  four reviews of the patch and its texts; their findings are applied (see
  `mr19/README.md`).
- In the series it adds its tests to the file which mr03 creates. Its single
  branch, for upstream `main` while !62 is open, creates that file itself;
  under our plan of 2026-12-01 and 2026-12-02, MR A is filed only after !62
  and !63 are merged (see the note at the top).

### 5. mr15 — Do not fork module processes while a log message is written (new)
- Not one of your branches. Local branch `mr15/fork-safe-logging`, one commit
  on upstream `main`, no conflict with any of the 14.
- The bug is in upstream today (see decision 1). There it usually costs one
  exit relay silently, because the blocked process is terminated at the end of
  the scan; with mr02 and without mr16 it would block the scan. Its commit
  message describes the completion rule as it is before mr02, so it has to
  stay ahead of mr02.
- The fix holds the locks of the root logger's handlers around
  `proc.start()`, so no other thread is inside a write at the moment of the
  fork. An independent reviewer could not break it: no deadlock in the parent
  in a stress test with two forking threads, and no hang in 322 emulated
  scans.
- In a loop that logs constantly, upstream's `EventHandler` finished 0 or 1
  of 200 probes with a log file and anything between 0 and 174 of 200 with
  stderr; with the fix 200 of 200 in every run.
- `PYTHONUNBUFFERED=1` hides the problem for stderr (not for `-o`), because
  stderr then has no buffer lock. This container sets it, which misled two
  earlier reviewers into calling stderr safe.
- No test: a real one needs threads and a fork, a fast one would only assert
  mocks. The issue draft has two reproducers instead.

### 6. mr16 — Stop waiting for module processes which never report back (new)
- Not one of your branches; written at your request of 2026-11-27. Local
  branch `mr16/bound-module-wait`, one commit on upstream `main`. Decision 1
  has what it does, what it costs and what is left to decide.
- Three independent design studies arrived at the same mechanism and the
  same place in the series; the patch is their common core. What only one of
  them had is left out: a table that names the abandoned exits, and a helper
  method.
- An adversarial review (two reviewers who tried to break it, one who read
  it as gk and juga would, one who checked every sentence) changed four
  things:
  - On `main`, and before mr02 in the series, the correction now counts
    exactly what `check_finished()` still waits for there. It used mr02's
    arithmetic before, so on `main` a later module of the same run would
    have stopped waiting for some of its own probes too early. That is gone,
    except after a give-up on a circuit that Tor never reported: it counts
    as failed, and `main`'s rule then lets a later module end one probe
    early for it, as for any failed circuit. mr02 now changes that one line
    together with its own rule.
  - The two tests were rewritten. They passed on 16 of 23 altered versions
    of the change, one of which made `wait()` never return. They now patch
    the clock. Of the 25 alterations in the mutation script, among them all
    that the reviewers found, every one that applies fails them, on the
    single branch, in the series and at the tip, except the two that remove
    a `max(0, ...)`; those matter only when more circuits were counted than
    requested.
  - Commit message: the first paragraph says where the exception comes from
    (`check_finished()` stops waiting for one module per failed circuit);
    "what we give Tor to start" instead of "to bootstrap" (the 300 seconds
    are for 75 percent of the bootstrap); and it says that the five minutes
    also pass while exitmap is stopped with Ctrl-Z.
  - mr02's message in the series: "terminated at the end of the scan"
    instead of "right away", and its last paragraph no longer says that
    with `==` the scan "never finishes": with mr16 it ends after five
    minutes. The single branch of mr02 keeps the wording for `main` without
    mr16.
- Written down instead of changed: a probe that reports back in the
  millisecond after the give-up is counted twice (mr18 fixes that
  separately; after a stop with Ctrl-Z it is far more than a millisecond, see
  "Separate: mr18"); circuits given up on are
  counted as failed but not logged by exit relay (mr12); stopped time
  counts; the issue draft has two sentences for `doc/HACKING.md` in case gk
  asks for them.
- The limit is a constant, `IDLE_TIMEOUT = 300`, and the clock is the time
  since the last message from any probe, counted only once all circuits are
  requested. It is not the timeout that #64
  removed: that one was 5 seconds on `queue.get()`, counted during the whole
  scan, and ended the reader thread when it fired. The commit message says
  so.
- On the branch the commit adds its check to the loop that mr03 gave
  `wait()`. On its own branch it has to introduce the loop itself, so the two
  single branches conflict in `wait()`; the commit on `phase1-upstream` is
  the resolution.
- Two tests: `wait()` leaves the counters alone before the limit and
  corrects them after it; a message read from the queue moves the clock.
  Both fail without the change and neither can hang.
- On the Tor network (rounds 1 to 4): `wait()` gave up in none of 35 scans
  with mr19 and in none of 110 without it. In the 19 of the 35 logged at
  debug level, the longest wait without a message was 271.5 s and ended when
  Tor gave up on the last circuit's first hop (`KeepalivePeriod`, about five
  minutes after its last write).
  So the five minutes are about as long as Tor's own wait; when `wait()`
  gives up first, it counts as failed a circuit which Tor would fail seconds
  later, except for a first hop which answers just in time (one circuit in
  our data). I recommend keeping 300 s; `production/evidence.md` has the
  paragraphs for the merge request.

### 7. mr02 — Fix scan completion accounting in EventHandler
- This is the real bug of the set. With one failed and one built circuit,
  upstream ends the scan after 0.0 s and kills the running module. Against a
  control-port emulator with 10 exits and 2 failed circuits, upstream probed 6
  or 7 of 8 built circuits, depending on timing, and the fix 8 of 8.
- Your production fork never had this fix: it softened the bug with the grace
  period in `shutdown()`. So this code is new, not 9 months old. Same for most
  of mr01–mr10.
- The three parts have to stay together: with only the first, a built
  circuit which gets no module process blocks the scan, on `main` for good
  and with mr16 until `wait()` gives up. Since mr19 these are no longer Tor's
  own circuits, but circuits of another controller, or of an earlier module
  whose scan ended before Tor reported them, e.g. because a circuit was
  counted twice.
- Two limits are stated in the commit message. A module process that never
  reports back now delays the end of the scan until `wait()` gives up on it
  (before, it was terminated at the end of the scan if enough circuits had
  failed); that sentence relies on mr16, see decision 1. And a circuit
  which is counted twice (one which Tor rejects with 551, or a late failure
  of a circuit of an earlier module) can still end a scan one circuit
  early.
- In the series the commit also changes one line of mr16's `wait()`, so that
  a give-up counts the module processes of all built circuits, as the new
  rule does. The single branch, made for `main` without mr16, has neither
  that line nor the sentences about `wait()`: there such a process "now
  blocks the scan".

### 8. mr08 — Do not scan all exit relays if the exit file is empty
- Split: this MR keeps the empty-list fix (2,290 exits selected for an empty
  list on the test consensus), mr09 gets the case handling. Retitled.
- Not covered, and unchanged from upstream: an empty *argument* (`-E ''`,
  `-e ''`) still means "option not given" and scans everything.

### 9. mr09 — Accept lowercase fingerprints for -e/--exit and -E/--exit-file
- Before: three helpers, `$` prefixes, `#` comments, BOM handling, de-duplication,
  validation before bootstrapping, and a new parameter on `select_exits()` and
  `run_module()`. None of it existed in the production fork.
- After: `.upper()` in two places. Lowercase lines in a mixed-case exit file
  were being skipped silently, which is the stronger argument and is now in the
  commit message. Retitled; the branch name still says "validate".

### 10. mr10 — Parse boolean options from exitmaprc as booleans
- `parser._actions` is private; `parser.get_default()` does the same job.
- An invalid value is now `exitmap: error: bad_exits in <file>: Not a boolean:
  maybe` instead of a warning that drops the option. An empty value used to
  count as false and is now an error too.

### 11. mr12 — Track and log failed circuits by exit relay fingerprint
- Before: a lock, five internal collections, per-module reset, and CLOSED
  events counted as failures (which changed `failed_circuits`, and so scan
  completion).
- After: `pending_circuits` and `failed_circuit_relays`, one INFO line when a
  circuit fails. It replaces the debug message for circuits which could not
  be created, which carried the same data. A lock around `new_circuit()` was
  considered and rejected: it would add a deadlock when Tor dies during that
  call.
- Known limit, in the commit message: a FAILED event handled before
  `new_circuit()` returned cannot be attributed. How often that happens
  depends on how soon the event follows the reply. In the emulator, of 300
  failing circuits, none were lost when the event came 5 ms or more after the
  reply, a few at 0.2–1 ms (0–8; up to 26 on Python 3.10), and anything from 2
  to over 100 when it followed immediately. Against a real Tor (the private
  network on this machine) it happens when the first hop fails at once,
  e.g. a relay on the same host that refuses the connection: Tor's FAILED
  event came 40 to 300 microseconds after the reply, before exitmap stored
  the circuit, and 8 to 20 percent of those failures were not attributed.
  Failures further along the path (0 of 300) and built circuits (0 of 100)
  lost nothing. The circuit then also stays in `pending_circuits`, one small
  entry per lost failure; nothing reads it. The original version matched
  such early events, at the price of the lock and the extra bookkeeping.
- An outside review suggested an `_early_failed` dict without a lock. It is
  not race-free: four of the six orders of its operations still lose the
  failure (83 in 100,000 runs with ordinary thread switching). A small lock
  inside `Statistics`, held only around the two dict operations and never
  around a call to Tor, lost nothing (+23/-2 lines and a test). I kept mr12
  small for upstream; the locked version is ready as a follow-up for your
  fork if dnshealth's `circuit_failures.json` has to be complete. When you
  submit mr12, its sentence about the limit can read: "If Tor reports the
  failure of a circuit before new_circuit() has returned, e.g. because the
  first hop refused the connection, the failure cannot be assigned to an
  exit relay: it is only counted, as before, and the circuit stays in
  pending_circuits."
- The entries are kept for the whole run, like the counters: a later module
  still sees the failures of earlier ones.
- `failed_circuit_relays` keeps the shape dnshealth reads.
- It belongs after mr03: without mr03 exitmap keeps requesting circuits
  after Tor died, and each of the remaining exits would be logged and
  recorded as a failed circuit.

### 12. mr11 — Add --reliable-first-hop option using filtered guard selection
- Removed: fingerprint de-duplication (a consensus has no duplicates), `None`
  bandwidth guards in relayselector (0 of 7,587 relays in the test consensus),
  and 25 lines of config-file handling.
- The filter is exactly the production one, and so is the log line "Using N
  reliable guards for first hop."
- The fallback to all relays from your original MR is kept, with its
  threshold (fewer than two matching relays, since an exit relay is never its
  own first hop). My first trim dropped it; the final cross-check showed why
  it is needed. While fewer than three bandwidth authorities are measuring,
  every relay in the consensus is unmeasured (dir-spec; it happened in
  February 2018). `-r` would then end every scan at the first circuit with an
  `IndexError`. The production code has no fallback and would do the same
  with `RELIABLE_FIRST_HOP=1`. Now a warning is logged and all relays are
  used.
- A first hop from the config file plus `-r` used to be accepted silently with
  a misleading log line; now it is an error. `-i ''` overrides the config file.
- Added `-r` as short option, as every other option has one.
- Wording follows gk's !44 request ("authority-measured", not "measured
  bandwidth"), and the commit message gives the raw numbers from #65 (15 of 318
  against 5 of 318) rather than only percentages.
- Left alone: `reliable_first_hop = true` in the config file cannot be
  switched off on the command line, like the other boolean options.

### 13. mr06 — Call module's teardown() if no exit relays are selected
- Before: `run_module()` re-indented into one try/finally, teardown moved out
  of `EventHandler`, a `can_teardown` flag, swallowed exceptions, and a moved
  `total_circuits` increment that changed nothing. One of its four tests passed
  without the fix; test modules were named `dummy_mr5`.
- After: `teardown()` is called before `ExitSelectionError` is raised, which is
  the one early error exitmap survives. Real but small effect: patchingCheck
  no longer leaves its reference file in `/tmp`.
- If this and mr14 both land, this call must pass `stats=stats`, and the one
  that lands second has to carry it (mr14 in the order above). Git, the tests
  and flake8 all stay quiet if it is forgotten. `phase1-upstream` (before
  the rebuild of 2026-12-02, which leaves mr06 and mr14 to our fork) had the
  change, plus a stricter assertion in mr06's test that fails without it;
  both sat in its mr14 commit, which therefore differed from the mr14 branch
  by those two lines.
- Needs mr01 before it: if `teardown()` raises when no exit was selected, the
  run stops there, and without mr01 it ends with status 0 and no message.

### 14. mr13 — Pass circuit first_hop fingerprint to module probe()
- The commit had no body. The HACKING.md sentence about `destinations` was
  inaccurate and is gone; only `first_hop` is described.
- A `probe()` outside the tree that does not accept `**kwargs` fails with a
  `TypeError` for every exit relay. All modules in the tree accept them, and
  the commit message says that others need to. That is not new for a module
  written to the letter of `doc/HACKING.md`: upstream already passes
  `destinations=`, which the documented signature lacks. What mr13 breaks is
  a module that names `destinations` but has no `**kwargs`.

### 15. mr14 — Pass scan statistics to module teardown()
- A module with `def teardown():` now gets a `TypeError`. On upstream alone
  that is swallowed by `bin/exitmap` and exitmap hangs at exit; with mr01 and
  mr05 merged it is a traceback and exit status 1. Hence the order.
- HACKING.md now says the `Statistics` object is shared by all modules of a run.

### 16. mr04 — Reap terminated module processes during EventHandler shutdown
- 36 lines of shared deadlines, SIGKILL escalation and exception handling for
  children that die on SIGTERM anyway, plus an 86-line test of mock call
  order. Now `proc.join(timeout=1)` after `terminate()`.
- Honest value: tidying. The one real effect is that probes are gone before
  `teardown()` runs.

### 17. mr07 — Close Tor controller when --first-hop is absent from consensus
- Correct, but nothing observable changes: the process exits right after and
  Tor is owned by it. Now a pure move (`git diff -w` shows one line). The
  26-line test with six patches is gone.

## If you submit them as separate merge requests

This section is about the 17 patches and their single branches as they
were before the rebuild of `phase1-upstream` on 2026-12-02.

Of the 120 pairs of the first 16 single branches, one conflicts in a source file: mr03
and mr16 both turn the single line of `wait()` into a loop. The resolution
is the loop with both checks, as on `phase1-upstream`. The single branch of
mr19 adds a second one: it and mr02 both add a check at the top of
`new_circuit()`; the resolution is mr19's filter first, as on
`phase1-upstream`, where mr02's commit already sits on mr19. Test files
conflict in 20 pairs of the first 16, and mr19's single branch, which
creates `test/test_eventhandler.py` as well, conflicts there with all
others which do:

- `test/test_eventhandler.py` is created by mr02, mr03, mr04, mr13, mr14,
  mr16 and mr19 with the same fixture. Only one of them can be open at a
  time without a rebase.
- `test/test_exitmap.py`: mr03/mr11/mr12 add a test at the same place, as do
  mr06/mr09 and mr10/mr11.

Rebasing the single branch of mr02 onto a `main` that has mr16 applies
without a conflict in `src/eventhandler.py` but keeps
`- self.stats.failed_circuits` in `wait()`; the mr16 test then fails. Use the
commit from `phase1-upstream`, which removes that line.

`phase1-upstream` has no such problem, because each commit there already
builds on the ones before it. Its commits differ from the single branches
only in these two test files and `tox.ini` (each commit holds exactly its own
tests and imports), in the two lines of the mr14 commit named under mr06,
in `wait()` of the mr16 commit, which there adds its check to mr03's loop,
and in the mr02 commit, which there changes one line of that check and has
the comment on its exit-relay check and the commit message which fit after
mr19 and mr16. Once mr19 is upstream, the tests of the single branches of
mr02 and mr13 need `purpose` and `build_flags` on their circuit events, as
their commits on `phase1-upstream` have.

## What changes on your `main`

Compared with the production code. The first two are upstream's behaviour
and were already on `main`:

- The directory that holds Tor's data directory (`-t`) must be sticky, like
  `/tmp`, or owned by you with mode 700. Production accepted any parent.
  Otherwise exitmap prints "Parent directory ... is not owned by the user or
  hasn't mask 700." on stderr, does not start Tor and exits with status 1.
  Your deploy wrapper used `$HOME/exitmap_tor*` when it was last in this
  repository, and Ubuntu creates home directories with mode 750.
- `-d/--build-delay` defaults to 3 seconds again (production: 0). The wrapper
  passed `--build-delay` itself, so only runs without the option change: they
  wait 3 s between circuits, about 1.9 hours for 2,290 exits.
- Exit files must hold bare 40-digit fingerprints, one per line, in any case.
  `$` prefixes, trailing comments and a BOM are not understood. That is the
  same as production and upstream; only the current `main` accepted them.
- Exit status: 1 when Tor dies or exitmap fails (new), 2 for an invalid
  boolean in the config file or `-r` together with a first hop, and still 0
  when no exit matches. Treat status 0 with zero circuits as "nothing
  scanned".
- Failed circuits are logged one per line when they happen: `Circuit with exit
  relay "X" and first hop "Y" failed because: R`. If Tor dies, the message is
  upstream's "Terminating because the controller is not alive."
- `scan_stats.json`: `unresolved_failures` keeps its meaning from
  production, the number of failed circuits that could not be assigned to an
  exit relay. A failure that Tor reports before `new_circuit()` has returned
  is no longer among them: the fork-only lock commit (the mr12 limit above)
  assigns it once the circuit's hops are known, so it is in
  `circuit_failures.json`. Still counted there: circuits that `wait()` gives
  up on, and the second count of a circuit that Tor rejects with 551 (see
  "The outside review"). Since mr19 (`e842f99`), failed circuits which Tor
  built on its own and second reports about ours are no longer counted. The
  number is exact only if dnshealth is the only module of the run.
- dnshealth still accepts `terminated_relays` and `controller` in
  `teardown()`, but nothing passes them any more.
- A probe that never reports back: production gave the remaining probes 10
  seconds at shutdown, terminated them, logged "Terminated N stalled relays"
  and recorded their exits as timeouts. Now every probe is waited for, and
  exitmap gives up five minutes after the last message from any probe
  (decision 1). The log then has one warning with the number of probes, not
  their exits, and dnshealth writes no result for them. Circuits that never
  got a result are counted as failed and show up in `unresolved_failures`.
- With mr18, no report from a module process and no circuit event that
  arrives after the end of a module's scan is counted, and no probe is
  started for a circuit built after it. A probe
  that reports back right after `wait()` gave up, which is likely after a
  stop with Ctrl-Z, no longer makes the next module of the run end early.
  dnshealth usually runs alone, so on your scans this mostly keeps the
  final numbers right.

## The snapshot branch, your `main` and `phase1-upstream`

`claude/gallant-newton-bdte6o` is the snapshot. Its tree is your `main` plus
the `review/` folder. Its first parent is `main` (`e842f99`); the single
branches mr01 to mr19 (mr01 also as it was submitted, `cb56066`; mr18 as
rebuilt on `07ae9a9`, the `phase1-upstream` of 2026-11-29, replaced on
2026-12-02) are further parents, and so is the snapshot before it. Keep
this branch: it is the only GitHub branch that holds the single branches.

Your `main` is linear. On top of the 16 commits of the earlier
`phase1-upstream` (`a212bd7`) it has six more:

| Commit | What | Author and committer |
| --- | --- | --- |
| `c399526` | mr17, the torsocks fix | `1aeo <tor@1aeo.com>` |
| `a8323f7` | mr18 (the same change as `fc40ee8`) | `1aeo <tor@1aeo.com>` |
| `15fa2a0` | fork: dnshealth module and deploy shims | `1aeo <github@1aeo.com>` |
| `d2f36de` | fork: dnshealth error prefixes (PR #21) | `1aeo <github@1aeo.com>` |
| `ffdda25` | fork: the locked mr12 bookkeeping ("attribute early circuit failures") | `1aeo <github@1aeo.com>` |
| `e842f99` | mr19, ported: the same change as its branch, plus the comment of mr02's check and `purpose` and `build_flags` on the circuit events of the older tests; its message says what differs on `main` | `1aeo <tor@1aeo.com>` |

All of them are unsigned and carry no trailer. The full suite (155 tests)
passes on Python 3.10 to 3.13 and flake8 is clean. This session moved
`main` from `ffdda25` to `e842f99` on 2026-11-29, a fast-forward, with your
approval.

`main`'s history keeps the earlier commits, with mr19 on top. The
`phase1-upstream` rebuilt on 2026-11-29 (`07ae9a9`, replaced on 2026-12-02)
has mr19 as its fourth commit instead, and
with mr17, mr18 (`cf8a081`) and the three fork commits on top it gives
exactly the code of `main`: no file differs. So `main` needs no force push.
If you want its history to follow the new order as well, that is a rebuild
and a force push; say so. Since 2026-12-02 `phase1-upstream` (`3536731`)
holds the series of the note at the top instead, whose code `main` does not
have.

The first fork commit needed three adaptations: the `RELIABLE_FIRST_HOP` shim
moved to the new place in `iter_exit_relays()`, one dnshealth test uses the
new `Statistics` names, and dnshealth computes `unresolved_failures` from the
counters, because the `_early_failed` attribute it used to read is gone.
(`stats=stats` for the second `teardown()` call is in the mr14 commit of
`phase1-upstream` before the rebuild of 2026-12-02, see mr06 above.) The
second one (PR #21, the dnshealth error prefixes) applies unchanged on top.
The lock commit brings
`_early_failed` back, now inside `Statistics` and under a lock; dnshealth
does not read it.

`phase1-upstream` on GitHub was moved from `a212bd7` to the rebuilt
`07ae9a9` on 2026-11-30, as you asked, with `--force-with-lease`. `a212bd7`
is still in the history of `main`. On 2026-12-02 it was rebuilt on upstream
`main` `6e6e3e24` and moved from `07ae9a9` to `6fa72da`, with your approval
(see the note at the top); `07ae9a9` is still reachable as the parent of
`cf8a081`. On 2026-12-02 it was then moved from `6fa72da` to `3536731`,
with your approval, for MR E (decided on 2026-12-02): the eleven commits
of `6fa72da` up to MR D (`ba99e59`), then MR E (`bf9077f`), then mr08 to
mr10, mr12 and mr11 with the same changes and messages as on `6fa72da`;
`6fa72da` itself is not in the history of `3536731`.

**The git commands, in order.** In your clone of `1aeo/exitmap` from GitHub.

1. Get the snapshot, which holds every commit below:

```bash
git fetch origin claude/gallant-newton-bdte6o
```

2. Update your local `main` and `phase1-upstream`. The `checkout -B`
   commands drop local commits on these branches that are not on GitHub:

```bash
git fetch origin main phase1-upstream
```

```bash
git checkout -B phase1-upstream origin/phase1-upstream
```

```bash
git checkout -B main origin/main
```

3. Only if you want the single branches locally, for separate merge
   requests (they are parents of the snapshot, so step 1 fetched them):

```bash
git branch -f mr01/preserve-exit-status cb56066c77d349f1811a794bad69e1925cf48643
git branch -f mr02/fix-check-finished 0b90e9a7c50604b0ab7f74f5a178365c86d14774
git branch -f mr03/detect-dead-controller f64ddd39469a306ee0651f6f02d7411b30b6657b
git branch -f mr04/reap-terminated-children e8bb3cb5eb3bc97faa0241126a90fb9381f7f59a
git branch -f mr05/bound-queue-shutdown 5164056c94649530fcdaa7d5770d3bfc6438a9e2
git branch -f mr06/teardown-on-early-errors 8cd1f962c304348ba9177f4abcd064a5a9d8a00d
git branch -f mr07/fix-first-hop-controller-leak f5d4f941dcb99a0979b85fa6a7d41448ebce431d
git branch -f mr08/fix-requested-exits-filter bad761af15dd5c2f528fbf7b0d4ca056b1b6e09c
git branch -f mr09/validate-exit-fingerprints 60ccaf90f008fc09756491cff11c2c6d53c86737
git branch -f mr10/parse-config-booleans a825d0e6db5ce558fba40c7449e3d19babfb2dbf
git branch -f mr11/reliable-first-hop 8affc7bb27a0e16ce30a1a7392c05a36843e2030
git branch -f mr12/track-failed-circuits 05e99910b39f554ab409b2806e614c8b5c6c71b8
git branch -f mr13/pass-first-hop-to-probe 3ab0e147248c1384696f357fc16d986d1a0f8fca
git branch -f mr14/pass-stats-to-teardown 229ebeba31cccebaf5ff4b7b98f4c9f2353e8171
git branch -f mr15/fork-safe-logging 6aea7e2b4efda6263ab5ea4c70deba3ad14d0a1c
git branch -f mr16/bound-module-wait d33d69db55f639f158eb210cb4aa5ece2292eb55
git branch -f mr17/send-queue-once 2e4e15a6a55cad83651081117655158d06883995
git branch -f mr18/ignore-late-events cf8a0811af54e13aa8c773dc71f5b778a8ced57e
git branch -f mr19/count-own-circuits 697c1e9adf67ae671c7bf053c33ca2c8ef9ab47e
```

`mr16/bound-module-wait` (`d33d69d`) and `mr18/ignore-late-events`
(`cf8a081`) are superseded since 2026-12-02 and are not to be filed: both
are folded into MR C. The branches of mr02 and mr15 are not filed on their
own either (mr02 is folded into MR C, mr15 into MR B), mr04's is replaced
by MR D and mr07's is dropped, and mr06, mr13 and mr14 stay on our fork;
mr19's branch (`697c1e9`) is MR A's code, and mr17's (`2e4e15a`) stays.

For GitLab nothing here pushes; each push there needs your approval first.

## Separate: the torsocks fix for #46 (`mr17`)

Not part of `phase1-upstream`. It is ready as the branch
`mr17/send-queue-once` (one commit on upstream `main`, 3 lines of code and a
16-line test), with its texts in `review/exitmap/torsocks/`.

**The bug.** `src/torsocks.py` announces the n-th connection of a probe n
times. `_Torsocket.__init__` replaces an entry of PySocks'
`_proxy_negotiators` with a wrapper around the previous entry, and that dict
belongs to the class, so every new socket wraps the wrapper of the one
before. The second message makes exitmap attach stream `None`, and the
stream Tor reports next is never attached; after two minutes the module
gets `0x06: TTL expired`. It came with the port to Python 3 (4d678bc,
2020). It hits every module that opens more than one connection per probe,
`rtt` in the tree among them. It does not hit the DNS modules or dnshealth,
which use `resolve()`.

**Your condition.** You said on 2026-11-27 to fix it only if it resolves an
open upstream issue. #46 (open since 2023, "Support scanning multiple
targets over the full exit list") is the one: both approaches described
there open all their connections in one probe process and hit this bug. gk
had linked #46 to !5, and the notes of !5 from February to May 2021, which
nobody here had read before, show this bug's pattern: `Attempting to attach
stream None to circuit 4.`, attachers that pile up, and `prepare()` called
again and again with the circuit and no stream. gk called it "a hard to
track down bug" and closed !5 in 2022. No other open issue is resolved by
it; #4 (circuit build errors) has one connection per probe.

**Tested against a real Tor.** The Tor 0.4.9.11 installed here ran a
private network of three relays inside a network namespace with only
loopback, so nothing left the machine. With the real `bin/exitmap` and a
module that fetches several URLs per exit, connection 2 failed in 27 of 27
probes on upstream `main`; with the fix none of the 243 connections that
should have worked failed. `rtt` got 1 of its 10 measurements per exit,
with the fix 10 of 10 (one run, three exits). The fake Tor gave the same
picture.

**Why "Relates to #46" and not "Closes".** #46 has no logs, so nobody knows
whether this was all art saw. Tor also closes a circuit that has been in
use for more than 10 minutes (`MaxCircuitDirtiness`) while a probe pauses
between targets; the fix does not change that. The comment for #46 offers
to change the commit to "Closes #46" if gk agrees.

**How to send it.** No new issue: open the merge request with
`review/exitmap/torsocks/mr-description.md`, then post
`review/exitmap/torsocks/issue46-comment.md` in #46 with the number of the
merge request. Any time, independent of the 17; a reviewer found no reason
to put it into the branch, which would renumber patches 13 to 17. Since
2026-12-01 our plan holds it back until !62 and !63 are merged (see the
note at the top).

## Separate: mr18, late reports after the give-up

Superseded on 2026-12-02: mr18's change is part of MR C's first commit on
the rebuilt `phase1-upstream` (`2aa3a22`), and `cf8a081` is not to be filed
(see the note at the top).

Not part of `phase1-upstream` before its rebuild of 2026-12-02. It was
ready as the branch `mr18/ignore-late-events` (`cf8a081`, one commit on
`07ae9a9`, the `phase1-upstream` of 2026-11-29; before mr19 entered the
series it was `fc40ee8` on `a212bd7`, with the same code; author and
committer `1aeo <tor@1aeo.com>`, no trailers), with its texts and evidence
in `review/exitmap/mr18/`. You asked for it on 2026-11-28, after the
outside review had found the race and its proposed lock did not close it.

**The bug.** When mr16's `wait()` gives up, it counts the circuits that are
neither built nor failed as failed and the module processes that have not
reported back as finished, because all modules of a run share the
statistics. A module process can still report back, and Tor can still
report one of those circuits, until `shutdown()` has removed the listener and
terminated the processes. Each is then counted twice: after a late report
the next module of the run stops waiting for its module processes one too
early, after a late FAILED for its circuits, and after a late BUILT exitmap
starts a module process that is terminated at once, so the next module waits
for it until `wait()` gives up again.

**How likely.** After a hang the window is a few milliseconds. After a stop
with Ctrl-Z it can be wide open: when exitmap continues, `wait()` gives up at
once unless a message comes first, and the module processes, continued with
it, report back just then. Against the emulator (limit 5 s, two modules of 10
exits, exitmap stopped for 7 s while the first module's probes ran), on
Python 3.11 to 3.13 `wait()` gave up in 17 of 28 runs without the fix, and
the second module then ran only 0 to 3 of its 10 probes. With the fix it ran
all 10 in all 28 runs. On Python 3.10 the emulator's sleeping probes keep
sleeping after SIGCONT and never report back in time, so these runs show
nothing there; a probe that waits in `recv()` shows the same race on 3.10.

**The fix** (+26/-12 in `src/eventhandler.py`, a 33-line test). `wait()`
sets `already_finished` and `finished_event` and corrects the counters while
holding `check_finished_lock`. The queue reader and `new_circuit()` count only
while holding that lock and only if `already_finished` is not set, and
`new_circuit()` then starts no module process either. Since
`already_finished` is also set by a normal end and by the controller's
death, this holds after every end of a module's scan. One consequence, named
in the commit message: when a circuit which is counted twice (e.g. one which
Tor rejects with 551) ends a scan early, the exits whose circuits are built
after that are no longer probed
(before, they were if their probe ended in time; otherwise the next module
waited for it).

**Review.** Four reviewers and a skeptic for each finding. None found a
problem in the code; they found wording and evidence to correct, and two
gaps in the test. What changed after it:

- The first sentence of the commit message said that `wait()` counts "their
  circuits", the circuits of the silent module processes, as failed. It
  counts the circuits that Tor has not reported yet; corrected.
- Ctrl-Z was told as certain; it is a race, and the text now says so.
- The new paragraph on the early end of a scan, above.
- The test now also checks that the queue reader handled the late report
  and went on to the shutdown signal: before, a reader that hangs on the new
  lock, dies or skips the report passed it. It moved next to mr16's test, so
  that the commit also applies on the series up to mr02, without mr04's
  test.
- The README claimed the race scripts catch the versions without one of the
  locks. They cannot (`wait()` sets the flag before they deliver anything).
  `trace_pause.py` now does: it holds the reader or `new_circuit()` on the
  counting line while `wait()` gives up, and each version without a lock
  counts twice. Two altered versions in the mutation script landed in the
  wrong function; fixed, and the script now refuses an ambiguous anchor.
- The merge request text has a reproducer that needs no Tor (2 module
  processes counted for 1 built circuit without the fix, 1 with it), and
  names the Python versions behind its numbers.

**How to send it.** After the merge requests of mr03, mr19, mr16 and mr02
are merged (mr02 in its `phase1-upstream` form): cherry-pick `cf8a081` onto
upstream `main`, end the message with `Relates to #<issue of mr16>.`, and
open the merge request with `review/exitmap/mr18/mr-description.md`. No issue
of its own; the merge request of mr16 names this limit and says that the fix
will follow.

The fork-only lock commit for your `main` was reviewed in the same round:
its last line was parsed by git as a trailer (`Fork-only: ...`) and is a
sentence now, the pop of a built circuit takes the lock as well, so that the
message's claim holds, and a test now covers the one line in
`iter_exit_relays()` that makes it work (without it, reverting that line
passed all tests).

## The outside review (Gemini)

An outside review of this snapshot raised six concerns about the code and
added notes on production and on the git commands. Each was tested; the
scripts are in this session's scratch space.

- mr16: a lock around the give-up, to close the race with a late report or
  circuit event. The race is real and documented; the proposed lock changes
  nothing (15 of 15 cases identical), because the threads that increment the
  counters do not take it. No updates are lost on CPython 3.10 to 3.13. A
  real fix is about 7 lines in three methods. At first not adopted, for a
  window of about a millisecond after five silent minutes; at your request
  it is now the separate patch mr18, and a test with Ctrl-Z showed that the
  window is much wider after a stop (see "Separate: mr18").
- mr12: the lost attribution and a stale `pending_circuits` entry. Both
  real, see finding 11; the lock-free fix it proposed is not race-free.
- mr04: shutdown taking N seconds. Only for probes that ignore SIGTERM, and
  then its two-loop version is just as slow; ordinary probes take about
  0.6 ms each. mr04 stays out of the submission.
- mr11: the removed bandwidth guard. Its premise (that stem marks such a
  relay as unmeasured) is wrong, and `-r` would raise a TypeError on a relay
  without a "w" line; but Tor's authorities always write that line, and
  Tor's own code calls a missing one something that "should never happen".
  Left out; it would be one changed line in mr11.
- mr06, mr09, mr11, the production differences and the git notes: accurate
  apart from details (an Onionoo error does call `teardown()`; a bad `-e` or
  `-E` ends with status 0, only `-i` fails). Two of its points corrected
  slips in this report: production logged counts, not fingerprints, and the
  mr13 note on `**kwargs`.
- Found on the way, older than all of this: when Tor rejects an
  EXTENDCIRCUIT outright (reply 551), exitmap counts the circuit as failed,
  and the CIRC FAILED event Tor sends right after is counted again (22
  failures counted for 20). That can end a scan before its last circuits
  are built. Not fixed; mr19 names it as what it does not change.

## How this was checked

- Every commit of `phase1-upstream` (before the rebuild of 2026-12-02)
  passed the tests and flake8 on its own on Python 3.10 to 3.13 (64 runs on
  a212bd7, 2026-11-28). After mr19
  entered the series, every commit of the rebuilt branch (`07ae9a9`) and mr18
  passed again with Python 3.13, the tip and mr18 also with 3.10 to 3.12
  (`mr19/results/series-tests.txt`). The tip of the earlier branch
  (`a212bd7`) had the same tree as the stack that was reviewed before the
  reorder; the tool that rebuilt it reproduces that old stack commit by
  commit when it is given the old order. `07ae9a9` differs from `a212bd7`
  only in mr19's filter and tests, mr02's comment and the circuit-event
  fields in the tests. Each single branch passes on its own. Every commit
  that adds tests has at least one that fails when its change is reverted
  (19 of the 20 new tests of the first 16 patches, mr11's fallback test
  when the fallback alone is removed; 4 of mr19's 5 fail without it, the
  fifth checks that our circuits are still counted).
- The order: the three rankers read every diff and ran the real
  `bin/exitmap` with stem 1.8.2 against the emulator. One of them ran every
  prefix of the series (in an order that differs from the final one only in
  the position of mr13, which it had before mr06, and in lacking mr19)
  through 24 normal and 17 Tor-death scenarios: no prefix was worse than upstream, apart from the two
  trade-offs that belong to the patches themselves (mr02: decision 1; mr13
  and mr14: modules outside the tree).
- Before that, three independent reviewers and two rounds of cross-checks
  ran the real `bin/exitmap` and stem 1.8.2 against control-port emulators
  (normal scans, failing circuits, Tor dying at chosen points). Each finding
  was then attacked by a second agent; what survived is in this report.
- mr18 and the fork's lock commit (2026-11-28): the unit tests on Python
  3.10 to 3.13, 26 altered versions of mr18 (22 caught by the tests, the
  three without a lock caught by `trace_pause.py`, one harmless), the race
  scripts, the reproducer without Tor, and the Ctrl-Z runs against the
  emulator on all four versions. Then four reviewers (logic and threads, a
  maintainer's reading, every factual sentence, the fork commit and the new
  `main`) and a skeptic for each finding; what they found is under
  "Separate: mr18". A reviewer's stress test of the lock commit (20,000
  circuits, some failing before `new_circuit()` returned and some at the
  same moment, Python 3.10 to 3.13) lost no attribution; only circuits built
  before `new_circuit()` returned stayed in `pending_circuits`, which is
  harmless. Without the commit, all 4,158 early failures were lost. (That
  run was made with the first version of the commit; the final one also
  takes the lock for a built circuit and adds a test.)
- mr03 and mr05, again before submitting (2026-11-28): the tests on four
  versions, the two snippets of mr05's issue, the emulator's 17 moments at
  which Tor dies (upstream hangs in 11, mr03 in 6, mr03 with mr05 in 1, and
  with the stem fix as well in none), and the first two cases of mr03's
  issue against the private Tor network below.
- There was no access to the Tor network. exitmap ran against the
  emulators and, for mr03, mr16, mr12 (also with an earlier version of the
  fork's lock) and the torsocks fix, against a private network of three Tor
  relays on this machine. Statements about how the public network times its
  events are from those runs and from Tor's documentation.
- The rebuilt `phase1-upstream` (2026-12-02, `3536731`): every commit passed
  the tests on Python 3.10 to 3.13, 3.14.6 and 3.15.0b4 (a beta), and flake8
  is clean (31 tests at the first commit, 71 at the tip; 68 at the tip of
  `6fa72da`, the same series without MR E).
