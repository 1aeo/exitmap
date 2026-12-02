# Production measurements that would help upstream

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

A brief for the agent on our server. The aim is numbers gk and juga can
relate to their own code: real Tor network, upstream code, modules from the
tree. The fork's runs (dnshealth, the deploy wrapper) show that the new
`main` works in production, but they mix in the fork's module and the
wrapper's watchdog, so they are context, not evidence for one patch.

## Rules for every run

- Use a separate checkout and venv (`git worktree` or a second clone), never
  the cron deployment, and a tor data directory whose parent is yours with
  mode 700 (the #47 check).
- Run exitmap with `-v debug -o <log>`, keep the logs, and record the Tor and
  Python versions.
- Compare A = upstream `main` (`d02f923`) with B = `d02f923` plus the one
  patch under test (its single branch, see the report), on the same exits,
  with the same build delay. Interleave the runs (A, B, A, B) so that the
  network changes as little as possible between A and B; three of each.
- `scan_gaps.py <log> ...` (here) prints one line per module scan: circuits,
  built, failed, reports, probes terminated at shutdown, whether `wait()`
  gave up, and the longest silences after the last circuit request.

## 1. Silences at the end of real scans (for mr16, before it is sent)

mr16 makes `wait()` give up after 300 s without a message from any probe.
Phase B's two "Scan appears stalled" kills, with a watchdog below 360 s,
suggest that real scans have long quiet stretches at the end. We need to
know how long before sending mr16.

- From logs you already have at debug level: run `scan_gaps.py` on every
  instance's exitmap log of Phase B and Phase C. If the logs are at info
  level, run the next `-c 4` validation with `-v debug` instead.
- Also give the old value of `SCAN_STALL_TIMEOUT` and the exitmap log lines
  of `cv3_w1` and `cv4_w4` from the last circuit request to the kill.

If the longest silence of any instance is above about 200 s, the limit is
too tight for production and mr16 needs a larger one; below that, the
numbers go into its merge request as evidence that it does not cut off
healthy scans.

## 2. `rtt` over the public network (for mr17, issue #46)

The open question in #46 is whether the fix is enough on the real network.

- A = `d02f923`, B = `mr17/send-queue-once` (`2e4e15a`), the in-tree module
  `rtt` over the same 100 exits (`-E <file>`). `rtt` reads its destinations
  from `rtt-destinations.txt` in the working directory (one IP address per
  line, e.g. two or three hosts you run) and writes one CSV per exit into
  the analysis directory (`-a <dir>`).
- Per run: measurements per exit (rows of each CSV), the number of
  `0x06: TTL expired` errors and of `Unknown stream "None"` warnings, and the
  duration.

Expected from the private network: about 1 of 10 measurements per exit on A,
10 of 10 on B.

## 3. Probes lost at the end of a scan (for mr02)

Upstream `check_finished()` stops waiting for one running probe per failed
circuit, and `shutdown()` then terminates the ones still running.

- A = `15ce90a`, B = `6585d86`: the commits of `phase1-upstream` (then
  `a212bd7`) before and after mr02, so that only mr02 differs. mr02 alone on
  upstream `main` waits forever for a probe that never reports back, so B
  needs mr16, and A gets it as well. The in-tree module `dnsresolution` (or
  `checktest`) over all exits.
- Per run, from `scan_gaps.py`: failed circuits, built circuits, reports,
  probes terminated at shutdown, duration.

The difference in "terminated at shutdown" is the number of probe results a
real scan of upstream loses.

## 4. Circuits exitmap did not create (possible new upstream issue)

The run log says that Tor 0.4.9.15 reports conflux circuits
(`CONFLUX_LINKED`, `CONFLUX_UNLINKED`) and that "unresolved" failed circuits
show up in every scan. `update_circs()` counts every FAILED event as a failed
circuit, and `new_circuit()` counts a BUILT one as ours if its exit is among
the scanned exits, and starts a probe for it. Either would be a new bug.

- One scan of the new `main` at debug level, plus a second controller
  connection to exitmap's tor that logs every CIRC event: id, status,
  purpose, build flags, path. The port is the tor process's listening port
  (`ss -ltnp`); the cookie is `control_auth_cookie` in the tor data
  directory.
- Then: which circuit IDs did exitmap not create, what purpose and status did
  they have, and did exitmap count them (`failedCircs`/`builtCircs` in the
  debug log) or start a probe for them (`is built.  Now invoking probing
  module` for their ID)?

## 5. The outage of 2026-11-28 (a real case for !61)

Before the `tmp/` fix, exitmap refused the data directory (mode 0775 parent).
What did exitmap print, which exit status did the wrapper see, and how was
the failure noticed? If the exit status 1 from mr01 caught it, a short
comment on !61 can say so. (Answered in round 1, item 5 below: exitmap
exited with 1, but the wrapper did not look at the exit status, so there
was nothing to add to !61, which gk merged on 2026-12-01.)

## Not for upstream

The Phase B and Phase C rows for reachability, DNS success and `Failed to
attach stream` come from the same exitmap code. Their differences are the
network and the wrapper's changes, not the patches, so they should not be
quoted as an improvement.

## Round 1 results (2026-11-28)

Tor 0.4.9.15, Python 3.13.5, stem 1.8.2.

1. Silences (mr16). 16 scans of the new `main` with `dnshealth` (12 of about
   800 exits and 4 of about 400, `-d 0`): longest silence after the last
   circuit request 122.1 s. 6 scans of `15ce90a`/`6585d86` with
   `dnsresolution` (300 exits, `-d 2`): longest 129.0 s. No scan gave up. The
   logs of Phase B and C are at info level and give no silences. The wrapper's
   former 120 s watchdog stopped two healthy scans in Phase B.
2. Circuits Tor builds on its own. The one run of upstream `main` (`rtt`, 100
   exits) never ended: Tor built conflux circuits, `new_circuit()` counted
   them (16 failed + 87 built of 100 circuits; round 3: one conflux leg and
   two second reports) and raised a `KeyError` for one, and `check_finished()`
   waits for failed + built == circuits. With the series, 6 such circuits were
   ignored in the 16 scans, and 3 scans counted one or two circuits more than
   they requested (round 3: these extra counts were Tor's second reports). In
   Tor, conflux sets are prebuilt with the predicted circuits, which exitmap
   turns off only after bootstrapping (#36), and a failed leg of an unlinked
   set is relaunched regardless.
3. mr02: no probe was lost with or without it, because with `-d 2` the
   probes finished long before the last circuits. To be repeated with
   `-d 0`. The column "terminated at shutdown" also counted processes that
   had already reported; `scan_gaps.py` now has `lost` instead.
4. mr17: not measured. The destination dropped connections from Tor exits,
   and upstream `main` hung (2.).
5. The outage: exitmap printed the error and exited with 1, but the wrapper
   did not look at the exit status. Nothing to add to !61, which was merged
   on 2026-12-01.

## Round 2

`round2.md` is the brief for the second round: excerpts from the logs of
round 1, and the runs for 2. to 4. again.

## Round 2 results (2026-11-29)

1. mr16: `wait()` gave up in none of the 73 scans with it which ran to the
   end, in both rounds. The longest wait without a message from a module
   process was 271 s (a scan of 300 exits with `-d 0`). Where the log shows
   the context, such waits came after the last module process had reported
   back, while exitmap waited for circuits whose first hop never answered;
   Tor gives up on such a connection after its TCP timeout or about five
   minutes. The longest wait while a module process ran: see round 3.
2. mr02: with `-d 0` and 300 exits, the commit before it lost 1, 2 and 1
   module processes in 3 of 6 scans; with it, none in 6.
3. mr17: `rtt` got all 10 measurements in 263 of 272 probes with it, and in
   42 of 270 without it (1149 `Unknown stream "None"` lines without it, 0
   with it).
4. New (mr19): exitmap counts Tor's own circuits, and since Tor 0.4.9.14 a
   second report about one of its circuits whose first hop did not answer.
   Of four scans of upstream `main`, one hung and one ended early.
5. Side finding, not fixed: `rtt` connects to the last allowed port of
   (53, 22, 443, 80) rather than the first (no `break` in
   `choose_probe_order()`).

`evidence.md` has the paragraphs for the merge requests. `round3.md` asks
only for log excerpts and two system settings, for the open point of 1.

## Round 3 results (2026-11-30)

No new runs: the logs of rounds 1 and 2 and of the deployment again, and two
system settings (Linux 6.12 with `tcp_syn_retries` 6 and
`tcp_syn_linear_timeouts` 4, the defaults). The claims of the report were
checked against Tor's source at tag tor-0.4.9.15, Linux at v6.12 and
exitmap's code at the commits involved, and the numbers were recounted.

1. mr16: in the 43 debug-level scans with it, the longest wait without a
   message while a module process was running was 97 s (`rtt`; 85 s in a
   second scan). Both times one connection of a probe waited until Tor's
   `SocksTimeout` of two minutes closed it with SOCKS error 0x06; exitmap does
   not re-attach a stream which Tor has detached. With the DNS modules it was
   at most 46 s. Every other wait of more than 46 s, up to 271 s, began after
   the last module process had reported back.
2. Tor at the end of a scan: a circuit without a hop failed with
   `CHANNEL_CLOSED` 300.3 s after Tor had created it (`KeepalivePeriod`: the
   TCP connection was made, but the handshake stalled; an unanswered TCP
   connect fails after about 131 s on this kernel), and the first hop of
   another circuit answered after 283 s, so that it was built after 301 s.
3. mr02: in one of the two scans of `main` with `ConfluxEnabled 0` which lost
   a module process, that 301 s circuit was the last one. It ended the scan
   (87 finished >= 88 built - 12 failed), and `shutdown()` terminated its new
   module process 4 ms after Tor had reported it as built.
4. mr19: circuit 37's events show the second report: `FAILED TIMEOUT`, then
   `FAILED MEASUREMENT_EXPIRED` with `PURPOSE=MEASURE_TIMEOUT`, 20 s later.
   The 50 debug-level scans have 28 second reports, in 21 scans, and in at
   least 17 of them (16 with our patches, 6 of them in Task 1c) the scan ended
   while some of exitmap's circuits were neither built nor failed, at least 21
   circuits in all; in the 33 scans with exitmap's own Tor options, 14 second
   reports in 13 scans and 11 such scans. The scan of `main` which hung had
   counted a conflux leg and two second reports. The deployment counted, in 53
   of its 78 completed scans, 1 to 6 failures for which it recorded no exit
   relay, 83 in all.
5. For mr16 this means that its waits were measured without mr19, in scans
   which often ended before their last circuits were built or failed. With
   mr19, which `phase1-upstream` puts before mr16, the waits at the end can be
   longer. Round 4 measures them with mr19: round 2's B2a again with and
   without it, and round 1's Task 1c with our `main` at `e842f99`.
6. The deployment then still ran `ffdda25`; `e842f99` had never been
   deployed. Round 4 moved it to `e842f99` (approved on 2026-11-30).
7. Side findings, not fixed: `rtt`'s connections run one at a time over
   exitmap's sockets, so its `PARALLEL_CONNECTIONS` and its own timeout have
   no effect, and the first SOCKS error, e.g. a refused connection at the
   exit, ends the whole probe. This adds to the missing `break` of round 2.

`round4.md` is the brief for round 4: the deployment moved to `e842f99`, the
deployment's numbers per scan, mr19 against upstream `main` on the Tor network
(it had not run there yet), round 1's Task 1c again with our `main` at
`e842f99`, and round 2's B2a again with and without mr19.

## Round 4 results (2026-11-30)

The deployment was moved from `ffdda25` to `e842f99` on 2026-11-30, after its
tests had passed with the deployment's interpreter; its first cron run with
mr19 ran for 26 minutes without an error.

1. mr19 on the deployment: with `ffdda25`, at least 38 of 78 completed scans
   had ended with 1 to 3 of exitmap's circuits neither built nor failed (48 in
   all; `T - S - W`, a lower bound), and 53 counted failures without an exit
   relay. In the 16 scans of the first cron run with `e842f99`, neither:
   `T = S + F`, and every built circuit's exit relay has a result. Round 3's
   report had 39 such scans because it counted the exit relays with a result
   instead of S; results are below S in 4 scans, which puts one more scan
   below T.
2. mr19 against upstream `main` (part B): 2 of 3 scans of `main` ended with 1
   or 2 of exitmap's circuits neither built nor failed, one of them after a
   `KeyError` for a conflux leg; none of the 3 with mr19.
3. mr19 in round 1's Task 1c (part C, our `main` at `e842f99`): all 16 scans
   ended with every circuit built or failed (round 1 with `ffdda25`: at least
   7 of 16 did not). mr19 ignored 6 second reports and the failures and builds
   of 10 conflux legs, among other events of Tor's own circuits.
4. mr16 with mr19 (parts C and D and the first cron run): `wait()` gave up in
   none of 35 scans. In the 19 logged at debug level, the longest wait was
   271.5 s (round 2's B2a again; 242.3 s in Task 1c), at most 46 s while a
   module process ran; the cron run's info-level logs show only that `wait()`
   did not give up. The two longest ended when Tor reported the last circuit
   as failed (`CHANNEL_CLOSED`), 297 and 294 s after the last circuit request.
   The 48 scans of the cron runs 1 to 3 (`ffdda25`, without mr19) did not give
   up either.
5. Tor: a circuit without a hop failed with `CHANNEL_CLOSED` 134 s after Tor
   had created it, at the TCP connect timeout of this kernel (131 to about
   136 s), besides the one at 300.3 s of round 3.
6. B2a with and without mr19 (part D): the scans waited about as long at the
   end either way (up to 299 s from the last circuit request without mr19, up
   to 297 s with it). The scans without mr19 logged no `MEASUREMENT_EXPIRED`
   failure; those with it ignored 4 second reports (`FAILED` with
   `PURPOSE=MEASURE_TIMEOUT`).
7. Left to decide: the five minutes of mr16 are now about as long as Tor's
   `KeepalivePeriod`; the longest wait stayed 28.5 s below them. We recommend
   keeping them (`evidence.md`, mr16).

`round5.md` asks for the deployment's further cron runs with `e842f99` and
repeats round 4's comparisons for larger numbers: Task 1c with `ffdda25`
and `e842f99` alternately, ten more pairs of upstream `main` against mr19,
and ten pairs with and without mr02, both with mr19.

## Round 5 results (2026-12-01)

No change to the deployment. Tor 0.4.9.15, Python 3.13.5, stem 1.8.2.

1. The deployment (`e842f99`): two more cron runs of 16 sub-scans, exit 0,
   1707 and 1777 s. In all 32, `T = S + F`, every failure had an exit relay
   and every built circuit's exit relay a result; no line
   `No message from a module process`.
2. mr19 on our `main` (round 1's Task 1c, three runs each with `ffdda25`
   and `e842f99`, alternately): without mr19, 21 of 48 sub-scans ended with
   at least one of exitmap's circuits neither built nor failed (27 in all,
   a lower bound), 31 counted failures without an exit relay, 3 had fewer
   exit relays with a result than probes started, and 38
   `MEASUREMENT_EXPIRED` failures were counted. With mr19, none of 48; it
   ignored 31 second reports and 62 events of conflux legs, among other
   events of Tor's own circuits. The runs with mr19 took longer in each of
   the three pairs (1410 to 1485 s against 1084 to 1301 s): with mr19 a
   sub-scan waits for exitmap's last circuits, and 27 of 48 sub-scans ended
   more than 250 s after the last circuit request, against 8 of 48 without.
   Earlier runs of the same task took 1256 s (round 1, without mr19) and
   1121 s (round 4, with it), so run times vary about as much from day to
   day. Those two runs chose first hops among reliable guards; the report
   does not say whether these did.
3. mr19 against upstream `main` (ten more pairs as in round 4's part B,
   alternately; three runs whose Tor did not start in time were repeated
   later): 5 of 10 scans of `main` ended while one or two of exitmap's
   circuits were neither built nor failed; 2 of them also logged stem's
   `Event listener raised an uncaught exception`, and 2 a
   `MEASUREMENT_EXPIRED` failure. None of 10 with mr19. With round 4: 7 of
   13 against 0 of 13 (Fisher's exact test, p = 0.005 two-sided). No
   measurable difference in duration (8 s less with mr19, p = 0.89); with
   mr19 the scans waited longer after the last circuit request for their
   last circuits (median 34 against 1 s, rounds 4 and 5).
4. mr02 (ten pairs, both with mr19, `dnshealth`, `-d 0`): without it,
   `shutdown()` terminated 1, 1 and 2 module processes which had not
   reported back, in 3 of 10 scans; with it, none in 10. With round 2's B2a
   and B2b (the same settings, B2a with `dnsresolution`): 6 of 16 against
   0 of 16 (p = 0.018). In point 3, where neither side has mr02, `main` and
   `main` with mr19 each lost a running module process in 6 of 10 scans, at
   upstream's default build delay; no scan with mr02 has run at that delay.
5. The time limit of `wait()` never gave up (148 scans with it; 293 in
   rounds 1 to 5). The longest wait without a message from a module process
   was 277.5 s, at least 22.5 s below the limit; 12 of 136 scans at debug
   level waited longer than 200 s (8 of the 116 with the limit); while a
   module process ran, at most 46 s. Five scans ended 303 to 361 s after
   their last circuit request without coming close to the limit, as
   messages kept coming. With upstream's default build delay of 3 s, the
   wait without a message covered all but 0 to 4.6 s of the time from the
   last circuit request to the end of the scan (up to 270.3 of 274 s; these
   trees have no limit). Without a build delay, the six longest waits
   (254 to 278 s) covered all but 14 to 42 s of it.
6. Tor did not finish bootstrapping within 300 s in 4 of the 44 runs of
   points 3 and 4. exitmap removes Tor's data directory at the end of every
   run, so every start, not only these four, began without cached directory
   data. The three on upstream `main` and `main` with mr19 exited with 0,
   the one on our series with 1 (mr01, !61). Rounds 2 and 4 had three more,
   all with mr01 and exit 1.
7. Tor never died during a scan (136 scans at debug level).
8. Not in the report, to be asked next time: whether the second controller
   ran in point 3, which environment point 2 used (in particular the
   choice of first hops), and whether a failed Tor start was retried in
   points 1 and 2.

`round6.md` (2026-12-02) is the brief for round 6: the deployment's wrapper
changed first (one `timeout -s INT -k 2m` limit around each exitmap run in
place of the watchdog, and the exit status read), then our code up to
MR E (`bf9077f`, P in the brief) against upstream `main` (`6e6e3e24`),
deliberate faults, and Python 3.14 and 3.15; `scan_gaps.py` is extended
for it.
