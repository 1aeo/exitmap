# Evidence from the Tor network, for the merge requests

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

All runs on the Tor network were on our server from 2026-11-28 to 2026-11-30
(round 5: 2026-12-01), with Tor 0.4.9.15, Python 3.13.5 and stem 1.8.2. The
scans of rounds 1, 2 and 4 each had their own Tor and data directory,
separate from the deployment; the
numbers of the deployment itself come from its logs. Round 3 started no scan:
it read the logs of rounds 1 and 2 and of the deployment again. The numbers
come from the reports of rounds 1 to 4 and were checked against them and
against the code (Tor at tag tor-0.4.9.15, Linux at v6.12). The
private-network numbers for mr17 come from our earlier tests
(`../torsocks/results/`). Round 5's numbers, in the last paragraph of the
mr19 section, come from its report and were checked against it.

## mr16 (wait() gives up after five minutes without a message)

For "How this was tested", after the private-network bullets:

* On the Tor network, with the fixes for #P (merged before this one) and #N,
  `wait()` gave up in none of 35 scans. Three of them, of about 285 exit
  relays with `dnsresolution` and `-d 0`, ran `main` with !61, !62, !63, this
  patch, the fixes for #P and #N, and one more patch, which keeps module
  processes from blocking on the log stream. The other 32 ran our own branch,
  which has more patches of ours, sets Tor's `CircuitBuildTimeout` to 20 s and
  runs a DNS module of ours whose probes take up to 180 s: 16 scans of 295 to
  799 exit relays logged at debug level, and 16 scans of our production
  deployment, of about 400 to 800 exit relays, logged at info level. In the 19
  logged at debug level, the longest time without a message from a module
  process, which is what `wait()` measures, was 271.5 s, and while a module
  process was running at most 46 s. Every wait of more than 46 s began after
  the last module process had reported back, while exitmap waited for its last
  circuits. The two longest, 260.9 and 271.5 s, ended when Tor reported the
  scan's last circuit as failed (`CHANNEL_CLOSED`), 297 and 294 s after
  exitmap had requested its last circuit.

* Without the fix for #P, `wait()` did not give up in 110 more scans, of 20 to
  800 exit relays, also with `rtt`: 46 logged at debug level and 64 of our
  deployment, logged at info level. In the 46, the longest wait was 271 s;
  while a module process was running it was at most 97 s, with `rtt`: one
  connection of a probe waited until Tor's `SocksTimeout` of two minutes ended
  it.

* Tor applies `CircuitBuildTimeout` to a circuit only from its first cell on.
  It gives up on a connection to a first hop which never opens when the
  operating system's TCP connect timeout ends it (about 131 s with Linux's
  defaults) or, if the TCP connection is made but the handshake with the relay
  stalls, about five minutes (`KeepalivePeriod`) after it last wrote to it. We
  saw both: circuits without a single hop failed with `CHANNEL_CLOSED` 134 s
  and 300.3 s after Tor had created them. And a first hop can still answer
  late: one answered after 283 s, and its circuit was built 301 s after
  exitmap had requested it. Had `wait()` given up first, it would have counted
  the circuits it still waited for as failed.

For "Why five minutes", after the sentence on `SocksTimeout`:

  The five minutes also run while exitmap waits for its last circuits. Tor
  does not apply `CircuitBuildTimeout` to a circuit until the connection to
  its first hop is open, and it gives up on a connection which does not open
  after the TCP connect timeout or about five minutes (`KeepalivePeriod`). A
  slow first hop can still answer late: in one scan the first hop answered
  283 s after exitmap had requested the circuit, which was built after 301 s.
  If `wait()` gives up first, it counts such a circuit as failed. Usually Tor
  fails it too, but the exit relay of a circuit like that one is then not
  probed.

A note for us, not for the merge request: the 35 scans with #P are round 4's
part C (16, our `main` at `e842f99`), part D's B runs (3, `ee62df0`) and the
deployment's first cron run with `e842f99` (16). The 110 without it are the 43
at debug level of rounds 1 and 2, part D's A runs (3, `6585d86`), and Phase C
and the cron runs 1 to 3 (64, `ffdda25`). Phase B's 14 completed scans are
left out: its wrapper stopped a scan after 120 s without output, so it would
have stopped a quiet scan before `wait()` could give up; from Phase C on, the
wrapper waits 360 s. 81 of the 110 and 32 of the 35 ran our `main`, which sets
Tor's `CircuitBuildTimeout` to 20 s instead of exitmap's 40, lets Tor have 128
circuits pending and picks first hops among reliable guards. The five minutes
are now about as long as Tor's own wait for a first hop whose handshake
stalls; the longest wait stayed 28.5 s below them. When `wait()` gives up
first, it counts a circuit as failed which Tor would fail a few seconds later,
except for a first hop which answers just in time (one circuit in all our
data). A larger limit would only lengthen the scans in which a module process
really hangs, so we recommend keeping 300 s.

## mr02 (wait for the modules of all built circuits)

mr02 has no merge request text yet. For its issue draft
(`../phase1-upstream-issue-drafts.md`, section 7), after its reproducer:

On the Tor network, with no build delay (`-d 0`) and an exit file of 300 exit
relays (296 to 299 of them in the consensus), `shutdown()` terminated module
processes which had not reported back in 3 of 6 scans without this patch (1, 2
and 1 of them), with `dnsresolution` and with a DNS module of ours whose
probes take longer. With this patch, none of 6 scans lost a module process.
The scans without the patch ran `main` plus !61, !62, !63 and two of our
patches which are not filed yet (one keeps module processes from blocking on
the log stream, the other is the five-minute limit of `wait()`).
`check_finished()` and the counting of circuits are the same there as on
`main` before #P, and the limit of `wait()` never fired. With `-d 2` (three
scans each), none was lost either way: the circuits were then requested over
about ten minutes, and in two of the three scans without the patch the last
module process had reported more than 90 s before the last circuit failed.
`main` itself lost no module process in 3 scans of 100 exit relays with the
default build delay. With `ConfluxEnabled 0` added to its torrc, which changes
the circuits Tor builds but not exitmap's code, it lost 1 and 2 in 2 of 3
more.

One of the two scans of `main` with `ConfluxEnabled 0` which lost a module
process shows how: its last circuit was built 301 s after exitmap had
requested it (its first hop answered only after 283 s), long after every other
module process had reported back. `check_finished()` then had 12 failed and 88
built of 100 circuits and 87 finished module processes, so 87 >= 88 - 12 ended
the scan, and `shutdown()` terminated the new module process 4 ms after Tor
had reported the circuit as built.

## mr17 (#46: send each socket's name to the queue once)

For the comment on #46, in place of "We could only test off the public
network: ... instead of 1.":

We also tested it on the Tor network (Tor 0.4.9.15): `rtt` with one
destination, three scans of the same list of 100 exit relays (99 of them in
the consensus) without the fix and three with it, both on top of our other
patches, none of which touches `torsocks.py`. Without the fix, 42 of the
270 probes in the three scans got all 10 measurements and 207 got only 1;
exitmap logged `Unknown stream "None"` 1149 times and the module got `TTL
expired` 228 times. With the fix, 263 of 272 probes got all 10, with no
`Unknown stream "None"` and 9 `TTL expired`. Before that, we had tested it
against a fake Tor and in a private network of three relays with Tor
0.4.9.11: connection 2 failed in 27 of 27 probes on `main`, and with the fix
none of the 243 connections that should have worked failed.

For the merge request, after the snippet:

On the Tor network, in three scans of the same list of 100 exit relays (99
of them in the consensus), `rtt` got all 10 measurements in 263 of 272
probes with this change and in 42 of 270 without it, both on top of our
other patches, none of which touches `torsocks.py`.

## mr19 (count only our own circuits, and each only once)

The issue draft (`../mr19/issue.md`) has the four scans of `main`: one hung
with 103 built or failed events counted for 100 circuits (a conflux leg and
two second reports); one ended while a circuit was still being built, after
Tor had reported another one as failed twice; two ended normally. Since round
3 it also counts the second reports in the 33 scans with exitmap's debug log
and its own Tor options: 14, in 13 scans, and in 11 of them the scan ended
while at least one of exitmap's circuits was neither built nor failed. All 50
scans with exitmap's debug log of rounds 1 and 2 (those 33 and the 17 of our
`main` in Task 1c and 3, whose Tor options differ; see the note under mr16)
give:

* exitmap counted 28 second reports with `REASON=MEASUREMENT_EXPIRED`, in 21
  scans. Tor 0.4.9.15 reports every circuit which it keeps as a measurement
  circuit as failed (`TIMEOUT`) before it changes its purpose
  (`circuit_build_times_mark_circ_as_measurement_only()` in `circuitstats.c`),
  so each such line is a second report.

* In at least 17 scans, 16 of them with our patches, the scan ended while at
  least 1 or 2 of exitmap's circuits were neither built nor failed, at least
  21 circuits in all: the module processes started plus the failures counted,
  minus these second reports, are fewer than the circuits. That includes 6 of
  the 16 scans of our `main` in round 1's Task 1c, the configuration of our
  deployment. A seventh of them, cv3_w3, counted 34 failures and wrote only 33
  of them to `circuit_failures.json`, without a second report, so it too ended
  with at least one of its circuits neither built nor failed. These are lower
  bounds: other extra counts (failures of Tor's own circuits, Tor's own
  circuits built through a scanned exit) do not show in this arithmetic.

Our deployment (our `main`, about 400 to 800 exit relays per scan, logged at
info level) before and after mr19: with `ffdda25`, at least 38 of the 78
completed scans (Phase B and C and three cron runs) ended with 1 to 3 of
exitmap's circuits neither built nor failed, 48 in all (`T - S - W`, where T,
S and F are `dnshealth`'s total, successful and failed counts and W the
failures which it wrote with an exit relay; a lower bound, as S also counts
circuits which are not exitmap's), and 53 counted 1 to 6 failures without an
exit relay. In 2 scans `S + W` exceeded T, and in 4 fewer exit relays had a
result than S. With `e842f99`, in the 16 scans of its first cron run,
`T = S + F`, no failure lacked an exit relay, and every built circuit's exit
relay had a result.

Details of round 4's part B, which the merge request text summarizes: three
more scans of upstream `main` (A) and three of `main` with mr19 (B) ran
alternately, with `dnsresolution` over the same 100 exit relays as the issue's
scans (99 in the consensus), the default build delay and a second controller
which logged every CIRC event. Two of the three scans of `main` ended while
one or two of exitmap's circuits were neither built nor failed. In one, built
and failed circuits added up to the number of circuits 1.7 s before exitmap
requested its last circuit, after a `KeyError` for a conflux leg (upstream
`main` sets the number of circuits before it requests the first one). In the
other, one of the 99 counted events was not one of exitmap's circuits: that
scan had no second report, and Tor rejected none of exitmap's `EXTENDCIRCUIT`
requests. The three scans with mr19 waited for all 99 circuits. Of the events
of Tor's own circuits which they ignored, `main` would have counted one, the
failure of a predicted circuit in one scan; the others were `CLOSED` events,
which `main` does not count either.

Round 1's Task 1c again with our `main` at `e842f99` (round 4, part C): all 16
scans ended with every circuit built or failed (`T = S + F`), where round 1's
16 scans with `ffdda25` had at least 7 that did not. mr19 ignored 6 second
reports (`FAILED` with `PURPOSE=MEASURE_TIMEOUT`), 5 failures and 5 builds of
conflux legs, and other events of Tor's own circuits.

Round 5 repeated both comparisons. Ten more scans of upstream `main` and ten
of `main` with this patch ran alternately as in round 4's part B; three runs
whose Tor did not start in time were repeated later. Five scans of `main`
ended while one or two of exitmap's circuits had neither a `BUILT` nor a
`FAILED` event (six circuits); two of them also logged stem's `Event
listener raised an uncaught exception`, and two counted a
`MEASUREMENT_EXPIRED` failure. None of the ten with the patch did; it
ignored events of Tor's own circuits in all ten, among them, in four,
failures which `main` counts. Over rounds 4 and 5: 7 of 13 scans of `main`
against 0 of 13 (Fisher's exact test, p = 0.005 two-sided). Round 1's Task
1c ran three more times each with our `main` before (`ffdda25`) and after
(`e842f99`) this patch, alternately. Before: 21 of 48 sub-scans ended with
`T - S - W` above 0 (27 circuits), the module skipped failures without an
exit relay in 31, 3 had fewer exit relays with a result than S, and 38
`MEASUREMENT_EXPIRED` failures were counted. After: none, and 31 second
reports were ignored. The deployment's next two cron runs with this patch:
`T = S + F`, no failure without an exit relay, and a result for every built
circuit's exit relay in all 32 sub-scans (48 with the first run).
