# Evidence from the Tor network, for the merge requests

All runs on the Tor network were on our server from 2026-11-28 to 2026-11-30,
with Tor 0.4.9.15, Python 3.13.5 and stem 1.8.2. The scans of rounds 1, 2 and
4 each had their own Tor and data directory, separate from the deployment; the
numbers of the deployment itself come from its logs. Round 3 started no scan:
it read the logs of rounds 1 and 2 and of the deployment again. The numbers
come from the reports of rounds 1 to 4 and were checked against them and
against the code (Tor at tag tor-0.4.9.15, Linux at v6.12). The
private-network numbers for mr17 come from our earlier tests
(`../torsocks/results/`).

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
