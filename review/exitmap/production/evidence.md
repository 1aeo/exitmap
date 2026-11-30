# Evidence from the Tor network, for the merge requests

All runs on the Tor network were on our server on 2026-11-28 and 2026-11-29,
with Tor 0.4.9.15, Python 3.13.5 and stem 1.8.2. The runs of round 1's tasks 1
to 5 and of round 2 each had their own Tor and data directory, separate from
the deployment. The 73 scans for mr16 also include the 30 scans of two
validation runs of the deployment itself (round 1, Phase B and C: our `main`
at `ffdda25`, logged at info level). Round 3 started no scan: it read the logs
of rounds 1 and 2 and of the deployment again. The numbers come from the
reports of rounds 1 to 3 and were checked against them and against the code
(Tor at tag tor-0.4.9.15, Linux at v6.12). The private-network numbers for
mr17 come from our earlier tests (`../torsocks/results/`).

## mr16 (wait() gives up after five minutes without a message)

For "How this was tested", after the private-network bullets:

* On the Tor network, `wait()` gave up in none of the 73 scans with this patch
  which ran to the end, of 20 to 800 exit relays, with `dnsresolution`, `rtt`
  and a DNS module of ours whose probes take up to 180 s. In the 43 of them
  logged at debug level, the longest time without a message from a module
  process, which is what `wait()` measures, was 271 s. While a module process
  was running, it was at most 97 s, with `rtt`: in that scan and in one with
  85 s, one connection of a probe waited until Tor's `SocksTimeout` of two
  minutes ended it. With the DNS modules it was at most 46 s. Every other wait
  of more than 46 s began after the last module process had reported back,
  while exitmap waited for its last circuits.

* Tor applies `CircuitBuildTimeout` to a circuit only from its first cell on.
  It gives up on a connection to a first hop which never opens when the
  operating system's TCP connect timeout ends it (about 131 s with Linux's
  defaults) or, if the TCP connection is made but the handshake with the relay
  stalls, about five minutes (`KeepalivePeriod`) after it last wrote to it. A
  second controller saw one such give-up and one late answer: a circuit
  without a single hop failed with `CHANNEL_CLOSED` 300.3 s after Tor had
  created it, and the first hop of another circuit answered after 283 s, so
  that it was built 301 s after exitmap had requested it. In four scans of
  about 800 exit relays with `-d 0`, failures with `CHANNEL_CLOSED` still came
  302 to 305 s after the module started. Had `wait()` given up first, it would
  have counted the circuits it still waited for as failed.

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

Before these numbers go into the merge request: none of these scans had mr19
(#P), which `phase1-upstream` puts before mr16, and in at least 16 of the 43
debug-level ones Tor's second reports filled the count, so that the scan ended
while some of exitmap's circuits were neither built nor failed (see mr19
below). With mr19 those scans would have waited for these circuits as well, so
271 s is the longest wait without mr19, not a bound for the series. In three
of the four scans with failures 302 to 305 s after the start, that failure
ended the scan while 2, 1 and 1 of exitmap's circuits were still pending.
Also, 47 of the 73 scans (Task 1c and 3, Phase B and C) ran our `main`, which
sets Tor's `CircuitBuildTimeout` to 20 s instead of exitmap's 40, lets Tor
have 128 circuits pending and picks first hops among reliable guards. Round 4
repeats round 2's B2a (upstream's Tor options) with and without mr19, and
round 1's Task 1c with our `main` at `e842f99`, which has mr19, to measure the
waits with it; it also asks the deployment's logs whether `wait()` gave up in
the 48 scans of its three cron runs. These bullets then get round 4's numbers.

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
`main` in Task 1c and 3, whose Tor options differ; see mr16 above) give:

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

Our deployment (our `main` at `ffdda25`, without mr19; 78 completed scans of
400 to 800 exit relays, logged at info level: Phase B and C and three cron
runs) counted, in 53 of them, 1 to 6 failures for which it recorded no exit
relay, 83 in all (`dnshealth`'s "unresolved circuit failures": the failed
circuits it counted minus the exit relays it wrote to
`circuit_failures.json`). That number counts the failures of Tor's own
circuits and the second reports, which mr19 removes, but also the failure
which Tor reports for a circuit it created for an `EXTENDCIRCUIT` which it
then rejected, and the circuits which `wait()` gave up on. Round 4 asks for
the numbers which tell how many of exitmap's circuits each of these scans left
unresolved, and moves the deployment to `e842f99`.

Not measured yet: mr19 itself on the Tor network. Round 4 runs it against
upstream `main`, interleaved with `main` (part B), for "How this was tested"
in its merge request, and round 1's Task 1c and round 2's B2a with it (parts C
and D).
