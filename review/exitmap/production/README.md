# Production measurements that would help upstream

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

- A = `15ce90a`, B = `6585d86`: the commits of `phase1-upstream` before and
  after mr02, so that only mr02 differs. mr02 alone on upstream `main` waits
  forever for a probe that never reports back, so B needs mr16, and A gets
  it as well. The in-tree module `dnsresolution` (or `checktest`) over all
  exits.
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
comment on !61 can say so.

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
   did not look at the exit status. Nothing to add to !61.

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
