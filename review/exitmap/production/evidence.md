# Evidence from the Tor network, for the merge requests

All runs on the Tor network were on our server on 2026-11-28 and
2026-11-29, with Tor 0.4.9.15, Python 3.13.5 and stem 1.8.2. The runs of
round 1's tasks 1 to 5 and of round 2 each had their own Tor and data
directory, separate from the deployment. The 73 scans for mr16 also include
the 30 scans of two validation runs of the deployment itself (round 1,
Phase B and C: our `main` at `ffdda25`, logged at info level). The numbers
come from the reports of rounds 1 and 2 and were checked against them and
against the code (Tor at tag tor-0.4.9.15). The private-network numbers for
mr17 come from our earlier tests (`../torsocks/results/`).

## mr16 (wait() gives up after five minutes without a message)

For "How this was tested", after the private-network bullets:

* On the Tor network, `wait()` gave up in none of the 73 scans with this
  patch which ran to the end, of 20 to 800 exit relays, with
  `dnsresolution`, `rtt` and a DNS module of ours whose probes take up to
  180 s. In the 43 of them logged at debug level, the longest time without a
  message from a module process, which is what `wait()` measures, was
  271 s. The other 30 were logged at info level, which does not show these
  messages. For seven waits of 94 to 129 s the log shows the context: each
  began after the last module process had reported back, while exitmap
  waited for its last circuits. Tor does not apply `CircuitBuildTimeout` to
  a circuit until the connection to its first hop is open. If that
  connection never opens, Tor closes it when the operating system's TCP
  connect timeout ends it, or about five minutes (`KeepalivePeriod`) after
  it opened it or last wrote to it. In four such scans of about 800 exit
  relays with `-d 0`, the last failures, all `CHANNEL_CLOSED`, came 302 to
  305 s after the module started, so about 300 s after exitmap began to
  request circuits. Had `wait()` given up first, it would have counted the
  circuits it still waited for as failed.

For "Why five minutes", after the sentence on `SocksTimeout`:

  The five minutes also run while exitmap waits for its last circuits, and
  Tor can take about as long, or longer, to give up on a connection to a
  first hop which never opens (`KeepalivePeriod`). If `wait()` gives up
  first, it counts such a circuit as failed, as Tor would.

Still open: the longest wait while a module process was running. In the 24
scans of round 1 logged at debug level, every wait of 60 s or more began
after all module processes had reported back. For round 2 the report has no
log context; `scan_gaps.py` now prints this as "silence while a probe ran",
and round 3 (or direct access) can fill it in.

## mr02 (wait for the modules of all built circuits)

mr02 has no merge request text yet. For its issue draft
(`../phase1-upstream-issue-drafts.md`, section 7), after its reproducer:

On the Tor network, with no build delay (`-d 0`) and an exit file of 300
exit relays (296 to 299 of them in the consensus), `shutdown()` terminated
module processes which had not reported back in 3 of 6 scans without this
patch (1, 2 and 1 of them), with `dnsresolution` and with a DNS module of
ours whose probes take longer. With this patch, none of 6 scans lost a
module process. The scans without the patch ran `main` plus !61, !62, !63
and two of our patches which are not filed yet (one keeps module
processes from blocking on the log stream, the other is the five-minute
limit of `wait()`).
`check_finished()` and the counting of circuits are the same there as on
`main` before #P (mr19), and the limit of `wait()` never fired. With `-d 2` (three scans
each), none was lost either way: the circuits were then requested over
about ten minutes, and in two of the three scans without the patch the last
module process had reported more than 90 s before the last circuit failed.
`main` itself lost no module process in 3 scans of 100 exit relays with the
default build delay. With `ConfluxEnabled 0` added to its torrc, which
changes the circuits Tor builds but not exitmap's code, it lost 1 and 2 in
2 of 3 more.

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
with 103 built or failed events counted for 100 circuits, one of them for a
conflux leg; one ended while a circuit was still being built, after Tor had
reported another one as failed twice; two ended normally.
