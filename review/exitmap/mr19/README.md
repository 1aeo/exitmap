# mr19: count only our own circuits, and each only once

A new upstream issue, found in the measurements on our server (rounds 1 and
2, `../production/`). It does not depend on any of our other patches; in
`phase1-upstream` it was number 4, after the submitted mr05, and since the
rebuild of 2026-12-02 it is MR A, the third commit (`82de85c`), after !62
and !63 (see the end of this file).

On upstream `main`, exitmap counts every CIRC event in which Tor reports a
circuit as built or failed. Two kinds of events are counted (we saw both
with Tor 0.4.9.15) which are not the first report about one of exitmap's
circuits:

1. Circuits which Tor builds on its own: one-hop directory tunnels, and
   predicted circuits and (since Tor 0.4.8) conflux legs, which Tor
   launches as soon as it has enough directory information, possibly
   before exitmap sets `__DisablePredictedCircuits`. Tor may also replace a
   conflux leg which closes before it is linked, whatever that option says.
2. Since Tor 0.4.9.14 (the fix for tpo/core/tor#41412), a second report
   about one of our circuits whose first hop did not answer in time. Tor
   reports it as failed, keeps it as `MEASURE_TIMEOUT` until it is about a
   minute old (counted from its first cell), and reports it again by then:
   failed, or built and then closed. That is about 20 s after the first
   report with upstream's `CircuitBuildTimeout` of 40 s, as in the scan in
   the issue, and up to about 40 s on our `main`, whose default is 20 s.

`check_finished()` waits for `failed + built == circuits`, so a scan can end
before all our circuits are built or failed, or never end. A built Tor
circuit also raises a `KeyError` in `new_circuit()` if its exit relay is not
scanned, or gets a module process if it is.

On the Tor network, of four scans of upstream `main`, one hung (16 + 87 =
103 built or failed for 100 circuits: a conflux leg and two second reports),
and one ended while a circuit was still being built, after Tor had reported
another one as failed twice. Round 3 counted the second reports in all 50
scans with exitmap's debug log of rounds 1 and 2: 28, in 21 scans. In at
least 17 of these scans the scan ended while some of our circuits were
neither built nor failed, at least 21 circuits in all; 16 of the 17 ran our
patches, among them 6 of the 16 scans of our `main` in round 1's Task 1c.
The issue cites only the 33 scans with exitmap's own Tor options (14 second
reports in 13 scans; 11 scans ended with a circuit unresolved), as our
`main` sets `CircuitBuildTimeout` to 20 s. Our deployment (`main` at
`ffdda25`) counted, in 53 of its 78 completed scans, 1 to 6 failures for
which it recorded no exit relay, 83 in all: failures of Tor's own circuits
and second reports, which mr19 removes, but possibly also kinds which it
does not remove. The numbers are in `../production/evidence.md`, with round
4's tests of mr19 itself (below).

The fix ignores the events of circuits whose purpose is not `GENERAL` or
which have build flags.

## Files

- `issue.md`: the issue as we would file it, with a reproducer without Tor.
- `mr-description.md`: the merge request text. `#ISSUE` stands for the
  issue's number.
- `0001-Count-only-our-own-circuits-and-each-only-once.patch`: the commit
  (branch `mr19/count-own-circuits`, `697c1e9`, on upstream `main`
  `d02f923`). MR A's commit on `phase1-upstream` (`82de85c`) makes the same
  change to `src/`; its message has one more paragraph, on how the filter
  depends on the way Tor reports the circuits which a controller creates.
- `repro/own_circuits.py` and `results/own_circuits.txt`: the reproducer
  and its output on upstream `main` and with the fix.
- `results/tests.txt`: tests and flake8 with Python 3.10 to 3.13, for the
  branch and for our `main` with mr19 on top (`main-mr19`, `e842f99`).
- `results/mutations.txt`: six changes to the new condition, on both; the
  tests catch each of them.

## How it was checked

- Four checks of the facts, each on its own question, against Tor's source
  at tag tor-0.4.9.15 and against exitmap's code at every commit involved
  (notes in the session's scratch folder, `wf-r2/result.json`). Two of them
  bear on the filter. Every circuit which Tor launches on its own has
  another purpose or build flags (its general ones at least
  `NEED_CAPACITY`). A circuit created with `EXTENDCIRCUIT` and a path has no
  build flags in any event, and the purpose `GENERAL` until Tor makes it a
  `MEASURE_TIMEOUT` probe; Tor reports the first `FAILED` before that
  change. So the filter counts each of our circuits exactly once in every
  sequence they found for a circuit that times out. The one double count
  they found which it does not fix is under "Not changed here".
- Then four reviews of the patch and these texts: Tor accuracy, code and
  tests, numbers, and clarity and privacy. Their findings are applied.
- On the Tor network (round 4, 2026-11-30): three more scans of upstream
  `main` and three of the single branch ran alternately (`dnsresolution`,
  the same 100 exit relays, 99 of them in the consensus, a second controller
  logging every CIRC event). Two of the three scans of `main` ended while
  one or two of exitmap's circuits were neither built nor failed, one of
  them after a `KeyError` for a conflux leg; the three with mr19 waited for
  all their circuits. Our `main` with mr19 (`e842f99`) in round 1's Task 1c
  ended all 16 scans with every circuit built or failed and ignored 6 second
  reports and 10 events of failed or built conflux legs. Our deployment,
  moved to `e842f99` on 2026-11-30: before, at least 38 of 78 scans had
  ended with 1 to 3 circuits unresolved; in the 16 scans of its first cron
  run with mr19, none.
- On the Tor network (round 5, 2026-12-01): ten more pairs of upstream
  `main` and the single branch: 5 of 10 scans of `main` ended with one or
  two of exitmap's circuits neither built nor failed, none of 10 with mr19
  (rounds 4 and 5: 7 of 13 against 0 of 13, Fisher p = 0.005 two-sided),
  with no measurable difference in duration (-8 s, p = 0.89). Round 1's
  Task 1c three times each with `ffdda25` and `e842f99`, alternately: 21 of
  48 sub-scans with `T - S - W` above 0 before, none of 48 after. The runs
  with mr19 took longer in each pair (1410-1485 s against 1084-1301 s), as
  each sub-scan waits for its own last circuits (27 of 48 ended more than
  250 s after the last circuit request, 8 of 48 without); the earlier runs
  of the task (1256 s without mr19, 1121 s with it) vary about as much. The
  deployment's cron runs with `e842f99`: none of 48.

## Not changed here

- If Tor creates a circuit but then rejects `EXTENDCIRCUIT` (e.g. because a
  connection to the first hop failed shortly before), `iter_exit_relays()`
  counts the error and `update_circs()` the failure which Tor reports for
  that circuit. That is an older double count, which we did not look for in
  our data; avoiding it needs the circuit IDs which `controller.new_circuit()`
  returns in `iter_exit_relays()`.
- Circuits which another controller creates on exitmap's Tor with a path
  are still counted. exitmap's Tor is its own, with cookie authentication.

## Where it goes, and what changed with it

Decided on 2026-11-29: not filed yet; ranked into the series as number 4,
after the submitted mr05 and before mr15, mr16 and mr02; our `main` updated.

- `phase1-upstream` was rebuilt (`07ae9a9`, replaced on 2026-12-02). mr19
  was its fourth commit (`935bf61`), which adds its tests to the file that
  mr03 creates. The commits after it are the earlier ones, cherry-picked,
  with three changes: mr02's message no longer says that failed circuits
  which we did not create "cannot be told apart" (it names the circuits
  counted twice which remain, and why its check of the exit relay stays),
  mr02's comment on that check says what still reaches it, and the circuit
  events in the tests of mr02 and mr13 carry `purpose` and `build_flags`.
- mr18 was rebuilt on top (`cf8a081`): the same code, the same fields on its
  test's circuit events, and the last paragraph of its message names a
  circuit counted twice rather than a failed circuit which we did not
  create. Its merge request text and README say the same.
- The issue drafts: mr19 is section 4, the sections after it are renumbered
  (mr02 is now 7), mr16's first "Limits" bullet and mr02's items 2 and 3 no
  longer describe circuits which exitmap did not create, and both name
  mr19's issue as `#P`. The review report has mr19 in the order table and
  in the findings.
- Our `main` is `e842f99` (moved as a fast-forward). With mr17, mr18 and the
  fork commits on top, the `phase1-upstream` rebuilt on 2026-11-29
  (`07ae9a9`, replaced on 2026-12-02) gives exactly the code of `main`.
- When it is filed: under our plan of 2026-12-01 and 2026-12-02 (see the
  note at the top of `../phase1-review-report.md`), only after !62 and !63
  are merged. Then cherry-pick `82de85c` (MR A on `phase1-upstream` since
  the rebuild of 2026-12-02; before, `935bf61`) onto upstream `main` and
  drop the sentence "!62 adds `test/test_eventhandler.py` too, ..." from
  the merge request text. Add `Closes #<issue>.` to the commit message
  before pushing, as for !61 to !66. Before that plan, the single branch
  `mr19/count-own-circuits` (`697c1e9`, on `d02f923`) was to be submitted
  while !62 was open.
