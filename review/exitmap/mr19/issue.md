**Title:** Scans hang or end early when Tor reports its own circuits or a circuit twice

`EventHandler.new_circuit()` counts every event in which Tor reports a
circuit as built or failed, and `check_finished()` ends the scan once

    failed_circuits + successful_circuits == total_circuits

and enough module processes have reported back. Two kinds of events are
counted which are not the first report about one of exitmap's circuits (we
saw both with Tor 0.4.9.15):

* Circuits which Tor builds on its own: one-hop tunnels to fetch directory
  information, and, as soon as Tor has enough directory information,
  predicted circuits and (since Tor 0.4.8) conflux legs. Tor can launch them
  before `main()` sets `__DisablePredictedCircuits`, which it does right
  after `bootstrap_tor()` returns at 75% bootstrap. And when a conflux leg
  closes before it is linked, Tor may launch another one, whatever that
  option says. Once such a circuit is built, `new_circuit()` raises a
  `KeyError` at `self.exit_destinations[exit_fpr]` if its exit relay is not
  one which is scanned, and starts a module process for Tor's circuit if it
  is.
* Since Tor 0.4.9.14 (the fix for tpo/core/tor#41412), if the first hop of
  one of exitmap's circuits does not answer within `CircuitBuildTimeout`,
  Tor may report the circuit as failed (`REASON=TIMEOUT`) but keep it, with
  the purpose `MEASURE_TIMEOUT`, until about a minute after it sent the
  first cell to that hop (the larger of `CircuitBuildTimeout` and the
  consensus parameter `cbtinitialtimeout`, 60 seconds by default), in case
  the first hop still answers. Tor then reports the same circuit a second
  time, with exitmap's 40 seconds at most about 20 seconds after the first
  report: as failed (usually `REASON=MEASUREMENT_EXPIRED`), or as built,
  after which it closes it at once.

Each such event adds one to the sum. If the sum reaches `total_circuits`
while some of exitmap's circuits are still being built, the scan can end
without probing their exit relays. If the sum passes `total_circuits`,
`check_finished()` never ends the scan.

What we saw on the Tor network, with Tor 0.4.9.15, in four scans of `main`:

* A scan of 100 exit relays with `rtt` (`-d 2`) never ended; we killed it
  after 15 minutes. Its destination did not accept connections from Tor
  exits, so every probe ran until Tor's `SocksTimeout` of two minutes. About
  15 seconds after exitmap started, stem logged

      Event listener raised an uncaught exception ('80B75820BB25C098B45A021E4F89160DF2C08D3B'): CIRC 7 BUILT $CBF2D8F749FA97AFBC5D6FB9042FCC7B0048B44C~orange,$D142F47F8DC559953F66199F1FE7C7C4BA1AE6EE~bluecrab,$80B75820BB25C098B45A021E4F89160DF2C08D3B~NTH62R7 BUILD_FLAGS=NEED_CAPACITY,NEED_UPTIME PURPOSE=CONFLUX_UNLINKED [...]

  The last count was
  `failedCircs=16, builtCircs=87, totalCircs=100, finishedStreams=86`:
  16 + 87 = 103 for 100 circuits. The three extra events are this conflux
  leg and two second reports: the log has two lines
  `Circuit failed because: MEASUREMENT_EXPIRED`, and Tor reports a circuit
  which it keeps as a measurement circuit as failed before it changes its
  purpose (see above).
* A scan of 100 exit relays with `dnsresolution` (default build delay)
  ended while one of its circuits was still being built. A second
  controller showed that Tor had reported circuit 37 twice as failed, 42
  and 62 seconds after it had created it:

      CIRC 37 LAUNCHED PURPOSE=GENERAL TIME_CREATED=[...]
      CIRC 37 FAILED PURPOSE=GENERAL TIME_CREATED=[...] REASON=TIMEOUT
      CIRC 37 FAILED PURPOSE=MEASURE_TIMEOUT TIME_CREATED=[...] REASON=MEASUREMENT_EXPIRED

  exitmap ended the scan at `failedCircs=12, builtCircs=88, totalCircs=100`,
  with circuit 102 still being built.
* Two more scans of 100 exit relays with `dnsresolution` ended normally.
  Tor's own circuits from the start of those scans were all built before
  exitmap subscribed to CIRC events, which it did 2.5 to 2.8 seconds after
  "Running module" in our scans, once `select_exits()` was done.

Such second reports are common. Our 33 scans of 20 to 300 exit relays with
exitmap's debug log and its own Tor options (the four above, three more of
`main` with `ConfluxEnabled 0`, and 26 of `main` with some of our merge
requests and patches applied, !61, !62 and !63 among them, none of which
changes which circuit events are counted) have 14 lines
`Circuit failed because: MEASUREMENT_EXPIRED`, in 13 scans. In 11 of these
scans, the module processes started plus the failures counted, minus these
second reports, are fewer than the circuits: the scan ended while at least
one of exitmap's circuits was neither built nor failed.

Reproducer (no Tor needed; run it from the root of a checkout). It feeds
`EventHandler` both kinds of events as stem parses them:

```python
import sys
import time
import types
from unittest.mock import Mock, patch

sys.path.insert(0, "src/")
import stem.response
import eventhandler
from stats import Statistics

GUARD, EXIT = "A" * 40, "B" * 40
OUR_PATH = "$%s~guard,$%s~exit" % (GUARD, EXIT)
TOR_PATH = "$%s~c,$%s~d,$%s~e" % ("C" * 40, "D" * 40, "E" * 40)


def event(content):
    message = stem.response.ControlMessage.from_str("650 CIRC %s\r\n" %
                                                    content)
    stem.response.convert("EVENT", message)
    return message


def scan(events, total, our_built):
    stats = Statistics()
    stats.total_circuits = total
    handler = eventhandler.EventHandler(
        Mock(), types.SimpleNamespace(probe=None), 9050, stats,
        exit_destinations={EXIT: set()}, target_host=None, target_port=None)
    with patch.object(eventhandler.multiprocessing, "Process"):
        for content in events:
            try:
                handler.new_circuit(event(content))
            except KeyError as err:
                # stem logs this and goes on with the next event.
                print("  new_circuit() raised KeyError: %s" % err)
    for circ_id in our_built:
        handler.queue.put((circ_id, None))  # the module reports back
    time.sleep(0.5)
    print("  scan done: %s (failed %d, built %d, of %d circuits)" % (
        handler.finished_event.is_set(), stats.failed_circuits,
        stats.successful_circuits, total))
    handler.shutdown()


print("1. Tor keeps our timed-out circuit 5 and reports it as failed again;"
      " our circuit 6 is still being built.")
scan(["5 FAILED PURPOSE=GENERAL REASON=TIMEOUT",
      "5 FAILED PURPOSE=MEASURE_TIMEOUT REASON=MEASUREMENT_EXPIRED"],
     total=2, our_built=[])

print("2. Tor builds a conflux leg, then our circuit 8 is built and its"
      " module reports back.")
scan(["7 BUILT %s BUILD_FLAGS=NEED_CAPACITY,NEED_UPTIME "
      "PURPOSE=CONFLUX_UNLINKED" % TOR_PATH,
      "8 BUILT %s PURPOSE=GENERAL" % OUR_PATH],
     total=1, our_built=["8"])
```

Current `main`:

```
1. Tor keeps our timed-out circuit 5 and reports it as failed again; our circuit 6 is still being built.
  scan done: True (failed 2, built 0, of 2 circuits)
2. Tor builds a conflux leg, then our circuit 8 is built and its module reports back.
  new_circuit() raised KeyError: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE'
  scan done: False (failed 0, built 2, of 1 circuits)
```

Fix: ignore the events of circuits whose purpose is not `GENERAL` or which
have build flags. Each circuit which Tor builds on its own has another
purpose or at least one build flag: its general-purpose circuits have at
least `NEED_CAPACITY`. A circuit which a controller creates with
`EXTENDCIRCUIT` and a path, as exitmap does, has the purpose `GENERAL` and
no build flags. If Tor keeps such a circuit after a timeout, it reports it
as failed before it changes its purpose to `MEASURE_TIMEOUT`.

With that fix, the first scan of the reproducer is not done (failed 1), and
the second is (built 1).

The fix relies on how Tor reports the circuits which a controller creates:
a Tor which gave them another purpose or build flags would make exitmap
ignore all of its own circuits.

`ConfluxEnabled 0` in the torrc would not be enough. It stops only the
conflux legs, not the predicted circuits or the second report about a
timed-out circuit. And Tor before 0.4.8 does not start with that option.
