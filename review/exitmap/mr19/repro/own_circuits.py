"""
Feed exitmap's EventHandler CIRC events like those which Tor 0.4.9.15 sent
in two of our scans (with made-up relays and circuit IDs), as stem parses
them.  No Tor needed; run it from the root of a checkout.
"""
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
