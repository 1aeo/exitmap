"""Unit tests for the eventhandler module."""

import logging
import sys
from unittest.mock import Mock, patch

import pytest
import stem.response

sys.path.insert(0, 'src/')
import eventhandler

FIRST_HOP, EXIT_RELAY = "A" * 40, "B" * 40
# The path of our circuits once they are built.
OUR_PATH = "$%s~a,$%s~b" % (FIRST_HOP, EXIT_RELAY)


@pytest.fixture
def handler(stats_obj):
    handler = eventhandler.EventHandler(
        Mock(), Mock(), 9050, stats_obj,
        exit_destinations={}, target_host=None, target_port=None
    )
    yield handler
    if handler.queue_thread.is_alive():
        handler.shutdown()


def new_circuit(handler, content):
    """
    Pass the given CIRC event to new_circuit() as stem parses it.
    """

    event = stem.response.ControlMessage.from_str("650 CIRC %s\r\n" % content)
    stem.response.convert("EVENT", event)
    with patch.object(eventhandler.multiprocessing, "Process") as process:
        handler.new_circuit(event)
    return process


def test_shutdown_controller_not_alive(handler):
    handler.controller.is_alive.return_value = False
    handler.shutdown()
    handler.controller.remove_event_listener.assert_not_called()


def test_wait_controller_not_alive(handler):
    handler.controller.is_alive.return_value = False
    with patch.object(handler.finished_event, "wait",
                      side_effect=[False, True]):
        handler.wait()
    assert handler.finished_event.is_set()


def test_new_circuit_ignores_conflux_legs(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    # The exit relay of a leg may or may not be one which we scan.
    for circ_id, exit_relay in [("7", "E" * 40), ("9", EXIT_RELAY)]:
        process = new_circuit(handler, "%s BUILT $%s~c,$%s~d,$%s~e "
                              "BUILD_FLAGS=NEED_CAPACITY,NEED_UPTIME "
                              "PURPOSE=CONFLUX_UNLINKED"
                              % (circ_id, "C" * 40, "D" * 40, exit_relay))
        process.assert_not_called()
    assert 0 == handler.stats.successful_circuits


def test_new_circuit_ignores_other_tor_circuits(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    # A predicted circuit to one of the exit relays which we scan, and a
    # directory tunnel.
    for content in ["5 BUILT $%s~c,$%s~d,$%s~b BUILD_FLAGS=NEED_CAPACITY "
                    "PURPOSE=GENERAL" % ("C" * 40, "D" * 40, EXIT_RELAY),
                    "1 FAILED BUILD_FLAGS=ONEHOP_TUNNEL,IS_INTERNAL,"
                    "NEED_CAPACITY PURPOSE=GENERAL REASON=CHANNEL_CLOSED"]:
        process = new_circuit(handler, content)
        process.assert_not_called()
    assert 0 == handler.stats.successful_circuits
    assert 0 == handler.stats.failed_circuits


def test_new_circuit_counts_timed_out_circuits_once(handler):
    handler.stats.total_circuits = 2
    # Tor reports that our circuit timed out, but keeps it to see whether its
    # first hop still answers, and reports it as failed again when it gives
    # up.
    for content in ["37 FAILED PURPOSE=GENERAL REASON=TIMEOUT",
                    "37 FAILED PURPOSE=MEASURE_TIMEOUT "
                    "REASON=MEASUREMENT_EXPIRED"]:
        new_circuit(handler, content)
    assert 1 == handler.stats.failed_circuits
    # Our other circuit is neither built nor failed yet.
    assert not handler.finished_event.is_set()


def test_new_circuit_does_not_probe_timed_out_circuits(handler):
    handler.stats.total_circuits = 2
    handler.exit_destinations[EXIT_RELAY] = set()
    # If the first hop still answers and the circuit is built in time, Tor
    # closes it at once.
    for content in ["38 FAILED PURPOSE=GENERAL REASON=TIMEOUT",
                    "38 EXTENDED $%s~a PURPOSE=MEASURE_TIMEOUT" % FIRST_HOP,
                    "38 EXTENDED %s PURPOSE=MEASURE_TIMEOUT" % OUR_PATH,
                    "38 BUILT %s PURPOSE=MEASURE_TIMEOUT" % OUR_PATH,
                    "38 CLOSED %s PURPOSE=MEASURE_TIMEOUT REASON=FINISHED"
                    % OUR_PATH]:
        process = new_circuit(handler, content)
        process.assert_not_called()
    assert 1 == handler.stats.failed_circuits
    assert 0 == handler.stats.successful_circuits


def test_new_circuit_forks_while_no_log_message_is_written(handler):
    # new_circuit() holds the lock of every logging handler while it starts
    # the module process, so that no other thread writes a log message then.
    handler.exit_destinations[EXIT_RELAY] = set()
    calls = []
    # A handler which handles no message, so that only new_circuit() takes
    # its lock.
    log_handler = logging.Handler(level=logging.CRITICAL + 1)
    log_handler.acquire = lambda: calls.append("acquire")
    log_handler.release = lambda: calls.append("release")
    event = stem.response.ControlMessage.from_str(
        "650 CIRC 42 BUILT %s PURPOSE=GENERAL\r\n" % OUR_PATH)
    stem.response.convert("EVENT", event)
    logging.getLogger().addHandler(log_handler)
    try:
        with patch.object(eventhandler.multiprocessing, "Process") as process:
            process.return_value.start.side_effect = \
                lambda: calls.append("start")
            handler.new_circuit(event)
    finally:
        logging.getLogger().removeHandler(log_handler)
    assert ["acquire", "start", "release"] == calls


def test_new_circuit_probes_our_circuits(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    process = new_circuit(handler, "42 BUILT %s PURPOSE=GENERAL" % OUR_PATH)
    process.return_value.start.assert_called_once()
    assert 1 == handler.stats.successful_circuits
    assert not handler.failed


def test_new_circuit_reports_module_process_which_cannot_start(handler,
                                                               caplog):
    handler.stats.total_circuits = 1
    handler.exit_destinations[EXIT_RELAY] = set()
    event = stem.response.ControlMessage.from_str(
        "650 CIRC 42 BUILT %s PURPOSE=GENERAL\r\n" % OUR_PATH)
    stem.response.convert("EVENT", event)
    with patch.object(eventhandler.multiprocessing, "Process") as process:
        process.return_value.start.side_effect = OSError("fork failed")
        handler.new_circuit(event)
    # The thread reading from the queue counts the circuit as finished, so
    # the scan does not wait for a module process which does not exist.
    assert handler.finished_event.wait(timeout=5)
    assert 1 == handler.stats.finished_streams
    assert any("Could not start module process" in message
               for message in caplog.messages)
    # main() exits with 1.
    assert handler.failed
