"""Unit tests for the eventhandler module."""

import logging
import sys
import types
from unittest.mock import Mock, patch

import pytest
import stem.descriptor
import stem.response

sys.path.insert(0, 'src/')
import eventhandler
import relayselector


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
    with patch.object(handler.ctx, "Process") as process:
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
    # Tor reports that our circuit timed out, but keeps the circuit to see
    # whether its first hop still answers, and reports the circuit as failed
    # again when Tor gives up.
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
    # closes the circuit at once.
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
        with patch.object(handler.ctx, "Process") as process:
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
    with patch.object(handler.ctx, "Process") as process:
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


def probe_nothing(exit_desc, run_python_over_tor, run_cmd_over_tor, **kwargs):
    pass


# Python 3.12 and later warn when exitmap forks while other threads run.
@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded")
def test_new_circuit_starts_module_process_without_destinations(
        stats_obj, tor_dir, cached_descriptors_path):
    # Without destinations, get_exits() maps every exit relay to an instance
    # of a local class, which cannot be pickled.  So a module process can
    # start only with the start method fork, not with forkserver, which is
    # Python 3.14's default on Linux and pickles the Process object.
    exits = relayselector.get_exits(tor_dir)
    exit_fpr = sorted(exits)[0]
    controller = Mock()
    controller.get_server_descriptor.return_value = next(
        desc for desc in stem.descriptor.parse_file(
            cached_descriptors_path, "server-descriptor 1.0")
        if desc.fingerprint == exit_fpr)
    stats_obj.total_circuits = 1
    handler = eventhandler.EventHandler(
        controller, types.SimpleNamespace(probe=probe_nothing), 9050,
        stats_obj, exit_destinations=exits, target_host=None,
        target_port=None)
    event = stem.response.ControlMessage.from_str(
        "650 CIRC 8 BUILT $%s~a,$%s~b PURPOSE=GENERAL\r\n"
        % (FIRST_HOP, exit_fpr))
    stem.response.convert("EVENT", event)
    try:
        handler.new_circuit(event)
        # The module process reports back, and the scan is done.
        assert handler.finished_event.wait(timeout=5)
    finally:
        handler.shutdown()
