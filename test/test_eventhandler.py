"""Unit tests for the eventhandler module."""

import logging
import sys
from unittest.mock import Mock, patch

import pytest
import stem.response
from stem import CircPurpose
from stem import CircStatus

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


def test_check_finished_waits_for_modules(handler):
    handler.stats.total_circuits = 3
    handler.stats.failed_circuits = 1
    handler.stats.successful_circuits = 2
    handler.stats.finished_streams = 1
    handler.check_finished()
    assert not handler.finished_event.is_set()

    handler.stats.finished_streams = 2
    handler.check_finished()
    assert handler.finished_event.is_set()


def test_check_finished_more_circuits_than_expected(handler):
    handler.stats.total_circuits = 1
    handler.stats.failed_circuits = 1
    handler.stats.successful_circuits = 1
    handler.stats.finished_streams = 1
    handler.check_finished()
    assert handler.finished_event.is_set()


def test_new_circuit_ignores_other_circuits(handler):
    exit_relay = "A" * 40
    handler.exit_destinations[exit_relay] = set()
    for last_hop, successful_circuits in [("B" * 40, 0), (exit_relay, 1)]:
        circ_event = Mock(status=CircStatus.BUILT,
                          purpose=CircPurpose.GENERAL, build_flags=None,
                          path=[("C" * 40, "foo"), (last_hop, "bar")])
        with patch.object(eventhandler.multiprocessing, "Process"):
            handler.new_circuit(circ_event)
        assert successful_circuits == handler.stats.successful_circuits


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


def test_wait_gives_up_on_silent_modules(handler, caplog):
    handler.stats.total_circuits = 7
    handler.stats.failed_circuits = 1
    handler.stats.successful_circuits = 5
    handler.stats.finished_streams = 1
    # Silence before wait() is called does not count.
    handler.last_message = float("-inf")
    for clock, waits, finished in [([0, 299], [False, True], False),
                                   ([0, 299, 300], [False, False], True)]:
        with patch.object(eventhandler.time, "monotonic", side_effect=clock):
            with patch.object(handler.finished_event, "wait",
                              side_effect=waits):
                handler.wait()
        handler.check_finished()
        assert finished == handler.finished_event.is_set()
    warnings = [r.levelname for r in caplog.records
                if "No longer waiting for 1 circuit(s)" in r.getMessage()]
    assert ["WARNING"] == warnings
    # The next module of the run waits for its own module processes.
    handler.already_finished = False
    handler.finished_event.clear()
    handler.stats.total_circuits += 1
    handler.stats.successful_circuits += 1
    handler.check_finished()
    assert not handler.finished_event.is_set()


def test_nothing_counted_after_giving_up(handler, caplog):
    exit_relay = "A" * 40
    handler.exit_destinations[exit_relay] = set()
    handler.stats.total_circuits = 5
    handler.stats.failed_circuits = 1
    handler.stats.successful_circuits = 2
    handler.stats.finished_streams = 1
    with patch.object(eventhandler.time, "monotonic", side_effect=[0, 300]):
        with patch.object(handler.finished_event, "wait", return_value=False):
            handler.wait()
    # wait() counted two circuits as failed and one module process as
    # finished.  Late events for the circuits and a late message from the
    # module process change nothing.
    for status in [CircStatus.FAILED, CircStatus.BUILT]:
        circ_event = Mock(status=status,
                          purpose=CircPurpose.GENERAL, build_flags=None,
                          path=[("B" * 40, "foo"), (exit_relay, "bar")])
        with patch.object(eventhandler.multiprocessing, "Process") as process:
            handler.new_circuit(circ_event)
        process.assert_not_called()
    handler.queue.put(("23", None))
    # shutdown() stops the thread reading from the queue only once it has
    # read this message.
    with caplog.at_level(logging.DEBUG):
        handler.shutdown()
    handler.controller.close_circuit.assert_called_once_with("23")
    assert "IPC queue received shutdown signal." in caplog.messages
    assert 3 == handler.stats.failed_circuits
    assert 2 == handler.stats.successful_circuits
    assert 2 == handler.stats.finished_streams


def test_queue_reader_notes_messages(handler):
    handler.shutdown()
    for item in [("23", None), ("23", ("127.0.0.1", 1234))]:
        handler.last_message = 0
        with patch.object(handler, "queue") as queue:
            queue.get.side_effect = [item, EOFError]
            with patch.object(eventhandler.time, "monotonic",
                              return_value=23):
                handler.queue_reader()
        assert 23 == handler.last_message


def test_shutdown_reaps_terminated_processes(handler):
    proc = Mock(pid=1)
    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=[proc]):
        handler.shutdown()
    proc.terminate.assert_called_once()
    proc.join.assert_called_once()


def test_module_call_passes_first_hop():
    probe = Mock()
    eventhandler.module_call(
        Mock(), probe, "23", 9050, None, None, None, None, None, "A" * 40
    )
    assert "A" * 40 == probe.call_args.kwargs["first_hop"]


def test_new_circuit_passes_first_hop(handler):
    first_hop, exit_relay = "A" * 40, "B" * 40
    handler.exit_destinations[exit_relay] = set()
    circ_event = Mock(status=CircStatus.BUILT,
                      purpose=CircPurpose.GENERAL, build_flags=None,
                      path=[(first_hop, "foo"), (exit_relay, "bar")])
    with patch.object(eventhandler.multiprocessing, "Process") as process:
        handler.new_circuit(circ_event)
    assert first_hop in process.call_args.kwargs["args"]


def test_shutdown_passes_stats_to_teardown(handler):
    handler.shutdown()
    handler.module.teardown.assert_called_once()
    assert handler.module.teardown.call_args.kwargs["stats"] is handler.stats


def test_call_module_teardown_variants(tmp_path):
    from types import SimpleNamespace
    from modules import patchingCheck

    # Module without teardown is a no-op.
    eventhandler.call_module_teardown(SimpleNamespace(), stats="s")

    # 0-arg teardown.
    called = []
    eventhandler.call_module_teardown(
        SimpleNamespace(teardown=lambda: called.append("zero")),
        stats="s",
    )
    assert called == ["zero"]

    # stats-only teardown.
    seen = []
    eventhandler.call_module_teardown(
        SimpleNamespace(teardown=lambda stats=None: seen.append(stats)),
        stats="s",
        extra="ignored",
    )
    assert seen == ["s"]

    # **kwargs teardown receives all kwargs.
    kw_seen = {}
    eventhandler.call_module_teardown(
        SimpleNamespace(teardown=lambda **kw: kw_seen.update(kw)),
        stats="s",
        skipped_exits={"A" * 40: "bad_exit"},
    )
    assert kw_seen == {"stats": "s", "skipped_exits": {"A" * 40: "bad_exit"}}

    # Internal TypeError propagates rather than falling back to teardown().
    def broken_teardown(stats=None):
        raise TypeError("internal bug")

    with pytest.raises(TypeError, match="internal bug"):
        eventhandler.call_module_teardown(
            SimpleNamespace(teardown=broken_teardown),
            stats="s",
        )

    # patchingCheck.teardown works via call_module_teardown.
    dummy = tmp_path / "ref.bin"
    dummy.write_bytes(b"abc")
    with patch.dict(patchingCheck.check_files, {"http://example.com/a": [str(dummy), "h"]}, clear=True):
        eventhandler.call_module_teardown(
            patchingCheck,
            stats="s",
            skipped_exits={"A" * 40: "bad_exit"},
            selected_exits=[],
        )
    assert not dummy.exists()


def test_shutdown_stops_queue_thread_when_teardown_raises(handler):
    handler.module.teardown.side_effect = RuntimeError("teardown failed")
    with pytest.raises(RuntimeError, match="teardown failed"):
        handler.shutdown()
    assert not handler.queue_thread.is_alive()


def test_new_circuit_missing_descriptor_recorded_and_passed(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    handler.stats.total_circuits = 1
    handler.controller.get_server_descriptor.side_effect = eventhandler.stem.DescriptorUnavailable("nope")
    new_circuit(handler, "42 BUILT %s PURPOSE=GENERAL" % OUR_PATH)
    assert EXIT_RELAY in handler.missing_descriptors
    handler.shutdown()
    assert handler.module.teardown.call_args.kwargs["missing_descriptors"] == {EXIT_RELAY}


def test_shutdown_passes_terminated_relays(handler, caplog):
    handler.exit_destinations[EXIT_RELAY] = set()
    with patch.object(eventhandler.multiprocessing, "Process") as process:
        process.return_value.pid = 4242
        circ_event = Mock(
            id="42",
            status=CircStatus.BUILT,
            purpose=CircPurpose.GENERAL,
            build_flags=None,
            path=[(FIRST_HOP, "foo"), (EXIT_RELAY, "bar")],
        )
        handler.new_circuit(circ_event)
    assert handler.pid_to_fingerprint[4242] == EXIT_RELAY

    proc = Mock(pid=4242)
    proc.name = "Process-4242"
    with patch.object(eventhandler.multiprocessing, "active_children", return_value=[proc]):
        with caplog.at_level(logging.INFO):
            handler.shutdown()

    assert handler.module.teardown.call_args.kwargs["terminated_relays"] == [EXIT_RELAY]
    assert "Terminated 1 stalled relays" in caplog.text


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


def test_new_circuit_probes_our_circuits(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    process = new_circuit(handler, "42 BUILT %s PURPOSE=GENERAL" % OUR_PATH)
    process.return_value.start.assert_called_once()
    assert 1 == handler.stats.successful_circuits


def test_module_call_stream_reasons_forwarding():
    probe = Mock()
    reasons = {("s", "1"): ("DONE", 1.0)}
    eventhandler.module_call(
        Mock(), probe, "23", 9050, None, None, None, None, None, FIRST_HOP
    )
    assert "stream_reasons" not in probe.call_args.kwargs

    probe.reset_mock()
    eventhandler.module_call(
        Mock(), probe, "23", 9050, None, None, None, None, None, FIRST_HOP, reasons
    )
    assert probe.call_args.kwargs["stream_reasons"] is reasons


def test_dnshealth_manager_excluded_from_terminated_relays_and_shutdown(stats_obj):
    dnshealth_mod = Mock()
    dnshealth_mod.__name__ = "modules.dnshealth"
    fake_manager_proc = Mock(pid=9999)
    fake_manager_proc.name = "SyncManager"
    fake_manager = Mock(_process=fake_manager_proc)
    fake_dict = {}
    fake_manager.dict.return_value = fake_dict

    with patch.object(eventhandler.multiprocessing, "Manager", return_value=fake_manager):
        eh = eventhandler.EventHandler(
            Mock(), dnshealth_mod, 9050, stats_obj,
            exit_destinations={EXIT_RELAY: set()}, target_host=None, target_port=None
        )
    assert eh._reason_manager is fake_manager
    assert eh.stream_reasons is fake_dict

    stalled_proc = Mock(pid=4242)
    stalled_proc.name = "Probe-4242"
    eh.pid_to_fingerprint[4242] = EXIT_RELAY

    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=[fake_manager_proc, stalled_proc]):
        eh.shutdown()

    fake_manager_proc.terminate.assert_not_called()
    stalled_proc.terminate.assert_called_once()
    stalled_proc.join.assert_called_once_with(timeout=1)
    assert dnshealth_mod.teardown.call_args.kwargs["terminated_relays"] == [EXIT_RELAY]
    fake_manager.shutdown.assert_called_once()
    assert eh._reason_manager is None


def test_dnshealth_manager_shuts_down_when_teardown_raises(stats_obj):
    dnshealth_mod = Mock()
    dnshealth_mod.__name__ = "modules.dnshealth"
    dnshealth_mod.teardown.side_effect = RuntimeError("teardown failed")
    fake_manager = Mock(_process=Mock(pid=8888))
    fake_manager.dict.return_value = {}

    with patch.object(eventhandler.multiprocessing, "Manager", return_value=fake_manager):
        eh = eventhandler.EventHandler(
            Mock(), dnshealth_mod, 9050, stats_obj,
            exit_destinations={}, target_host=None, target_port=None
        )

    with pytest.raises(RuntimeError, match="teardown failed"):
        eh.shutdown()

    assert not eh.queue_thread.is_alive()
    fake_manager.shutdown.assert_called_once()
    assert eh._reason_manager is None
