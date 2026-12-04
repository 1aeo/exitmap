"""Unit tests for the eventhandler module."""

import logging
import sys
import threading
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
    with patch.object(handler.ctx, "Process") as process:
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
        with patch.object(handler.ctx, "Process"):
            handler.new_circuit(circ_event)
        assert successful_circuits == handler.stats.successful_circuits


def test_shutdown_controller_not_alive(handler):
    handler.controller.is_alive.return_value = False
    handler.shutdown()
    handler.controller.remove_event_listener.assert_not_called()


def test_shutdown_kills_processes_which_survive_sigterm(handler):
    stubborn, obedient = Mock(pid=1), Mock(pid=2)
    stubborn.is_alive.return_value = True
    # This one ends on SIGTERM.
    obedient.is_alive.side_effect = lambda: not obedient.terminate.called
    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=[stubborn, obedient]):
        handler.shutdown()
    for proc in (stubborn, obedient):
        proc.terminate.assert_called_once_with()
        proc.join.assert_called()
    stubborn.kill.assert_called_once_with()
    obedient.kill.assert_not_called()


def test_shutdown_lets_module_processes_end_by_themselves(handler):
    # A module process which has reported back is only exiting.
    exiting = Mock(pid=1)
    exiting.is_alive.return_value = False
    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=[exiting]):
        handler.shutdown()
    exiting.join.assert_called()
    exiting.terminate.assert_not_called()
    exiting.kill.assert_not_called()


def test_shutdown_waits_a_second_in_all_before_terminating(handler):
    clock, grace = [0.0], []
    stalled = [Mock(pid=pid) for pid in (1, 2, 3)]

    def join_of(proc):
        def join(timeout=None):
            assert timeout is not None, "join() without a timeout"
            if not proc.terminate.called:
                grace.append((clock[0], timeout))
            # A stalled process does not end.
            clock[0] += timeout
        return join

    for proc in stalled:
        proc.is_alive.return_value = True
        proc.join.side_effect = join_of(proc)
    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=stalled), \
            patch.object(eventhandler.time, "monotonic",
                         lambda: clock[0]):
        handler.shutdown()
    # The first process gets the whole second, the others what is left.
    assert grace[0][1] == pytest.approx(1)
    assert max(at + timeout for at, timeout in grace) <= grace[0][0] + 1
    for proc in stalled:
        proc.terminate.assert_called_once_with()


def test_shutdown_waits_five_seconds_in_all_before_killing(handler):
    clock, waits = [0.0], []
    stubborn = [Mock(pid=pid) for pid in (1, 2, 3)]

    def join_of(proc):
        def join(timeout=None):
            assert timeout is not None, "join() without a timeout"
            if proc.terminate.called and not proc.kill.called:
                waits.append((clock[0], timeout))
            # A process which survives SIGTERM does not end.
            clock[0] += timeout
        return join

    for proc in stubborn:
        proc.is_alive.return_value = True
        proc.join.side_effect = join_of(proc)
    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=stubborn), \
            patch.object(eventhandler.time, "monotonic",
                         lambda: clock[0]):
        handler.shutdown()
    assert waits, "no wait between terminate() and kill()"
    # The first process gets all five seconds, the others what is left.
    assert waits[0][1] == pytest.approx(5)
    assert max(at + timeout for at, timeout in waits) <= waits[0][0] + 5
    for proc in stubborn:
        proc.kill.assert_called_once_with()
        # Then up to a second for each process after SIGKILL.
        proc.join.assert_called_with(timeout=1)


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
    limit = eventhandler.IDLE_TIMEOUT
    for clock, waits, finished in [([0, limit - 1], [False, True], False),
                                   ([0, limit - 1, limit], [False, False],
                                    True)]:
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


def test_wait_gives_up_after_the_given_idle_timeout(stats_obj, caplog):
    handler = eventhandler.EventHandler(
        Mock(), Mock(), 9050, stats_obj,
        exit_destinations={}, target_host=None, target_port=None,
        idle_timeout=30
    )
    handler.stats.total_circuits = 1
    with patch.object(eventhandler.time, "monotonic", side_effect=[0, 29, 30]):
        with patch.object(handler.finished_event, "wait",
                          side_effect=[False, False]):
            handler.wait()
    assert handler.finished_event.is_set()
    assert any("No message on the IPC queue for 30 seconds." in message
               for message in caplog.messages)
    handler.shutdown()


def test_nothing_counted_after_giving_up(handler, caplog):
    exit_relay = "A" * 40
    handler.exit_destinations[exit_relay] = set()
    handler.stats.total_circuits = 5
    handler.stats.failed_circuits = 1
    handler.stats.successful_circuits = 2
    handler.stats.finished_streams = 1
    with patch.object(eventhandler.time, "monotonic",
                      side_effect=[0, eventhandler.IDLE_TIMEOUT]):
        with patch.object(handler.finished_event, "wait", return_value=False):
            handler.wait()
    # wait() counted two circuits as failed and one module process as
    # finished.  Late events for the circuits and a late message from the
    # module process change nothing.
    for status in [CircStatus.FAILED, CircStatus.BUILT]:
        circ_event = Mock(status=status,
                          purpose=CircPurpose.GENERAL, build_flags=None,
                          path=[("B" * 40, "foo"), (exit_relay, "bar")])
        with patch.object(handler.ctx, "Process") as process:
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


def kill_queue_reader(handler):
    """
    Kill the thread reading from the queue with an item it cannot handle.
    """

    handler.queue.put(("23", "not a socket name"))
    handler.queue_thread.join(timeout=5)
    assert not handler.queue_thread.is_alive()


def test_queue_reader_logs_its_death(handler, caplog):
    kill_queue_reader(handler)
    assert "Thread reading from IPC queue died." in caplog.messages
    handler.shutdown()


def test_wait_ends_when_queue_reader_is_gone(handler, caplog):
    handler.stats.total_circuits = 3
    handler.stats.failed_circuits = 1
    handler.stats.successful_circuits = 1
    kill_queue_reader(handler)
    with patch.object(handler.finished_event, "wait", return_value=False):
        handler.wait()
    assert handler.failed
    assert handler.already_finished
    # As after giving up: the pending circuit counts as failed, the missing
    # module process as finished.
    assert 2 == handler.stats.failed_circuits
    assert 1 == handler.stats.finished_streams
    errors = [r.getMessage() for r in caplog.records
              if r.levelname == "ERROR"]
    assert any("Thread reading from IPC queue is gone." in message
               for message in errors)
    handler.shutdown()


def test_wait_does_not_blame_queue_reader_for_controller(handler, caplog):
    handler.stats.total_circuits = 3
    handler.stats.successful_circuits = 1
    main_thread = threading.current_thread()
    tor = {"alive": True}

    def is_alive():
        if threading.current_thread() is main_thread and tor["alive"]:
            # wait() finds the controller alive.  Right after that, Tor dies,
            # and the thread reading from the queue notices and ends.
            tor["alive"] = False
            handler.queue.put(("23", None))
            handler.queue_thread.join(timeout=5)
            assert not handler.queue_thread.is_alive()
            return True
        return tor["alive"]

    handler.controller.is_alive.side_effect = is_alive
    with patch.object(handler.finished_event, "wait",
                      side_effect=[False, True]):
        handler.wait()
    assert not handler.failed
    assert 0 == handler.stats.failed_circuits
    assert not any("Thread reading from IPC queue is gone" in message
                   for message in caplog.messages)


def test_shutdown_fails_when_queue_reader_does_not_stop(handler):
    with patch.object(handler.queue_thread, "join") as join, \
            patch.object(handler.queue_thread, "is_alive", return_value=True):
        handler.shutdown()
    join.assert_called_once_with(timeout=5)
    assert handler.failed


def test_shutdown_never_waits_for_feeder_at_exit(handler):
    with patch.object(handler.queue, "cancel_join_thread") as cancel:
        handler.shutdown()
    cancel.assert_called_once_with()
    assert not handler.failed


def test_shutdown_after_exception(handler):
    handler.controller.is_alive.return_value = True
    with patch.object(handler.queue, "put") as put, \
            patch.object(handler.queue_thread, "join") as join:
        handler.shutdown(aborted=True)
    # No request to Tor, and no wait for the thread reading from the queue.
    handler.controller.remove_event_listener.assert_not_called()
    put.assert_not_called()
    join.assert_not_called()


def test_nothing_counted_once_shutdown_began(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    handler.shutdown(aborted=True)
    process = new_circuit(handler, "42 BUILT %s PURPOSE=GENERAL" % OUR_PATH)
    process.assert_not_called()
    assert 0 == handler.stats.successful_circuits


def test_no_module_process_started_once_shutdown_began(handler):
    handler.stats.total_circuits = 1
    handler.exit_destinations[EXIT_RELAY] = set()
    handler.controller.is_alive.return_value = True
    in_request, answer = threading.Event(), threading.Event()

    def get_server_descriptor(relay):
        in_request.set()
        answer.wait(5)
        return Mock(fingerprint=relay)

    # The callback is in its request to Tor when shutdown() runs.
    handler.controller.get_server_descriptor.side_effect = \
        get_server_descriptor
    event = stem.response.ControlMessage.from_str(
        "650 CIRC 42 BUILT %s PURPOSE=GENERAL\r\n" % OUR_PATH)
    stem.response.convert("EVENT", event)
    with patch.object(handler.ctx, "Process") as process:
        callback = threading.Thread(target=handler.new_circuit,
                                    args=(event,))
        callback.start()
        assert in_request.wait(5)
        handler.shutdown(aborted=True)
        answer.set()
        callback.join(5)
    assert not callback.is_alive()
    process.return_value.start.assert_not_called()


def test_module_call_passes_first_hop():
    probe = Mock()
    eventhandler.module_call(
        Mock(), probe, "23", 9050, None, None, None, None, None, "A" * 40
    )
    assert "A" * 40 == probe.call_args.kwargs["first_hop"]


def test_new_circuit_passes_first_hop(handler):
    handler.exit_destinations[EXIT_RELAY] = set()
    process = new_circuit(handler, "42 BUILT %s PURPOSE=GENERAL" % OUR_PATH)
    assert FIRST_HOP in process.call_args.kwargs["args"]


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
    event = stem.response.ControlMessage.from_str(
        "650 CIRC 42 BUILT %s PURPOSE=GENERAL\r\n" % OUR_PATH)
    stem.response.convert("EVENT", event)
    with patch.object(handler.ctx, "Process") as process:
        process.return_value.pid = 4242
        handler.new_circuit(event)
    assert handler.pid_to_fingerprint[4242] == EXIT_RELAY

    proc = Mock(pid=4242)
    proc.name = "Process-4242"
    # A module process which reported back and ends by itself was not stalled.
    exiting = Mock(pid=4343)
    exiting.is_alive.return_value = False
    handler.pid_to_fingerprint[4343] = "C" * 40
    with patch.object(eventhandler.multiprocessing, "active_children", return_value=[proc, exiting]):
        with caplog.at_level(logging.INFO):
            handler.shutdown()

    assert handler.module.teardown.call_args.kwargs["terminated_relays"] == [EXIT_RELAY]
    assert "Terminated 1 stalled relays" in caplog.text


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
    # The module process exits on SIGTERM, so shutdown() need not kill it.
    stalled_proc.is_alive.side_effect = lambda: not stalled_proc.terminate.called
    eh.pid_to_fingerprint[4242] = EXIT_RELAY

    with patch.object(eventhandler.multiprocessing, "active_children",
                      return_value=[fake_manager_proc, stalled_proc]):
        eh.shutdown()

    fake_manager_proc.join.assert_not_called()
    fake_manager_proc.terminate.assert_not_called()
    fake_manager_proc.kill.assert_not_called()
    stalled_proc.terminate.assert_called_once()
    stalled_proc.join.assert_called()
    stalled_proc.kill.assert_not_called()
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
