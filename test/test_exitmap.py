import argparse
import logging
import subprocess
import sys
import time
from unittest.mock import Mock, patch
import warnings

import pytest
# hacky, until exitmap is an installable package
sys.path.insert(0, 'src/')  # noqa
import exitmap


def test_get_modules():
    modules = exitmap.get_modules()
    for m in [
        "checktest",
        "cloudflared",
        "dnspoison",
        "dnsresolution",
        "dnssec",
        "patchingCheck",
        "rtt",
        "testfds"
    ]:
        assert m in modules


def test_lookup_destinations():
    parser = argparse.ArgumentParser()
    parser.add_argument('--host')
    parser.add_argument('--port')
    args = parser.parse_args(["--host", "localhost", "--port", "8000"])
    destinations = exitmap.lookup_destinations(args, "checktest.destinations")
    # Testing only `checktest` to do not take too long
    for module in ["checktest"]:  # exitmap.get_modules():
        print(module)
        destinations = exitmap.lookup_destinations(args, module)
        assert destinations == {('127.0.0.1', '8000')}


def test_parser_cmd_args(mock_argv, args_default):
    warnings.warn("This test won't past if there's `~/.exitmaprc`")
    parsed_args = exitmap.parse_cmd_args()
    parsed_args.tor_dir = None
    assert args_default == parsed_args


def test_parser_idle_timeout(monkeypatch, tmp_path, capsys):
    def parse(*options):
        monkeypatch.setattr(sys, "argv",
                            ["exitmap"] + list(options) + ["checktest"])
        return exitmap.parse_cmd_args()

    assert 600 == exitmap.IDLE_TIMEOUT == parse().idle_timeout
    assert 30 == parse("--idle-timeout", "30").idle_timeout
    config_file = tmp_path / "exitmaprc"
    config_file.write_text("[Defaults]\nidle_timeout = 45\n")
    assert 45 == parse("-f", str(config_file)).idle_timeout
    for value in ["0", "-5", "2.5"]:
        with pytest.raises(SystemExit) as excinfo:
            parse("--idle-timeout", value)
        assert 2 == excinfo.value.code
        assert "argument --idle-timeout" in capsys.readouterr().err


def test_parse_cmd_args_config_booleans(tmp_path, monkeypatch):
    config_file = tmp_path / "exitmaprc"
    config_file.write_text("[Defaults]\nbad_exits = false\nall_exits = true\n")
    monkeypatch.setattr(
        sys, "argv", ["exitmap.py", "-f", str(config_file), "checktest"]
    )
    parsed_args = exitmap.parse_cmd_args()
    assert parsed_args.bad_exits is False
    assert parsed_args.all_exits is True

    config_file.write_text("[Defaults]\nbad_exits = foo\n")
    with pytest.raises(SystemExit):
        exitmap.parse_cmd_args()


def test_parse_cmd_args_reliable_first_hop(tmp_path, monkeypatch, capsys):
    config_file = tmp_path / "exitmaprc"
    config_file.write_text("[Defaults]\nfirst_hop = %s\n" % ("A" * 40))
    monkeypatch.setattr(
        sys, "argv", ["exitmap.py", "-f", str(config_file), "-r", "checktest"]
    )
    with pytest.raises(SystemExit):
        exitmap.parse_cmd_args()
    assert "cannot be used together with -i" in capsys.readouterr().err


def test_select_exits(args, modules):
    for module in ["checktest"]:  # modules:
        exits = exitmap.select_exits(args, modules)
        # {'50485E03CA39D393BD54D315CEBA65E6DD0FDDB9':
        # frozenset({('93.184.215.14', 8000)})}
        assert 1 == len(exits)
        dest = exits['50485E03CA39D393BD54D315CEBA65E6DD0FDDB9']
        list_destinations = list(dest)  # list cause dest is frozenset
        assert 8000 == list_destinations[0][1]  # [("host", port),]


def test_select_exits_lowercase_fingerprints(args, modules, tmp_path):
    fingerprint = args.exit
    exit_file = tmp_path / "exits"
    exit_file.write_text(fingerprint.lower() + "\n")
    args_exit = dict(vars(args), exit=fingerprint.lower())
    args_exit_file = dict(vars(args), exit=None, exit_file=str(exit_file))
    for lowercase_args in [args_exit, args_exit_file]:
        exits = exitmap.select_exits(
            argparse.Namespace(**lowercase_args), modules
        )
        assert [fingerprint] == list(exits)


def test_iter_exit_relays(exit_relays, controller, stats_obj, args, caplog):
    exitmap.iter_exit_relays(exit_relays, controller, stats_obj, args)
    log_info_expected = "Done triggering circuit creations after"
    assert log_info_expected in caplog.text


def test_iter_exit_relays_controller_not_alive(stats_obj, args):
    controller = Mock()
    controller.is_alive.return_value = False
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args)
    controller.new_circuit.assert_not_called()


def test_iter_exit_relays_queue_reader_gone(stats_obj, args):
    controller = Mock()
    controller.is_alive.return_value = True
    handler = Mock()
    handler.queue_thread.is_alive.return_value = False
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args, handler)
    controller.new_circuit.assert_not_called()


def test_iter_exit_relays_queue_reader_ends_with_controller(stats_obj, args,
                                                            caplog):
    handler = Mock()
    handler.queue_thread.is_alive.return_value = True
    controller = Mock()

    def is_alive():
        # Tor dies right after this check, and the thread reading from the
        # IPC queue ends because of that.
        handler.queue_thread.is_alive.return_value = False
        controller.is_alive.side_effect = None
        controller.is_alive.return_value = False
        return True

    controller.is_alive.side_effect = is_alive
    with patch.object(exitmap, "sleep"):
        exitmap.iter_exit_relays([args.exit] * 2, controller, stats_obj, args,
                                 handler)
    assert "Terminating because the controller is not alive." in \
        caplog.messages
    assert not any("queue is gone" in message for message in caplog.messages)


def test_run_module_which_cannot_be_loaded(args, stats_obj):
    assert exitmap.run_module("nosuchmodule", args, Mock(), 9050,
                              stats_obj) is False


def test_run_module_passes_idle_timeout(args, stats_obj):
    args = argparse.Namespace(**vars(args))
    args.idle_timeout = 30
    with patch.object(exitmap, "select_exits",
                      return_value={args.exit: set()}), \
            patch.object(exitmap, "EventHandler") as event_handler:
        exitmap.run_module("checktest", args, Mock(), 9050, stats_obj)
    assert 30 == event_handler.call_args.kwargs["idle_timeout"]


def test_check_start_method(caplog):
    for method, warned in [("fork", False), ("forkserver", True),
                           ("spawn", True)]:
        caplog.clear()
        with patch.object(exitmap.multiprocessing, "get_start_method",
                          return_value=method):
            exitmap.check_start_method()
        assert warned == any("not forked" in message
                             for message in caplog.messages)


def test_run_module_returns_whether_module_ran(args, stats_obj):
    with patch.object(exitmap, "select_exits",
                      return_value={args.exit: set()}), \
            patch.object(exitmap, "EventHandler") as event_handler, \
            patch.object(exitmap, "iter_exit_relays") as iter_exit_relays:
        handler = event_handler.return_value
        for failed in [False, True]:
            handler.failed = failed
            assert exitmap.run_module("checktest", args, Mock(), 9050,
                                      stats_obj) is not failed
            # It stops requesting circuits once the thread reading from the
            # IPC queue is gone.
            assert iter_exit_relays.call_args.args[-1] is handler
            handler.shutdown.assert_called_once_with()
            handler.shutdown.reset_mock()
        # After an exception, e.g. Ctrl-C, no request to Tor.
        handler.wait.side_effect = KeyboardInterrupt
        with pytest.raises(KeyboardInterrupt):
            exitmap.run_module("checktest", args, Mock(), 9050, stats_obj)
        handler.shutdown.assert_called_once_with(aborted=True)


def test_main_exit_status(args):
    # An empty tor_dir skips the checks of Tor's data directory.
    main_args = argparse.Namespace(**dict(vars(args), tor_dir="",
                                          first_hop=None))
    stem_logger = logging.getLogger("stem")
    level = stem_logger.level
    try:
        with patch.object(exitmap, "parse_cmd_args",
                          return_value=main_args), \
                patch.object(exitmap, "bootstrap_tor",
                             return_value=(9050, 9051)), \
                patch.object(exitmap.Controller, "from_port") as from_port, \
                patch.object(exitmap.stem.connection, "authenticate"), \
                patch.object(exitmap, "run_module") as run_module:
            controller = from_port.return_value
            controller.is_alive.return_value = True
            for ran, status in [(True, 0), (False, 1)]:
                run_module.return_value = ran
                assert status == exitmap.main()
                controller.close.assert_called_once_with()
                controller.close.reset_mock()
            # After an exception, e.g. Ctrl-C, no request to Tor.
            run_module.side_effect = KeyboardInterrupt
            with pytest.raises(KeyboardInterrupt):
                exitmap.main()
            controller.close.assert_not_called()
    finally:
        stem_logger.setLevel(level)


def test_iter_exit_relays_reliable_first_hop(stats_obj, args, caplog):
    args = argparse.Namespace(**vars(args))
    args.first_hop = None
    args.reliable_first_hop = True
    exitmap.iter_exit_relays([args.exit], Mock(), stats_obj, args)
    assert "Using 3163 reliable guards for first hop." in caplog.text


def test_iter_exit_relays_no_reliable_first_hop(stats_obj, args, monkeypatch):
    args = argparse.Namespace(**vars(args))
    args.first_hop = None
    args.reliable_first_hop = True
    # Only the exit relay itself passes the filters.
    monkeypatch.setattr(
        exitmap.relayselector, "get_fingerprints",
        lambda path, **filters: [args.exit] if filters else ["A" * 40]
    )
    controller = Mock()
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args)
    controller.new_circuit.assert_called_once_with(["A" * 40, args.exit])


def test_iter_exit_relays_remembers_circuits(stats_obj, args):
    hops = [args.first_hop, args.exit]
    controller = Mock()
    controller.new_circuit.return_value = "23"
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args)
    assert {"23": hops} == stats_obj.pending_circuits

    controller.new_circuit.side_effect = exitmap.stem.ControllerError("foo")
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args)
    assert {
        args.exit: {"first_hop": args.first_hop,
                    "reason": "CREATION_FAILED (foo)"}
    } == stats_obj.failed_circuit_relays


def test_sleep(args):
    start = time.monotonic()
    exitmap.sleep(args.build_delay, args.delay_noise)
    stop = time.monotonic()
    delta = stop - start
    assert delta != 3
    assert delta > 3


def test_bin_exitmap_exit_status(tmp_path, monkeypatch):
    tor_dir = tmp_path / "tor"
    cmd = [sys.executable, "bin/exitmap", "-t", str(tor_dir), "checktest"]
    # main() calls sys.exit(1), since there is no tor executable.
    monkeypatch.setenv("PATH", "")
    assert 1 == subprocess.run(cmd).returncode
    assert not tor_dir.exists()
    # main() returns 1, since other users can access the parent of Tor's data
    # directory, see #47.
    tmp_path.chmod(0o755)
    assert 1 == subprocess.run(cmd).returncode
    assert not tor_dir.exists()


def test_bin_exitmap_requests_fork(tmp_path, monkeypatch):
    # main() warns before it fails for want of a tor executable if module
    # processes are not forked, which is the default since Python 3.14, and
    # on macOS, where bin/exitmap does not request fork.
    cmd = [sys.executable, "bin/exitmap", "-t", str(tmp_path / "tor"),
           "checktest"]
    monkeypatch.setenv("PATH", "")
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert 1 == result.returncode
    assert ("not forked" in result.stderr) == (sys.platform == "darwin")
