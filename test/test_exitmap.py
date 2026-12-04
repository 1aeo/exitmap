import argparse
import subprocess
import sys
import time
from unittest.mock import Mock
import warnings

import pytest
# hacky, until exitmap is an installable package
sys.path.insert(0, 'src/')  # noqa
import error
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


def test_run_module_teardown_without_exits(args, stats_obj, monkeypatch):
    module = Mock(spec=["teardown"])
    monkeypatch.setitem(sys.modules, "modules.mock", module)
    monkeypatch.setattr(exitmap, "select_exits", lambda args, module: {})
    with pytest.raises(error.ExitSelectionError):
        exitmap.run_module("mock", args, Mock(), 9050, stats_obj)
    module.teardown.assert_called_once()
    assert module.teardown.call_args.kwargs["stats"] is stats_obj


def test_run_module_records_not_tested_when_all_skipped(args, stats_obj, monkeypatch):
    import copy
    bad = "052848D49E213DE9F85C8721E138DAABA2DE08C8"
    ns = copy.copy(args)
    ns.skipped_exits = {bad: "bad_exit"}
    module = Mock(spec=["teardown", "_write_not_tested_rows"])
    monkeypatch.setitem(sys.modules, "modules.mock", module)
    monkeypatch.setattr(exitmap, "select_exits", lambda a, m: {})
    exitmap.run_module("mock", ns, Mock(), 9050, stats_obj)
    module.teardown.assert_called_once()
    kwargs = module.teardown.call_args.kwargs
    assert kwargs["stats"] is stats_obj
    assert kwargs["skipped_exits"] == {bad: "bad_exit"}
    assert kwargs["selected_exits"] == []


def test_run_module_raises_when_all_skipped_without_not_tested_support(args, stats_obj, monkeypatch):
    import copy
    bad = "052848D49E213DE9F85C8721E138DAABA2DE08C8"
    ns = copy.copy(args)
    ns.skipped_exits = {bad: "bad_exit"}
    module = Mock(spec=["teardown"])
    monkeypatch.setitem(sys.modules, "modules.mock", module)
    monkeypatch.setattr(exitmap, "select_exits", lambda a, m: {})
    with pytest.raises(error.ExitSelectionError):
        exitmap.run_module("mock", ns, Mock(), 9050, stats_obj)
    module.teardown.assert_called_once()


def test_run_module_sets_handler_skipped_and_selected(args, stats_obj, monkeypatch):
    import copy
    ns = copy.copy(args)
    ns.skipped_exits = {"B" * 40: "not_in_consensus"}
    module = Mock(spec=["teardown"])
    monkeypatch.setitem(sys.modules, "modules.mock", module)
    monkeypatch.setattr(exitmap, "select_exits", lambda a, m: {"A" * 40: set()})
    fake_handler = Mock()
    handler_cls = Mock(return_value=fake_handler)
    monkeypatch.setattr(exitmap, "EventHandler", handler_cls)
    monkeypatch.setattr(exitmap, "iter_exit_relays", lambda *a, **kw: None)
    exitmap.run_module("mock", ns, Mock(), 9050, stats_obj)
    assert fake_handler.skipped_exits == {"B" * 40: "not_in_consensus"}
    assert fake_handler.selected_exits == ["A" * 40]


def test_unselected_badexit_is_skipped(args):
    """A BadExit passed with -e is not scanned, and the reason is recorded."""
    import copy
    bad = "052848D49E213DE9F85C8721E138DAABA2DE08C8"
    ns = copy.copy(args)
    ns.exit = bad
    ns.all_exits = False
    ns.bad_exits = False
    selected = exitmap.select_exits(ns, "checktest")
    assert bad not in selected
    assert ns.skipped_exits[bad] == "bad_exit"


def test_select_exits_skips_consensus_load_when_none_missing(args, modules, monkeypatch):
    import copy
    ns = copy.copy(args)
    calls = []
    monkeypatch.setattr(
        exitmap.relayselector, "get_exits",
        lambda *a, **kw: {ns.exit: set()},
    )
    monkeypatch.setattr(
        exitmap.relayselector, "get_cached_consensus",
        lambda path: calls.append(path) or {},
    )
    selected = exitmap.select_exits(ns, modules)
    assert ns.exit in selected
    assert ns.skipped_exits == {}
    assert calls == []


def test_select_exits_classifies_missing_and_deduplicates(args, modules, tmp_path, monkeypatch):
    import copy
    good = args.exit
    bad = "052848D49E213DE9F85C8721E138DAABA2DE08C8"
    non_exit = "000A10D43011EA4928A35F610405F92B4433B4DC"
    absent = "F" * 40
    no_desc = "E" * 40

    exit_file = tmp_path / "exits.txt"
    exit_file.write_text(
        "\n%s\nnot-a-fpr\n%s\n%s\n%s\n%s\n%s\n"
        % (good.lower(), good.upper(), bad.lower(), non_exit, absent, no_desc)
    )
    ns = copy.copy(args)
    ns.exit = None
    ns.exit_file = str(exit_file)

    consensus = {
        bad: Mock(flags={exitmap.stem.Flag.EXIT, exitmap.stem.Flag.BADEXIT}),
        non_exit: Mock(flags={exitmap.stem.Flag.RUNNING}),
        no_desc: Mock(flags={exitmap.stem.Flag.EXIT}),
    }
    seen_requested = []

    def fake_get_exits(*a, **kw):
        seen_requested.append(kw["requested_exits"])
        return {good: set()}

    monkeypatch.setattr(exitmap.relayselector, "get_exits", fake_get_exits)
    monkeypatch.setattr(exitmap.relayselector, "get_cached_consensus", lambda p: consensus)

    selected = exitmap.select_exits(ns, modules)
    assert list(selected) == [good]
    assert seen_requested == [[good, bad, non_exit, absent, no_desc]]
    assert ns.skipped_exits == {
        bad: "bad_exit",
        non_exit: "not_in_consensus",
        absent: "not_in_consensus",
        no_desc: "no_descriptor",
    }


def test_select_exits_rejects_empty_or_invalid_inputs(args, modules, tmp_path):
    import copy
    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("\n   \n")
    ns = copy.copy(args)
    ns.exit = None
    ns.exit_file = str(empty_file)
    with pytest.raises(SystemExit) as exc:
        exitmap.select_exits(ns, modules)
    assert exc.value.code == 1

    bad_file = tmp_path / "bad.txt"
    bad_file.write_text("not-a-fingerprint\n")
    ns.exit_file = str(bad_file)
    with pytest.raises(SystemExit) as exc:
        exitmap.select_exits(ns, modules)
    assert exc.value.code == 1

    ns.exit_file = None
    ns.exit = "short"
    with pytest.raises(SystemExit) as exc:
        exitmap.select_exits(ns, modules)
    assert exc.value.code == 1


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


def test_iter_exit_relays_attributes_early_failures(stats_obj, args):
    def new_circuit(hops):
        # Tor reports the failure before new_circuit() returns the ID.
        stats_obj.update_circs(Mock(id="23",
                                    status=exitmap.stem.CircStatus.FAILED,
                                    reason="CHANNEL_CLOSED"))
        return "23"

    controller = Mock()
    controller.new_circuit.side_effect = new_circuit
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args)
    assert {} == stats_obj.pending_circuits
    assert {
        args.exit: {"first_hop": args.first_hop, "reason": "CHANNEL_CLOSED"}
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
