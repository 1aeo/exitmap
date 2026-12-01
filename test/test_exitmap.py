import argparse
import subprocess
import sys
import time
from unittest.mock import Mock, patch
import warnings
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


def test_select_exits(args, modules):
    for module in ["checktest"]:  # modules:
        exits = exitmap.select_exits(args, modules)
        # {'50485E03CA39D393BD54D315CEBA65E6DD0FDDB9':
        # frozenset({('93.184.215.14', 8000)})}
        assert 1 == len(exits)
        dest = exits['50485E03CA39D393BD54D315CEBA65E6DD0FDDB9']
        list_destinations = list(dest)  # list cause dest is frozenset
        assert 8000 == list_destinations[0][1]  # [("host", port),]


def test_iter_exit_relays(exit_relays, controller, stats_obj, args, caplog):
    exitmap.iter_exit_relays(exit_relays, controller, stats_obj, args)
    log_info_expected = "Done triggering circuit creations after"
    assert log_info_expected in caplog.text


def test_iter_exit_relays_controller_not_alive(stats_obj, args):
    controller = Mock()
    controller.is_alive.return_value = False
    exitmap.iter_exit_relays([args.exit], controller, stats_obj, args)
    controller.new_circuit.assert_not_called()


def test_check_start_method(caplog):
    for method, warned in [("fork", False), ("forkserver", True),
                           ("spawn", True)]:
        caplog.clear()
        with patch.object(exitmap.multiprocessing, "get_start_method",
                          return_value=method):
            exitmap.check_start_method()
        assert warned == any("not forked" in message
                             for message in caplog.messages)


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
