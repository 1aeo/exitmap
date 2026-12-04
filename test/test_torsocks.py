#!/usr/bin/env python3

# Copyright 2016-2020 Philipp Winter <phw@nymity.ch>
# Copyright 2021 The Tor Project, Inc.
#
# This file is part of exitmap.
#
# exitmap is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# exitmap is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with exitmap.  If not, see <http://www.gnu.org/licenses/>.
""" Unit tests for the torsocks module."""

import unittest
import socket
import socks
import sys

import pytest

sys.path.insert(0, 'src/')
import torsocks


class TestTorsocks(unittest.TestCase):
    """Test the torsocks module."""

    def test_send_queue(self):
        self.assertRaises(AssertionError, torsocks.send_queue,
                          ("127.0.0.1", 38662))


def test__torsocket():
    t = torsocks._Torsocket()
    with pytest.raises(TypeError):
        _ = t.resolve("localhost")


def test_torsocket():
    ts = torsocks.torsocket()
    assert isinstance(ts, torsocks._Torsocket)


def test_getaddrinfo():
    args = ("check.torproject.org", 443)
    addr = torsocks.getaddrinfo(*args)
    assert [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("check.torproject.org", 443),
        )
    ] == addr


def test_monkeypatched_socket_sends_queue_once(monkeypatch):
    # Every connection must put its message on the queue once, however many
    # connections the module process opened before.
    sent = []
    monkeypatch.setattr(torsocks, "send_queue", sent.append)
    # Leave out the SOCKS handshake: there is no Tor to talk to.
    monkeypatch.setitem(socks.socksocket._proxy_negotiators, socks.SOCKS5,
                        lambda *args: None)
    # MonkeyPatchedSocket sets PySocks' default proxy and does not reset it.
    monkeypatch.setattr(socks.socksocket, "default_proxy",
                        socks.socksocket.default_proxy)
    with torsocks.MonkeyPatchedSocket(None, 42, 9050):
        for _ in range(3):
            with torsocks.torsocket() as sock:
                # What PySocks' connect() does after connecting to Tor.
                sock._proxy_negotiators[socks.SOCKS5](sock, "192.0.2.1", 80)
    assert 3 == len(sent)


def test_resolve_notifies_on_local_port_before_close(monkeypatch):
    seen = []
    closed = []
    with torsocks._Torsocket() as t:
        t.on_local_port = seen.append
        monkeypatch.setattr(t, "negotiate", lambda: None)
        monkeypatch.setattr(torsocks, "send_queue", lambda sockname: None)
        monkeypatch.setattr(torsocks.socks._BaseSocket, "getsockname", lambda self: ("127.0.0.1", 51234))
        monkeypatch.setattr(torsocks.socks._BaseSocket, "sendall", lambda self, data: None)
        monkeypatch.setattr(
            torsocks.socks._BaseSocket,
            "recv",
            lambda self, n: b"\x05\x04\x00\x01" if n == 4 else b"\x00\x00",
        )
        monkeypatch.setattr(torsocks.socks._BaseSocket, "close", lambda self: closed.append(self.local_port))

        with pytest.raises(torsocks.error.SOCKSv5Error, match="SOCKS Server error 4"):
            t.resolve("example.com")

        assert seen == [51234]
        assert closed == [51234]
        assert t.local_port == 51234


if __name__ == '__main__':
    unittest.main()
