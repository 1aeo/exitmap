#!/usr/bin/env python3

# Copyright 2015-2020 Philipp Winter <phw@nymity.ch>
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
"""
Implements unit tests.
"""

import functools
import os
import unittest
from unittest.mock import Mock, patch
import sys
sys.path.insert(0, 'src/')
import util


class TestUtil(unittest.TestCase):
    """Test the util module."""

    def test_get_relays_in_country(self):
        try:
            relays1 = util.get_relays_in_country("at")
        except Exception:
            return
        self.assertTrue(len(relays1) > 0)

        try:
            relays2 = util.get_relays_in_country("AT")
        except Exception:
            return
        self.assertTrue(len(relays1) == len(relays2))

        try:
            bogus = util.get_relays_in_country("foo")
        except Exception:
            return
        self.assertEqual(bogus, [])

    def test_get_source_port(self):
        self.assertEqual(util.get_source_port("SOURCE_ADDR="
                                              "255.255.255.255:0"), 0)
        self.assertEqual(util.get_source_port("SOURCE_ADDR=1.1.1.1:1"), 1)
        self.assertEqual(util.get_source_port("SOURCE_ADDR=1.1.1.1:"
                                              "65535"), 65535)
        self.assertIsNone(util.get_source_port(""))

    def test_exiturl(self):
        self.assertEqual(util.exiturl("foo"), ("<https://metrics.torproject"
                                               ".org/rs.html#details/foo>"))
        self.assertEqual(util.exiturl(4), ("<https://metrics.torproject.org/"
                                           "rs.html#details/4>"))

    def test_extract_pattern(self):
        extract_pattern1 = util.extract_pattern("Connection on fd 4 originat"
                                                "ing from 444:0000", "Connec"
                                                "tion on fd [0-9]+ originati"
                                                "ng from [^:]+:([0-9]{1,5})")
        self.assertEqual(extract_pattern1, "0000")
        self.assertIsNone(util.extract_pattern("", "<https://atlas.torproj"
                                               "ect.org/#details>"))

    def test_new_request(self):
        result = util.new_request("https://atlas.torproject.org", "test")
        self.assertEqual("https://atlas.torproject.org", result.get_full_url())
        self.assertTrue(result.has_header("User-agent"))
        self.assertTrue(result.has_header("Accept"))
        self.assertTrue(result.has_header("Accept-language"))
        self.assertTrue(result.has_header("Accept-encoding"))

    def test_parse_log_lines(self):
        ports = {"socks": -1, "control": -1}
        util.parse_log_lines(ports, "foo Bootstrapped 444%foo  tor"
                             "Socks listener listening on port 8000.")
        util.parse_log_lines(ports, "Control listener listening on port 9000.")
        self.assertEqual(ports["socks"], 8000)
        self.assertEqual(ports["control"], 9000)


def test_relay_in_consensus(cached_consensus_path):
    fingerprint = "0011254CC8444369B20EF11156B8990438221A54"
    assert util.relay_in_consensus(fingerprint, cached_consensus_path)
    fingerprint = "A" * 40
    assert not util.relay_in_consensus(fingerprint, cached_consensus_path)


def test_exiturl():
    eu = util.exiturl("50485E03CA39D393BD54D315CEBA65E6DD0FDDB9")
    assert (
        "<https://metrics.torproject.org/rs.html#details/"
        "50485E03CA39D393BD54D315CEBA65E6DD0FDDB9>"
        == eu
    )


def test_dump_to_file(tmp_path):
    blurb = b"foo"
    exit_fpr = "50485E03CA39D393BD54D315CEBA65E6DD0FDDB9"
    fn = util.dump_to_file(blurb, exit_fpr)
    print(fn)
    assert os.path.isfile(fn)


def test_accepted_kwargs():
    def old(exit_desc, destinations):
        pass

    def named(exit_desc, first_hop):
        pass

    def keyword_only(*, exit_desc, first_hop):
        pass

    def any_keyword(exit_desc, **kwargs):
        pass

    def positional_only(first_hop=None, /):
        pass

    def wrap(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            return func(*args, **kwargs)
        return wrapper

    class Old(object):
        def __call__(self, exit_desc):
            pass

    class Named(object):
        def __call__(self, exit_desc, first_hop):
            pass

    kwargs = {"first_hop": "A" * 40}
    for func in [named, keyword_only, any_keyword, wrap(named), Named(),
                 functools.partial(named, "descriptor"), Mock()]:
        assert kwargs == util.accepted_kwargs(func, **kwargs)
    for func in [old, positional_only, wrap(old), Old(),
                 functools.partial(old, "descriptor")]:
        assert {} == util.accepted_kwargs(func, **kwargs)
    # Python 3.14 and later evaluate the annotations of a function when its
    # signature is requested.  The evaluation raises, e.g., a NameError for a
    # name which is imported for type checking only.
    with patch.object(util.inspect, "signature", side_effect=NameError):
        assert {} == util.accepted_kwargs(named, **kwargs)


if __name__ == '__main__':
    unittest.main()
