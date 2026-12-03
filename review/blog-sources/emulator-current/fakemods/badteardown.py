"""
Test module for the fake Tor: like fakemod, but its teardown() raises.
"""
import os
import time

destinations = None


def probe(exit_desc, target_host, target_port, run_python_over_tor,
          run_cmd_over_tor, **kwargs):
    time.sleep(float(os.environ.get("FAKEMOD_SLEEP", "0.5")))
    with open(os.environ["FAKEMOD_OUT"], "a") as f:
        f.write("%s %s\n" % (__name__, exit_desc.fingerprint))


def teardown(**kwargs):
    with open(os.environ["FAKEMOD_OUT"] + ".teardown", "a") as f:
        f.write("%s\n" % __name__)
    raise RuntimeError("teardown failed")
