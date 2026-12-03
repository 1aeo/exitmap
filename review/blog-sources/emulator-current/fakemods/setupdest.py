"""
Test module for the fake Tor: shows what a probe process inherits from the
main process.  setup() sets a module global, as dnsresolution, dnspoison,
patchingCheck and rtt do.  A probe appends one line to $FAKEMOD_OUT with the
module name, the exit relay, the value of that global, util.analysis_dir
and the handlers of the root logger, and it logs one line at INFO and one at
WARNING level.
"""
import logging
import os

import util

destinations = [("192.0.2.1", 443)]
TOKEN = "unset"
log = logging.getLogger(__name__)


def setup(**kwargs):
    global TOKEN
    TOKEN = "set-by-setup"


def probe(exit_desc, target_host, target_port, run_python_over_tor,
          run_cmd_over_tor, **kwargs):
    log.info("SETUPMOD-INFO probe of %s", exit_desc.fingerprint)
    log.warning("SETUPMOD-WARNING probe of %s", exit_desc.fingerprint)
    with open(os.environ["FAKEMOD_OUT"], "a") as f:
        f.write("%s %s token=%s analysis_dir=%s handlers=%d\n" % (
            __name__, exit_desc.fingerprint, TOKEN, util.analysis_dir,
            len(logging.getLogger().handlers)))
