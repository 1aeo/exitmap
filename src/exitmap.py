# Copyright 2013-2020 Philipp Winter <phw@nymity.ch>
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
Performs a task over (a subset of) all Tor exit relays.
"""

import sys
import os
import re
import time
import socket
import pkgutil
import argparse
import datetime
import random
import logging
import configparser
from configparser import ConfigParser
import functools
import pwd

import stem
import stem.connection
import stem.process
import stem.descriptor
from stem.control import Controller, EventType

import modules
import error
import util
import relayselector

from eventhandler import EventHandler, IDLE_TIMEOUT, call_module_teardown
from stats import Statistics

log = logging.getLogger(__name__)

_FINGERPRINT_RE = re.compile(r"^[A-F0-9]{40}$")

MAX_PENDING_CIRCUITS = max(
    1, min(1024, int(os.environ.get("MAX_PENDING_CIRCUITS", "128")))
)
RELIABLE_FIRST_HOP = os.environ.get(
    "RELIABLE_FIRST_HOP", "").lower() in ("1", "true", "yes", "y")


def bootstrap_tor(args):
    """
    Invoke a Tor process which is subsequently used by exitmap.
    """

    log.info("Attempting to invoke Tor process in directory \"%s\".  This "
             "might take a while.", args.tor_dir)

    if not args.first_hop:
        log.info("No first hop given.  Using randomly determined first "
                 "hops for circuits.")

    ports = {}
    partial_parse_log_lines = functools.partial(util.parse_log_lines, ports)

    try:
        proc = stem.process.launch_tor_with_config(
            config={
                "SOCKSPort": "auto",
                "ControlPort": "auto",
                "DataDirectory": args.tor_dir,
                "CookieAuthentication": "1",
                "LearnCircuitBuildTimeout": "0",
                "CircuitBuildTimeout": os.environ.get(
                    "TOR_CIRCUIT_BUILD_TIMEOUT", "20"
                ),
                # #36: Set this option at runtime, otherwise it doesn't
                # bootstrap with an existing DataDirectory
                # "__DisablePredictedCircuits": "1",
                "__LeaveStreamsUnattached": "1",
                "FetchHidServDescriptors": "0",
                "UseMicroDescriptors": "0",
                "PathsNeededToBuildCircuits": "0.95",
            },
            timeout=int(os.environ.get("TOR_BOOTSTRAP_TIMEOUT", "90")),
            take_ownership=True,
            completion_percent=75,
            init_msg_handler=partial_parse_log_lines,
        )
        log.info("Successfully started Tor process (PID=%d).", proc.pid)
    except OSError as err:
        log.error("Couldn't launch Tor: %s.  Maybe try again?", err)
        sys.exit(1)

    return ports["socks"], ports["control"]


def positive_int(value):
    """
    Return the given option value as an integer greater than zero.
    """

    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a whole number" % value)
    if number <= 0:
        raise argparse.ArgumentTypeError("%r is not greater than zero" % value)
    return number


def parse_cmd_args():
    """
    Parse and return command line arguments.
    """

    desc = "Perform a task over (a subset of) all Tor exit relays."
    parser = argparse.ArgumentParser(description=desc, add_help=False)

    parser.add_argument("-f", "--config-file", type=str, default=None,
                        help="Path to the configuration file.")

    args, remaining_argv = parser.parse_known_args()

    # First, try to load the configuration file and load its content as our
    # defaults.

    if args.config_file:
        config_file = args.config_file
    else:
        home_dir = os.path.expanduser("~")
        config_file = os.path.join(home_dir, ".exitmaprc")

    config_parser = ConfigParser()
    file_parsed = config_parser.read([config_file])
    if file_parsed:
        try:
            defaults = dict(config_parser.items("Defaults"))
        except configparser.NoSectionError as err:
            log.warning("Could not parse config file \"%s\": %s",
                        config_file, err)
            defaults = {}
    else:
        defaults = {}

    parser = argparse.ArgumentParser(parents=[parser])

    # Now, load the arguments given over the command line.

    group = parser.add_mutually_exclusive_group()

    group.add_argument("-C", "--country", type=str, default=None,
                       help="Only probe exit relays of the country which is "
                            "determined by the given 2-letter country code.")

    group.add_argument("-e", "--exit", type=str, default=None,
                       help="Only probe the exit relay which has the given "
                            "20-byte fingerprint.")

    group.add_argument("-E", "--exit-file", type=str, default=None,
                       help="File containing the 20-byte fingerprints "
                            "of exit relays to probe, one per line.")

    parser.add_argument("-d", "--build-delay", type=float, default=3,
                        help="Wait for the given delay (in seconds) between "
                             "circuit builds.  The default is 3.")

    parser.add_argument("-n", "--delay-noise", type=float, default=0,
                        help="Sample random value in [0, DELAY_NOISE) and "
                             "randomly add it to or subtract it from the build"
                             " delay.  This randomises the build delay.  The "
                             "default is 0.")

    parser.add_argument("--idle-timeout", type=positive_int,
                        default=IDLE_TIMEOUT,
                        help="Once all circuits of a module are requested, "
                             "give up on the circuits and module processes "
                             "which are still pending when no message has "
                             "come in on the IPC queue for the given number "
                             "of seconds.  The default is %d." % IDLE_TIMEOUT)

    # Create /tmp/exitmap_tor_datadir-$USER to allow many users to run
    # exitmap in parallel.

    tor_directory = "/tmp/exitmap_tor_datadir-" + pwd.getpwuid(os.getuid())[0]

    parser.add_argument("-t", "--tor-dir", type=str,
                        default=tor_directory,
                        help="Tor's data directory.  If set, the network "
                             "consensus can be re-used in between scans which "
                             "speeds up bootstrapping.  The default is %s." %
                             tor_directory)

    parser.add_argument("-a", "--analysis-dir", type=str,
                        default=None,
                        help="The directory where analysis results are "
                             "written to.  If the directory is used depends "
                             "on the module.  The default is /tmp.")

    parser.add_argument("-v", "--verbosity", type=str, default="info",
                        help="Minimum verbosity level for logging.  Available "
                             "in ascending order: debug, info, warning, "
                             "error, critical).  The default is info.")

    parser.add_argument("-i", "--first-hop", type=str, default=None,
                        help="The 20-byte fingerprint of the Tor relay which "
                             "is used as first hop.  This relay should be "
                             "under your control.")

    parser.add_argument("-r", "--reliable-first-hop", action="store_true",
                        help="Only use fast, stable and authority-measured "
                             "guards with a consensus bandwidth of at least "
                             "5000 KB/s as random first hops.  By default, "
                             "all relays in the consensus are used.")

    parser.add_argument("-o", "--logfile", type=str, default=None,
                        help="Filename to which log output should be written "
                             "to.")

    exits = parser.add_mutually_exclusive_group()

    exits.add_argument("-b", "--bad-exits", action="store_true",
                       help="Only scan exit relays that have the BadExit "
                            "flag.  By default, only good exits are scanned.")

    exits.add_argument("-l", "--all-exits", action="store_true",
                       help="Scan all exits, including those that have the "
                            "BadExit flag.  By default, only good exits are "
                            "scanned.")

    parser.add_argument("-H", "--host", type=str, default=None,
                        help="A host to be targeted by the chosen module.")

    parser.add_argument("-p", "--port", type=int, default=None,
                        help="A port to be targeted by the chosen module.")

    parser.add_argument("-V", "--version", action="version",
                        version="%(prog)s 2020.11.23")

    parser.add_argument("module", nargs='+',
                        help="Run the given module (available: %s)." %
                        ", ".join(get_modules()))

    # The values from the configuration file are strings.  Convert the ones
    # of boolean options, as, e.g., "false" would be considered true.
    for option in defaults:
        if isinstance(parser.get_default(option), bool):
            try:
                defaults[option] = config_parser.getboolean("Defaults", option)
            except ValueError as err:
                parser.error("%s in %s: %s" % (option, config_file, err))

    parser.set_defaults(**defaults)

    args = parser.parse_args(remaining_argv)

    # argparse cannot check this for us, as the first hop might be set in the
    # configuration file.
    if args.first_hop and args.reliable_first_hop:
        parser.error("-r/--reliable-first-hop cannot be used together with "
                     "-i/--first-hop")

    return args


def get_modules():
    """
    Return all modules located in "modules/".
    """

    modules_path = os.path.dirname(modules.__file__)

    return [name for _, name, _ in pkgutil.iter_modules([modules_path])]


def main():
    """
    The scanner's entry point.
    """

    stats = Statistics()
    args = parse_cmd_args()

    # Create and set the given directories.

    if args.tor_dir:
        # Set umask so that parents directories are also created with
        # permissions only for the user, though they are unchanged if they
        # already exists.
        os.umask(0o077)
        # First, create the directory(ies) if they don't exists
        os.makedirs(args.tor_dir, mode=0o700, exist_ok=True)
        # Check the parent directory for symlink attacks (see #47).
        # First check the *unresolved* parent for symlinks, since
        # os.path.realpath() would silently follow them.
        parent_raw = os.path.dirname(args.tor_dir)
        if os.path.islink(parent_raw):
            log.critical(
                "Parent directory %s is a symlink.", parent_raw
            )
            return 1
        # Then check the resolved parent.  Directories with a sticky
        # bit (like /tmp, mode 1777) are safe because other users
        # cannot rename or delete files they don't own.  For non-sticky
        # directories, require ownership by the current user and
        # mode 700, matching the original security fix in #47.
        parent = os.path.dirname(os.path.realpath(args.tor_dir))
        parent_stat = os.stat(parent)
        parent_sticky = bool(parent_stat.st_mode & 0o1000)
        if not parent_sticky:
            if (
                parent_stat.st_uid != os.getuid() or
                oct(parent_stat.st_mode)[-3:] != "700"
            ):
                log.critical(
                    "Parent directory %s is not owned by the user "
                    "or hasn't mask 700.", parent
                )
                return 1
        if os.path.exists(args.tor_dir):
            if (
                not os.stat(args.tor_dir).st_uid == os.getuid() or
                not oct(os.stat(args.tor_dir).st_mode)[-3:] == "700" or
                os.path.islink(args.tor_dir)
            ):
                log.critical(
                    "Directory %s is not owned by the user or hasn't mask 700 "
                    "or it's a symlink.", args.tor_dir
                )
                return 1
    level = logging.__dict__[args.verbosity.upper()]
    logging.getLogger("stem").setLevel(level)
    if level == logging.DEBUG:
        log_format = (
            "%(asctime)s [%(levelname)s] (%(threadName)s) "
            "%(filename)s:%(lineno)s - %(funcName)s - %(message)s"
        )
    else:
        log_format = "%(asctime)s %(name)s [%(levelname)s] %(message)s"
    logging.basicConfig(format=log_format,
                        level=logging.__dict__[args.verbosity.upper()],
                        filename=args.logfile)

    log.debug("Command line arguments: %s", str(args))

    socks_port, control_port = bootstrap_tor(args)
    controller = Controller.from_port(port=control_port)
    stem.connection.authenticate(controller)

    # #36: Set this option at runtime, otherwise it doesn't bootstrap with
    # an existing DataDirectory
    controller.set_conf("__DisablePredictedCircuits", "1")

    # Redirect Tor's logging to work around the following problem:
    # https://bugs.torproject.org/9862

    log.debug("Redirecting Tor's logging to /dev/null.")
    controller.set_conf("Log", "err file /dev/null")

    # We already have the current consensus, so we don't need additional
    # descriptors or the streams fetching them.

    controller.set_conf("FetchServerDescriptors", "0")

    status = 0
    aborted = False
    try:
        controller.set_conf("MaxClientCircuitsPending",
                            str(MAX_PENDING_CIRCUITS))
        log.debug("Set MaxClientCircuitsPending to %d", MAX_PENDING_CIRCUITS)
        cached_consensus_path = os.path.join(args.tor_dir, "cached-consensus")
        if args.first_hop and (not util.relay_in_consensus(args.first_hop,
                                                           cached_consensus_path)):
            log.critical("Given first hop \"%s\" not found in consensus.  Is it"
                         " offline?", args.first_hop)
            return 1

        for module_name in args.module:

            if args.analysis_dir is not None:
                datestr = time.strftime("%Y-%m-%d_%H:%M:%S%z") + "_" + module_name
                util.analysis_dir = os.path.join(args.analysis_dir, datestr)

            try:
                if not run_module(module_name, args, controller, socks_port,
                                  stats):
                    status = 1
            except error.ExitSelectionError as err:
                log.error("Failed to run because : %s", err)
                status = 1

            # We can't run the remaining modules without a controller.
            if not controller.is_alive():
                log.error("Terminating because the controller is not alive.")
                return 1
    except BaseException:
        # As in run_module(): no request to Tor after an exception.
        aborted = True
        raise
    finally:
        try:
            # Silence stem's SocketClosed reader-thread spam: after
            # handler.shutdown() the socket is about to close, and
            # stem's internal listener fires repeatedly until it notices.
            logging.getLogger("stem").setLevel(logging.ERROR)
            # This blocks forever as well in the case described in shutdown().
            if not aborted and controller.is_alive():
                controller.close()
        except Exception as err:
            log.debug("Failed to close controller: %s", err)
    return status


def lookup_destinations(args, module):
    """
    Determine the set of destinations that the module might like to scan.
    This removes redundancies and reduces all hostnames to IP addresses.
    """
    log.debug("Selecting destinations depending on the module.")
    destinations = set()
    addrs = {}
    raw_destinations = None
    if hasattr(module, 'destinations') and module.destinations is None:
        log.info("Destination is built from the module default *None* attribute")
        raw_destinations = module.destinations
        log.info("raw_destination= %s", raw_destinations)

    elif args.host is not None and args.port is not None:
        log.info("Destination is built from the command line host attribute: %s", args.host)
        raw_destinations = [(args.host, args.port)]
        log.info("raw_destination= %s", raw_destinations)

    elif hasattr(module, 'destinations'):
        log.info("Destination is built from the module default attribute : %s", module.destinations)
        raw_destinations = module.destinations
        log.info("raw_destination= %s", raw_destinations)

    if raw_destinations is not None:
        for (host, port) in raw_destinations:
            if host not in addrs:
                addrs[host] = socket.gethostbyname(host)
            destinations.add((addrs[host], port))

    return destinations


def select_exits(args, module):
    """
    Select exit relays which allow exiting to the module's scan destinations.

    We select exit relays based on their published exit policy.  In particular,
    we check if the exit relay's exit policy specifies that we can connect to
    our intended destination(s).
    """

    before = datetime.datetime.now()
    destinations = lookup_destinations(args, module)

    if args.exit:
        # '-e' was used to specify a single exit relay.
        raw_values = [args.exit]
    elif args.exit_file:
        # '-E' was used to specify a file containing exit relays.
        try:
            with open(args.exit_file) as handle:
                raw_values = [line.strip() for line in handle if line.strip()]
        except OSError as err:
            log.error("Could not read %s: %s", args.exit_file, err.strerror)
            sys.exit(1)
        except Exception as err:
            log.error("Could not read %s: %s", args.exit_file, err)
            sys.exit(1)
        if not raw_values:
            log.error("%s contains no relay fingerprints.", args.exit_file)
            sys.exit(1)
    else:
        raw_values = None

    requested_exits = None
    if raw_values is not None:
        requested_exits = []
        for raw in raw_values:
            fp = raw.strip().upper()
            if _FINGERPRINT_RE.match(fp) and fp not in requested_exits:
                requested_exits.append(fp)
        if not requested_exits:
            log.error("%s contains no relay fingerprints.", args.exit_file or args.exit)
            sys.exit(1)

    exit_destinations = relayselector.get_exits(
        args.tor_dir,
        good_exit       = args.all_exits or (not args.bad_exits),
        bad_exit        = args.all_exits or args.bad_exits,
        country_code    = args.country,
        requested_exits = requested_exits,
        destinations    = destinations)

    # Anything requested that get_exits() did not return still needs a row.
    skipped = {}
    if requested_exits:
        missing = [fp for fp in requested_exits if fp not in exit_destinations]
        if missing:
            consensus_path = os.path.join(args.tor_dir, "cached-consensus")
            consensus = relayselector.get_cached_consensus(consensus_path)
            allow_bad = args.all_exits or args.bad_exits
            for fp in missing:
                desc = consensus.get(fp)
                if desc is None:
                    reason = "not_in_consensus"
                elif stem.Flag.BADEXIT in desc.flags and not allow_bad:
                    reason = "bad_exit"
                elif stem.Flag.EXIT not in desc.flags:
                    reason = "not_in_consensus"
                else:
                    reason = "no_descriptor"
                skipped[fp] = reason
    args.skipped_exits = skipped

    log.debug("Successfully selected exit relays after %s.",
              str(datetime.datetime.now() - before))

    return exit_destinations


def run_module(module_name, args, controller, socks_port, stats):
    """
    Run an exitmap module over all available exit relays.

    Return False if the module, or one of its module processes, could not be
    run, or the thread reading from the IPC queue failed.
    """

    log.info("Running module '%s'.", module_name)
    log.info("with host '%s'.", args.host)
    stats.modules_run += 1

    try:
        module = __import__("modules.%s" % module_name, fromlist=[module_name])
    except ImportError as err:
        log.error("Failed to load module because: %s", err)
        return False

    # Let module perform one-off setup tasks.
    if hasattr(module, "setup"):
        # Let's pass the consensus to the module so it can make use of it, if
        # needed, for further analysis or narrowing down of potential results.
        cached_consensus_path = os.path.join(args.tor_dir, "cached-consensus")
        cached_consensus = relayselector.get_cached_consensus(cached_consensus_path)
        log.debug("Calling module's setup() function.")
        setup_kwargs = {"consensus": cached_consensus}
        if args.host is not None:
            setup_kwargs["target"] = args.host
        module.setup(**setup_kwargs)

    exit_destinations = select_exits(args, module)
    skipped = getattr(args, "skipped_exits", None) or {}

    exit_relays = list(exit_destinations.keys())
    random.shuffle(exit_relays)

    target_host = args.host
    target_port = args.port

    log.debug("Running actually the module.")
    count = len(exit_relays)
    stats.total_circuits += count

    if count < 1:
        # The exit file can be entirely filtered (BadExit, not in this
        # consensus, no descriptor). Still record one row per fingerprint.
        # Only modules that write not_tested rows. patchingCheck.teardown
        # only removes reference files and must still raise ExitSelectionError.
        if skipped and hasattr(module, "_write_not_tested_rows"):
            log.info("Exit selection yielded no scannable relays; "
                     "recording %d not-tested relay(s).", len(skipped))
            call_module_teardown(
                module, stats=stats, controller=controller,
                skipped_exits=skipped, selected_exits=[])
            # The module ran: it recorded every requested relay.
            return True
        # setup() may already have created files (patchingCheck). Remove
        # them, then still report that nothing could be scanned.
        call_module_teardown(
            module, stats=stats, controller=controller,
            skipped_exits=skipped, selected_exits=[])
        raise error.ExitSelectionError("Exit selection yielded %d exits "
                                       "but need at least one." % count)

    handler = EventHandler(controller, module, socks_port, stats,
                           exit_destinations=exit_destinations,
                           target_host=target_host,
                           target_port=target_port,
                           idle_timeout=args.idle_timeout)
    handler.skipped_exits = skipped
    handler.selected_exits = list(exit_destinations.keys())

    controller.add_event_listener(handler.new_event,
                                  EventType.CIRC, EventType.STREAM)

    duration = count * args.build_delay
    log.info("Scan is estimated to take around %s." %
             datetime.timedelta(seconds=duration))

    log.info("Beginning to trigger %d circuit creation(s).", count)

    try:
        iter_exit_relays(exit_relays, controller, stats, args, handler)
        handler.check_finished()
        handler.wait()
    except BaseException:
        # The run ends here, e.g. after Ctrl-C, whose SIGINT reaches Tor as
        # well, so make no further request to Tor, and do not wait for the
        # thread reading from the IPC queue (see shutdown()).
        handler.shutdown(aborted=True)
        raise
    handler.shutdown()
    return not handler.failed


def sleep(delay, delay_noise):
    """
    Sleep in between circuit creations.

    This has two purposes.  First, it spreads the load on both the Tor network
    and our scanning destination over time.  Second, by using random values to
    obscure our circuit creation patterns, we hopefully make it harder for a
    vigilant adversary to detect our scanning.
    """

    noise = 0
    if delay_noise != 0:
        noise = random.random() * delay_noise
        if random.randint(0, 1):
            noise = -noise

    delay += noise
    if delay < 0:
        delay = 0

    log.debug("Sleeping for %.1fs, then building next circuit.", delay)
    time.sleep(delay)


def iter_exit_relays(exit_relays, controller, stats, args, handler=None):
    """
    Invoke circuits for all selected exit relays.
    """

    before = datetime.datetime.now()
    cached_consensus_path = os.path.join(args.tor_dir, "cached-consensus")
    if ((args.reliable_first_hop or RELIABLE_FIRST_HOP)
            and not args.first_hop):
        fingerprints = relayselector.get_fingerprints(
            cached_consensus_path,
            include_flags={stem.Flag.GUARD, stem.Flag.STABLE, stem.Flag.FAST,
                           stem.Flag.RUNNING, stem.Flag.VALID},
            exclude_flags={stem.Flag.BADEXIT},
            min_bandwidth_kb=5000,
            require_measured_relays=True)
        # We need two of them, as an exit relay is not its own first hop.
        if len(fingerprints) > 1:
            log.info("Using %d reliable guards for first hop.",
                     len(fingerprints))
        else:
            log.warning("Fewer than two reliable guards in the consensus.  "
                        "Using all relays as first hops.")
            fingerprints = relayselector.get_fingerprints(
                cached_consensus_path)
    else:
        fingerprints = relayselector.get_fingerprints(cached_consensus_path)
    count = len(exit_relays)

    # Start building a circuit for every exit relay we got.

    for i, exit_relay in enumerate(exit_relays):

        # Without the thread reading from the IPC queue no module process
        # can report back.  Look at it before the controller, as it also
        # ends once the controller is not alive (see EventHandler.wait()).
        queue_thread_gone = (handler is not None and
                             not handler.queue_thread.is_alive())

        if not controller.is_alive():
            log.error("Terminating because the controller is not alive.")
            break

        if queue_thread_gone:
            log.error("Terminating because the thread reading from the IPC "
                      "queue is gone.")
            break

        # Determine the hops in our next circuit.

        if args.first_hop:
            hops = [args.first_hop, exit_relay]
        else:
            all_hops = list(fingerprints)

            try:
                all_hops.remove(exit_relay)
            except ValueError:
                # Catch exception when exit is not in the cached_consensus
                pass
            first_hop = random.choice(all_hops)
            log.debug("Using random first hop %s for circuit.", first_hop)
            hops = [first_hop, exit_relay]

        assert len(hops) > 1

        try:
            circuit_id = controller.new_circuit(hops)
            stats.add_pending_circuit(circuit_id, hops)
        except stem.ControllerError as err:
            stats.failed_circuits += 1
            stats.record_failed_circuit(hops, "CREATION_FAILED (%s)" % err)

        if i != (count - 1):
            sleep(args.build_delay, args.delay_noise)

    log.info("Done triggering circuit creations after %s.",
             str(datetime.datetime.now() - before))
