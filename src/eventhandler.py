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
Handles Tor controller events.
"""

import functools
import inspect
import socket
import threading
import multiprocessing
import logging
import queue
import time
import stem
from stem import StreamStatus
from stem import CircStatus
from stem import CircPurpose

import error
import torsocks

import command
import util

log = logging.getLogger(__name__)

# After the last circuit request, wait() gives up once nothing has come in on
# the IPC queue for this many seconds, unless --idle-timeout says otherwise.
IDLE_TIMEOUT = 600


def call_module_teardown(module, **kwargs):
    """Call module.teardown with the kwargs it accepts.

    A TypeError raised inside teardown propagates. The no-argument form is
    only used when the function cannot take these arguments, as with
    patchingCheck.teardown().
    """
    teardown = getattr(module, "teardown", None)
    if teardown is None:
        return
    params = inspect.signature(teardown).parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        teardown(**kwargs)
        return
    accepted = {key: value for key, value in kwargs.items() if key in params}
    if accepted:
        teardown(**accepted)
    else:
        teardown()


def get_relay_desc(controller, fpr):
    """
    Return the descriptor for the given relay fingerprint."
    """

    desc = None
    try:
        desc = controller.get_server_descriptor(relay=fpr)
    except stem.DescriptorUnavailable as err:
        log.warning("Descriptor for %s not available: %s", fpr, err)
    except stem.ControllerError as err:
        log.warning("Unable to query for %s: %s", fpr, err)
    except ValueError:
        log.warning("%s is malformed.  Is it a relay fingerprint?", fpr)

    return desc


class Attacher(object):

    """
    Attaches streams to circuits.
    """

    def __init__(self, controller):

        # Maps port to function that attached a stream to a circuit.

        self.unattached = {}
        self.controller = controller
        self._lock = threading.Lock()  # Protect against concurrent access

    def prepare(self, port, circuit_id=None, stream_id=None):
        """
        Prepare for attaching a stream to a circuit.

        If we already have the corresponding stream/circuit, we can attach it
        now.  Otherwise, the method _attach() is partially executed and stored,
        so it can be attached later.

        Thread-safe: Uses a lock to protect the shared unattached dictionary
        from concurrent access by the queue_reader thread and main event thread.
        """

        assert ((circuit_id is not None) and (stream_id is None)) or \
               ((circuit_id is None) and (stream_id is not None))

        # Thread-safe access to the shared dictionary
        with self._lock:
            # Use pop() to atomically get and remove, avoiding check-then-delete race
            attach = self.unattached.pop(port, None)

            if attach is not None:
                # We had a pending attacher - complete it
                if circuit_id:
                    attach(circuit_id=circuit_id)
                else:
                    attach(stream_id=stream_id)
            else:
                # We maintain a dictionary of source ports that point to their
                # respective attaching function.  At this point we only know either
                # the stream or the circuit ID, so we store a partially executed
                # function.

                if circuit_id:
                    partially_attached = functools.partial(self._attach,
                                                           circuit_id=circuit_id)
                    self.unattached[port] = partially_attached
                else:
                    partially_attached = functools.partial(self._attach,
                                                           stream_id=stream_id)
                    self.unattached[port] = partially_attached

            log.debug("Pending attachers: %d.", len(self.unattached))

    def _attach(self, stream_id=None, circuit_id=None):
        """
        Attach a stream to a circuit.
        """

        log.debug("Attempting to attach stream %s to circuit %s.",
                  stream_id, circuit_id)

        if not self.controller.is_alive():
            log.error("Terminating because the controller is not alive.")
            return
        try:
            self.controller.attach_stream(stream_id, circuit_id)
        # All possible errors by `attach_stream`:
        except (
            stem.InvalidRequest, stem.UnsatisfiableRequest,
            stem.OperationFailed
        ) as err:
            log.warning("Failed to attach stream because: %s", err)
        except Exception as err:
            log.warning("Failed to attach stream because: %s", err)


def module_call(queue, module, circ_id, socks_port,
                exit_desc, run_cmd_over_tor, destinations,
                target_host, target_port, first_hop,
                stream_reasons=None):
    """
    Run the module and then inform the event handler.

    The invoking process keeps track of which circuits finished.  Once we
    are done, we send a signal over the queue to let the process know.
    """
    def run_python_over_tor_wrapper(queue, circ_id, socks_port):
        """
        Returns a closure to route a Python function's network traffic over Tor.
        """

        def closure(func, *args):
            """
            Route the given Python function's network traffic over Tor.
            We temporarily monkey-patch socket.socket using our torsocks
            module, and reset it once the function returns.
            """
            try:
                with torsocks.MonkeyPatchedSocket(queue, circ_id, socks_port):
                    func(*args)
            # Any of these are exceptions are circuit connection errors that
            # shouldn't be logged at error level.
            except (socket.error, error.SOCKSv5Error,
                    socket.timeout, EOFError, ConnectionError) as err:
                log.warning("Error in `module_call` closure: %s", err)
            # Any other unexpected exception is logged at error level and
            # re-raised so the outer module_call handler sees it.
            except Exception as err:
                log.error(
                    "Error in `module_call` closure: %s", err, exc_info=True
                )
                raise
        return closure

    call = {
        "exit_desc": exit_desc,
        "run_python_over_tor": run_python_over_tor_wrapper(queue, circ_id, socks_port),
        "run_cmd_over_tor": run_cmd_over_tor,
        "destinations": destinations,
        "target_host": target_host,
        "target_port": target_port,
        "first_hop": first_hop,
    }
    if stream_reasons is not None:
        call["stream_reasons"] = stream_reasons
    try:
        module(**call)
    except KeyboardInterrupt:
        log.debug("Ignoring `KeyboardInterrupt`")
    except Exception as exc:
        # An exception here is something unexpected from the module itself.
        log.error("Exception: %s", exc, exc_info=True)
    finally:
        log.debug("Informing event handler that module finished.")
        # keep finished_streams consistent, regardless of whether the moodule
        # raised or not
        queue.put((circ_id, None))


class EventHandler(object):

    """
    Handles asynchronous Tor events.

    The handler processes only stream and circuit events.  New streams are
    attached to their corresponding circuits since exitmap's Tor process leaves
    new streams unattached.
    """

    def __init__(self, controller, module, socks_port, stats, exit_destinations, target_host, target_port,
                 idle_timeout=IDLE_TIMEOUT):

        self.stats = stats
        self.controller = controller
        self.attacher = Attacher(controller)
        self.module = module
        # Use plain Queue instead of Manager().Queue() to avoid spawning
        # a Manager subprocess that must be explicitly shut down.
        self.ctx = multiprocessing.get_context("fork")
        self.queue = self.ctx.Queue()
        self.socks_port = socks_port
        self.exit_destinations = exit_destinations
        self.target_host = target_host
        self.target_port = target_port
        self.idle_timeout = idle_timeout
        self.check_finished_lock = threading.Lock()
        self.already_finished = False
        self.finished_event = threading.Event()
        # Set when a part of exitmap fails during this module's scan, so that
        # main() exits with 1.
        self.failed = False
        self.pid_to_fingerprint = {}
        self.missing_descriptors = set()
        # stream id -> SOCKS client port. dnshealth reads the CLOSED reason
        # from the shared map; other modules leave it unused.
        self._stream_ports = {}
        self._port_stream = {}
        self._reason_manager = None
        self.stream_reasons = None
        module_name = getattr(module, "__name__", "").rsplit(".", 1)[-1]
        if module_name == "dnshealth":
            try:
                self._reason_manager = multiprocessing.Manager()
                self.stream_reasons = self._reason_manager.dict()
            except Exception as err:
                log.warning("Stream reason tracking unavailable: %s", err)

        self.queue_thread = threading.Thread(target=self.queue_reader)
        self.queue_thread.daemon = True
        self.queue_thread.start()

    def queue_reader(self):
        """
        Read (circuit ID, sockname) tuples from invoked probing modules.

        These tuples are then used to attach streams to their corresponding
        circuits.
        """

        log.debug("Starting thread to read from IPC queue.")
        try:
            self._read_queue()
        except Exception:
            # Without this thread no stream is attached and no module
            # process is counted, so wait() and iter_exit_relays() end the
            # scan once it is gone.  No _close_queue(): its join_thread()
            # could block on a feeder thread which nobody drains any more.
            log.error("Thread reading from IPC queue died.", exc_info=True)
            return
        self._close_queue()

    def _read_queue(self):
        """
        Handle the items on the IPC queue until the stop message.
        """

        while True:
            if not self.controller.is_alive():
                log.error("Terminating because the controller is not alive.")
                self.stats.print_progress()
                self.check_finished()
                break

            try:
                item = self.queue.get()
                self.last_message = time.monotonic()
                # Sentinel value signals shutdown
                if item is None:
                    log.debug("IPC queue received shutdown signal.")
                    break
                circ_id, sockname = item
            except (EOFError, queue.Empty):
                log.debug("IPC queue terminated.")
                break

            # Over the queue, a module can either signal that it finished
            # execution (by sending (circ_id,None)) or that it is ready to have
            # its stream attached to a circuit (by sending (circ_id,sockname)).

            if sockname is None:
                log.debug("Closing finished circuit %s.", circ_id)
                if not self.controller.is_alive():
                    log.error("Terminating because the controller is not alive.")
                    self.stats.print_progress()
                    self.check_finished()
                    break
                try:
                    circ = self.controller.get_circuit(circ_id)
                    if (circ):
                        log.debug("Circuit %s is still active, closing...", circ_id)
                        self.controller.close_circuit(circ_id)
                except (stem.InvalidArguments, stem.InvalidRequest) as err:
                    log.debug("Could not close circuit because: %s", err)
                except (ValueError, stem.ControllerError) as err:
                    log.debug("Could not get circuit because: %s", err)
                except Exception as err:
                    log.debug("Exception while getting/closing circuit: %s!", err)

                with self.check_finished_lock:
                    # Once the scan is over, e.g. because wait() gave up on
                    # this process, it is not counted.
                    if not self.already_finished:
                        self.stats.finished_streams += 1
                self.stats.print_progress()
                self.check_finished()
            else:
                log.debug("Read from queue: %s, %s", circ_id, str(sockname))
                port = int(sockname[1])
                self.attacher.prepare(port, circuit_id=circ_id)
                self.check_finished()

    def check_finished(self):
        """
        Check if the scan is finished and if it is, signal completion.
        """

        # This is called from both the queue reader thread and the
        # main thread, but (if it detects completion) does things that
        # must only happen once.
        with self.check_finished_lock:
            if self.already_finished:
                return

            # Did all circuits either build or fail?
            circs_done = ((self.stats.failed_circuits +
                           self.stats.successful_circuits) >=
                          self.stats.total_circuits)

            # Did the module finish for every built circuit?
            streams_done = (self.stats.finished_streams >=
                            self.stats.successful_circuits)

            log.debug("failedCircs=%d, builtCircs=%d, totalCircs=%d, "
                      "finishedStreams=%d",
                      self.stats.failed_circuits,
                      self.stats.successful_circuits,
                      self.stats.total_circuits,
                      self.stats.finished_streams)

            if circs_done and streams_done:
                self.already_finished = True
                self.finished_event.set()

            if not self.controller.is_alive():
                log.error("Terminating threads because controller isn't alive.")
                self.already_finished = True
                self.finished_event.set()

    def _stop_waiting(self):
        """
        End the module's scan: count nothing from now on, and count what is
        still pending as failed or finished, as all modules of a run share
        the statistics.  Return the numbers of circuits and module processes.
        """
        with self.check_finished_lock:
            self.already_finished = True
            self.finished_event.set()
            circuits = max(0, self.stats.total_circuits -
                           self.stats.failed_circuits -
                           self.stats.successful_circuits)
            self.stats.failed_circuits += circuits
            modules = max(0, self.stats.successful_circuits -
                          self.stats.finished_streams)
            self.stats.finished_streams += modules
        return circuits, modules

    def wait(self):
        """
        Wait for the scan to finish.
        """
        # Only the time since all circuits were requested counts.
        self.last_message = time.monotonic()
        # Nobody notifies us if the controller dies, so check that regularly.
        while not self.finished_event.wait(timeout=1):
            # Without the thread reading from the queue, no stream is
            # attached and no module process is counted.  But the thread
            # also ends once the controller is not alive, which is not a
            # failure of the thread, so look at the thread first: if it was
            # gone while the controller was still alive, it failed.
            queue_thread_gone = not self.queue_thread.is_alive()
            if not self.controller.is_alive():
                self.check_finished()
                break
            if queue_thread_gone:
                self.failed = True
                log.error("Thread reading from IPC queue is gone.  No longer "
                          "waiting for %d circuit(s) and %d module "
                          "process(es).", *self._stop_waiting())
                break
            # A module process which hangs or was killed never reports back.
            if time.monotonic() - self.last_message >= self.idle_timeout:
                log.warning("No message on the IPC queue for %d seconds.  No "
                            "longer waiting for %d circuit(s) and %d module "
                            "process(es).", self.idle_timeout,
                            *self._stop_waiting())
                break

    def shutdown(self, aborted=False):
        """
        Clean up resources and shut down.

        With aborted=True, make no request to Tor, and do not wait for the
        thread reading from the IPC queue.  run_module() passes it when an
        exception, e.g. KeyboardInterrupt, ends the run.  The SIGINT of
        Ctrl-C reaches Tor as well, and a request to a Tor which is going
        away while one of our event callbacks waits for a reply never
        returns.  The thread reading from the queue can be inside a request
        to Tor as well, and a module process which does not end in time
        and is terminated while it writes to the queue keeps the stop
        message from getting through.
        """
        # From now on, count nothing and start no module process.
        with self.check_finished_lock:
            self.already_finished = True
        # Remove the event listener first, so that fewer late events are
        # handled while the module processes are terminated.
        try:
            # This blocks forever if the controller died while one of our
            # event callbacks was waiting for a reply.
            if not aborted and self.controller.is_alive():
                self.controller.remove_event_listener(self.new_event)
        except Exception:
            pass

        # The reason-map manager is not a module process.
        manager_pid = getattr(getattr(self._reason_manager, "_process", None), "pid", None)
        procs = [p for p in multiprocessing.active_children() if p.pid != manager_pid]
        # After a normal end, every module process has reported back and is
        # only exiting, so let them end by themselves first: one which is
        # terminated before its feeder thread released the queue's write lock
        # leaves the lock taken, and the message which stops the thread
        # reading from the queue never gets through.
        deadline = time.monotonic() + 1
        for proc in procs:
            proc.join(timeout=max(0, deadline - time.monotonic()))
        procs = [proc for proc in procs if proc.is_alive()]
        terminated = []
        for proc in procs:
            log.debug(
                "Terminating remaining PID %d with name %s.",
                proc.pid, proc.name
            )
            fpr = self.pid_to_fingerprint.get(proc.pid)
            if fpr:
                terminated.append(fpr)
            proc.terminate()
        # Wait for them, so that they neither stay behind as zombies nor run
        # while teardown() is called, and kill those which survive SIGTERM:
        # multiprocessing waits for every child without a limit at exit.
        deadline = time.monotonic() + 5
        for proc in procs:
            proc.join(timeout=max(0, deadline - time.monotonic()))
        for proc in procs:
            if proc.is_alive():
                log.warning("Killing PID %d, which did not terminate.",
                            proc.pid)
                proc.kill()
                proc.join(timeout=1)

        if terminated:
            log.info("Terminated %d stalled relays", len(terminated))

        try:
            if hasattr(self.module, "teardown"):
                log.debug("Calling module's teardown() function.")
            call_module_teardown(
                self.module,
                stats=self.stats,
                # After an abort, make no request to Tor (see above); the
                # module can fall back to the cached consensus.
                controller=None if aborted else self.controller,
                terminated_relays=terminated,
                skipped_exits=getattr(self, "skipped_exits", None),
                selected_exits=getattr(self, "selected_exits", None),
                missing_descriptors=self.missing_descriptors,
            )
            log.info(self.stats)
        finally:
            if not aborted:
                # Signal queue reader to stop
                try:
                    self.queue.put(None)
                except Exception:
                    pass

                self.queue_thread.join(timeout=5)
                if self.queue_thread.is_alive():
                    log.warning("Thread reading from IPC queue did not "
                                "terminate.")
                    self.failed = True
            # Python joins the queue's feeder thread at exit.  If the reader
            # is stuck or gone, nobody reads what the feeder still has to
            # write, and a module process terminated while it held the queue's
            # write lock blocks the feeder for good, so never wait for it.
            self.queue.cancel_join_thread()

            if self._reason_manager is not None:
                try:
                    self._reason_manager.shutdown()
                except Exception:
                    pass
                self._reason_manager = None

    def _close_queue(self):
        """
        Close the multiprocessing queue to release resources.
        """
        try:
            self.queue.close()
        except Exception:
            pass
        try:
            self.queue.join_thread()
        except Exception:
            pass

    def new_circuit(self, circ_event):
        """
        Invoke a new probing module when a new circuit becomes ready.
        """

        # Count only our circuits, and each only once: Tor's own circuits have
        # another purpose or build flags, and if Tor keeps one of our circuits
        # after reporting it as failed, Tor gives the circuit another purpose.
        if (circ_event.purpose != CircPurpose.GENERAL or
                circ_event.build_flags):
            log.debug("Ignoring %s event of circuit %s with purpose %s and "
                      "build flags %s.", circ_event.status, circ_event.id,
                      circ_event.purpose,
                      ",".join(circ_event.build_flags or ["none"]))
            return

        # A circuit which we did not create for this module, e.g. one of an
        # earlier module which Tor reports after wait() gave up on it.
        if (circ_event.status in [CircStatus.BUILT] and
                circ_event.path[-1][0] not in self.exit_destinations):
            log.debug("Ignoring circuit %s which we did not create.",
                      circ_event.id)
            return

        with self.check_finished_lock:
            # Once the scan is over, e.g. because wait() gave up on this
            # circuit, neither count it nor start a module process for it.
            if self.already_finished:
                return
            self.stats.update_circs(circ_event)
        self.check_finished()

        if circ_event.status not in [CircStatus.BUILT]:
            return

        last_hop = circ_event.path[-1]
        exit_fpr = last_hop[0]
        first_hop = circ_event.path[0]
        first_hop_fpr = first_hop[0]
        log.info("Circuit %s built: first_hop=%s exit=%s" % 
                 (circ_event.id, first_hop_fpr, exit_fpr))
        log.debug("Circuit for exit relay \"%s\" is built.  "
                  "Now invoking probing module.", exit_fpr)

        run_cmd_over_tor = command.Command(self.queue,
                                           circ_event.id,
                                           self.socks_port)
        if not self.controller.is_alive():
            log.error("Error creating new circuit: controller not alive.")
            return
        exit_desc = get_relay_desc(self.controller, exit_fpr)
        if exit_desc is None:
            log.warning("Descriptor unavailable for %s; skipping circuit %s.",
                        exit_fpr, circ_event.id)
            self.missing_descriptors.add(exit_fpr)
            try:
                self.controller.close_circuit(circ_event.id)
            except (stem.InvalidArguments, stem.InvalidRequest) as err:
                log.debug("Could not close circuit because: %s", err)
            except Exception as err:
                log.error("Error while closing circuit: %s!", err, exc_info=True)
            # Add this circuit to finished_streams so check_finished()
            # doesn't block waiting for a sentinel that will never arrive.
            self.queue.put((circ_event.id, None))
            return

        proc = self.ctx.Process(target=module_call, args=(
            self.queue,
            self.module.probe,
            circ_event.id,
            self.socks_port,
            exit_desc,
            run_cmd_over_tor,
            self.exit_destinations[exit_fpr],
            self.target_host,
            self.target_port,
            circ_event.path[0][0],
            self.stream_reasons,
        ))
        proc.daemon = True
        with self.check_finished_lock:
            # Once the scan is over, start no module process.  shutdown()
            # marks it as over under this lock before it looks for the module
            # processes to terminate, so a module process started later would
            # be neither terminated nor waited for.
            if self.already_finished:
                log.debug("Not starting a module process for circuit %s, as "
                          "the scan is over.", circ_event.id)
                return
            # A process which is forked while another thread is writing a log
            # message inherits the locked log stream and blocks as soon as it
            # logs a message itself.
            handlers = list(logging.getLogger().handlers)
            for handler in handlers:
                handler.acquire()
            try:
                proc.start()
            except Exception as err:
                log.error("Could not start module process for exit relay "
                          "%s: %s", exit_fpr, err)
                self.failed = True
                # No process will report back for this circuit, so report it
                # ourselves, as for a circuit without descriptor.
                self.queue.put((circ_event.id, None))
            else:
                self.pid_to_fingerprint[proc.pid] = exit_fpr
            finally:
                for handler in handlers:
                    handler.release()

    def new_stream(self, stream_event):
        """
        Create a function which is later used to attach a stream to a circuit.

        The attaching cannot be done right now as we do not know the stream's
        desired circuit ID at this point.  So we set up all we can at this
        point and wait for the attaching to be done in queue_reader().
        """

        # The reason is stored under the stream id. The port only points at
        # the stream that currently owns it, and only while that stream is open.
        sid = str(stream_event.id)
        if stream_event.status in (StreamStatus.CLOSED, StreamStatus.FAILED):
            port = self._stream_ports.pop(sid, None)
            if self.stream_reasons is not None and stream_event.reason:
                self.stream_reasons[("s", sid)] = (str(stream_event.reason), time.time())
            if port is not None and self._port_stream.get(port) == sid:
                self._port_stream.pop(port, None)
            return

        if stream_event.status not in [StreamStatus.NEW,
                                       StreamStatus.NEWRESOLVE]:
            return

        port = util.get_source_port(str(stream_event))
        if not port:
            log.warning("Couldn't extract source port from stream "
                        "event: %s", str(stream_event))
            return

        if self.stream_reasons is not None:
            self.stream_reasons[("p", port)] = (sid, time.time())
        self._port_stream[port] = sid
        self._stream_ports[sid] = port
        log.debug("Adding attacher for new stream %s.", stream_event.id)
        self.attacher.prepare(port, stream_id=stream_event.id)
        self.check_finished()

    def new_event(self, event):
        """
        Dispatches new Tor controller events to the appropriate handlers.
        """

        if isinstance(event, stem.response.events.CircuitEvent):
            self.new_circuit(event)

        elif isinstance(event, stem.response.events.StreamEvent):
            self.new_stream(event)

        else:
            log.warning("Received unexpected event %s.", str(event))
