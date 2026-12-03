"""
Test module for the fake Tor: a module process that dies while it holds the
write lock of exitmap's IPC queue (multiprocessing.Queue._wlock), as one
that is killed (SIGTERM, SIGKILL, OOM killer) while its queue feeder thread
writes a message.  The first probe that starts takes the lock and sends
SIGKILL to itself.  Every other probe opens one connection over Tor, which
exitmap has to attach (like sockmod), and appends the module name and its
exit relay to $FAKEMOD_OUT if the connection could be made.

teardown() appends a line to $FAKEMOD_OUT.teardown.
"""
import os
import signal
import socket

import torsocks

destinations = None


def first():
    try:
        os.close(os.open(os.environ["FAKEMOD_OUT"] + ".lockrole",
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        return True
    except FileExistsError:
        return False


def die_holding_lock():
    # torsocks.queue is exitmap's IPC queue while run_python_over_tor runs.
    torsocks.queue._wlock.acquire()
    os.kill(os.getpid(), signal.SIGKILL)


def connect(fpr):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(float(os.environ.get("SOCKMOD_TIMEOUT", "3")))
    try:
        sock.connect(("192.0.2.1", 80))
    finally:
        sock.close()
    with open(os.environ["FAKEMOD_OUT"], "a") as f:
        f.write("%s %s\n" % (__name__, fpr))


def probe(exit_desc, target_host, target_port, run_python_over_tor,
          run_cmd_over_tor, **kwargs):
    if first():
        run_python_over_tor(die_holding_lock)
        return
    run_python_over_tor(connect, exit_desc.fingerprint)


def teardown(**kwargs):
    with open(os.environ["FAKEMOD_OUT"] + ".teardown", "a") as f:
        f.write("%s\n" % __name__)
