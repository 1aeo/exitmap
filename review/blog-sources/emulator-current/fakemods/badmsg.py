"""
Test module for the fake Tor: the first probe that starts puts an item on
exitmap's IPC queue whose socket name is not an (address, port) pair, which
the thread reading the queue cannot handle.  Every other probe opens one
connection over Tor, which exitmap has to attach (like sockmod), and appends
the module name and its exit relay to $FAKEMOD_OUT if the connection could be
made.

teardown() appends a line to $FAKEMOD_OUT.teardown.
"""
import os
import socket

import torsocks

destinations = None


def first():
    try:
        os.close(os.open(os.environ["FAKEMOD_OUT"] + ".badrole",
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        return True
    except FileExistsError:
        return False


def send_bad_item():
    # torsocks.queue is exitmap's IPC queue while run_python_over_tor runs.
    torsocks.queue.put([torsocks.circ_id, "not a socket name"])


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
        run_python_over_tor(send_bad_item)
        return
    run_python_over_tor(connect, exit_desc.fingerprint)


def teardown(**kwargs):
    with open(os.environ["FAKEMOD_OUT"] + ".teardown", "a") as f:
        f.write("%s\n" % __name__)
