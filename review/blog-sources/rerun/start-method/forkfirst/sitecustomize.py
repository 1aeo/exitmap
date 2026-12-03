# Make module processes forked, as on Linux with Python 3.13 and older,
# whatever the interpreter's default start method is (forkserver on Linux
# since 3.14, spawn on macOS since 3.8).  Later requests for a start method,
# such as the one in bin/exitmap of phase1-upstream, are ignored.  On macOS
# the Python documentation calls fork unsafe; see RERUN.md.
import multiprocessing
multiprocessing.set_start_method("fork", force=True)
multiprocessing.set_start_method = lambda method, force=False: None
