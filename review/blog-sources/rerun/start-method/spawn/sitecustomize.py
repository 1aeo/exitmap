# Emulate the default start method of macOS (spawn, since Python 3.8) on Linux.
import multiprocessing
multiprocessing.set_start_method("spawn", force=True)
