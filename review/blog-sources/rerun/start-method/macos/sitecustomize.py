# Emulate macOS for a tree whose bin/exitmap requests fork except on darwin:
# spawn as the default, and the later request for fork is skipped, as there.
import multiprocessing
multiprocessing.set_start_method("spawn", force=True)
multiprocessing.set_start_method = lambda method, force=False: None
