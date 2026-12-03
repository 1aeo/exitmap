# What we learned: exitmap, stem and Tor

Sources for a public blog post about the hangs, threads, locks and miscounts
found in exitmap and stem between 2026-11-26 and 2026-12-02. Compiled on
2026-12-02 (all times UTC). Read `README.md` first: it lists what is not
filed yet, what must stay out of the blog, and what to ask the user first.

## How to read this file

Every claim is one bullet with an ID (`L3.4`), a source and a status tag.
`SOURCES.md` lists the same IDs with their sources in one table.

Source notation:

- `RB:path`: a file in the folder `review/` of the GitHub branch
  `claude/gallant-newton-bdte6o` of github.com/1aeo/exitmap at commit
  `f79dfaf`. These files were published before the merges of 2026-12-02, so
  their status lines (for example "once those two are merged", about !62
  and !63) are out of date.
- `P1U:<commit>`: a commit on the branch `phase1-upstream` (`3536731`) of
  github.com/1aeo/exitmap. Read it with `git show <commit>`. Its messages are
  the best public account of MR A to MR E.
- `UP:<commit>`: a commit of upstream exitmap,
  https://gitlab.torproject.org/tpo/network-health/exitmap.
- `STEM:file:line`: stem as released on PyPI (1.8.2) unless another ref is
  named; https://gitlab.torproject.org/tpo/network-health/stem.
- `TOR:file:line`: Tor's source at tag `tor-0.4.9.15`,
  https://gitlab.torproject.org/tpo/core/tor.
- `#N` and `!N`: exitmap issue and merge request N on GitLab,
  `https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/N` and
  `.../-/merge_requests/N`. `stem#N`, `stem!N`: the same in stem. `tor#N`:
  tpo/core/tor. A `note_N` is the anchor `#note_N` on that page.
- `GL`: a GitLab item (`GL #61`, `GL stem!11`) or URL.
- `B:path`: a file in this bundle (`runs/`, `rerun/results/`, `data/`).

Status tags:

- **[public]**: the source is public now.
- **[bundle]**: the evidence is a run output in this bundle, made from public
  inputs (`RERUN.md` says how). It becomes public only when the bundle is.
- **[reported]**: from the session's notes; the raw output is not in this
  bundle. Re-run it (see `RERUN.md`) before you quote it as a measurement,
  or write "we measured" without the number's details.
- **[inference]**: reasoning from code, not run.
- **[our reading]**: our interpretation or summary of public material,
  not a statement of the maintainers or of the source. Present it as ours.
- **[rule]**: a rule of this bundle for the blog, not a finding.

A tag can be split ("public for the code; bundle for the runs"): then each
part of the claim has the status named for it. A note in a tag ("the drafts
are not", "the scripts ... are not published") says what it does not
cover. L11.7 is not used.

Emulator results are emulated: a fake Tor, not the Tor network. Say so in
the blog every time ("in the emulator", "emulated").

Words used: a *circuit* is a path through Tor; exitmap asks its own Tor for
one per exit relay. For each built circuit exitmap starts a *module process*
(a *probe*) that tests the exit. Probes report on a pipe, the *IPC queue*,
which one thread reads, the *queue reader*. *stem* is the Python library that
talks to Tor's control port (the *controller*). The *emulator* runs the real
exitmap against a fake Tor; its 17 *death moments* are scenarios in which
that fake Tor exits at a chosen point. The *idle limit* ends a scan after a
time without any message on the IPC queue; ending that way is a *give-up*.
*P* is the planned end state of the patch series (`P1U:ba99e59`'s tree);
*P+opt* is P with `--idle-timeout` (`P1U:bf9077f`).

---

## 0. The story in short

- **L0.1** gk's weekly DNS reports became spotty in autumn 2025 and stopped
  after 2025-10-27. gk opened #61 on 2025-11-10: "For some time now we don't
  get our weekly reports sent to the mailing list anymore." *Source:* GL
  #61 (description: "On 2025-10-27 we got a success mail but nothing
  afterwards." and "So, it's spotty."). [public]
- **L0.2** gk suspected Tor dying under a running scan, and wrote on
  2026-01-26: "I think what happens is Tor dying on us and the controller
  channel getting dysfunctional but `exitmap`/`stem` is not dealing with that
  scenario properly but just keeps hanging." *Source:* GL #61 note_3330817.
  [public]
- **L0.3** The hang is a deadlock inside stem: when Tor goes away, stem's
  reader thread waits for stem's event thread while it holds a lock, and
  before it tells waiting requests that the connection is gone. An exitmap
  callback that is talking to Tor at that moment never returns. *Source:*
  RB:review/stem/issue.md "Cause"; GL stem#11. [public]
- **L0.4** Four changes merged in 2026 touched these paths (!33 and !35 by
  juga, !36 and !53 by 1aeo). Three of them (!33, !35, !36) changed which
  emulated deaths hang; !53 moved the same hang to another line (L4.17).
  None could remove the cause of the hangs with a pending request, which is
  in stem (L0.3). Before !36, in most hangs (8 of the 11 on `3c23d89`) the
  main thread had already returned and only exitmap's queue reader, a
  non-daemon thread, kept the process alive; in `H_die_in_getinfo`,
  `H3_getinfo_prompt_iter` and `AT_evt_prompt_iter` the main thread itself
  waited for stem's msg lock in `extend_circuit()` (L4.1). Not every death
  moment can occur on the older trees (L4.2). Counted out of the moments
  that can occur, exitmap hung in 11 of 14 before !33 (`3c23d89`; 10 when
  `G_die_idle` ends: a race, see L4.1), 8 of 16 right after !33 (9 in some
  runs: a race, see L4.5), 10 of 16 after !35
  (`992621a`; the published 10 is "right before !36"), and 11 of 17 after
  !36 and on `main` until 2026-12-02. The published counts (8, 10, 11) are
  out of all 17 scenarios. *Source:* RB:review/stem/README.md "Questions the
  maintainers may ask"; B:runs/history/ (`fires.txt` for the moments that
  can occur); MATRIX.md, "Which moments can occur on which tree". [public
  for 8/10/11; bundle for the rest]
- **L0.5** Two small exitmap merge requests and one stem merge request end all
  17 emulated deaths together: !62 (check that Tor is alive while waiting,
  and stop making requests to a dead Tor) takes 11 hangs to 6; !63 (stop
  waiting for a stuck queue reader after 5 s) takes 6 to 1; stem!11 (the
  reader thread waits at most 1 s) takes the last one to 0. stem!11 alone
  takes 11 to 1. *Source:* RB:review/exitmap/gitlab/mr03-mr05-results/
  death_up.txt, death_mr03.txt, death_both.txt, death_both_stemfix.txt;
  GL stem!11 description; B:rerun/results/. [public]
- **L0.6** gk merged !61 to !66 and stem!11 on 2026-12-01 and 2026-12-02.
  stem!11 is not in a stem release yet, so `pip install stem` still gives a
  stem with the deadlock, and today's exitmap `main` with that stem still
  hangs in 1 of the 17 emulated deaths. *Source:* GitLab API (TIMELINE.md);
  https://pypi.org/pypi/stem/json; B:runs/today/. [public; bundle for the run]
- **L0.7** Along the way the work found counting bugs that end scans too early
  or never: a 2014 completion rule that drops one running probe per failed
  circuit, Tor's own circuits and Tor 0.4.9.14's second reports counted as
  exitmap's, and a socket announced n times for the n-th connection of a
  probe (#46). *Source:* sections 5 and 6. [public]
- **L0.8** Python 3.14 changed the default start method on Linux from fork to
  forkserver. Upstream exitmap then starts no probe of a module without
  destinations (the DNS modules among them), and the scan hangs. Its unit
  tests still pass on 3.14. *Source:* P1U:f6b8c67; section 7. [public; bundle
  for the runs]
- **L0.9** Five more merge requests (MR A to MR E) and mr17 are prepared on
  `phase1-upstream` and not filed. Four further stem deadlocks are drafted
  as issues and not filed. A sixth measurement round is running and has no
  published results. *Source:* RB:review/README.md; P1U:3536731; README.md
  of this bundle. [public]

---

## 1. The moving parts: processes, threads, locks

### 1.1 Processes

- **L1.1** exitmap starts its own Tor and owns it (`take_ownership=True`).
  *Source:* UP:d02f923 `src/exitmap.py:87`. [public]
- **L1.2** For every circuit Tor reports as built, exitmap starts one module
  process ("probe") with `multiprocessing.Process`, from stem's event thread,
  inside `new_circuit()`. *Source:* UP:d02f923 `src/eventhandler.py:428-429`
  (`proc.daemon = True`, `proc.start()`). [public]
- **L1.3** A probe connects through Tor's SOCKS port. Tor holds each new
  stream unattached (`__LeaveStreamsUnattached`) until exitmap attaches it to
  the probe's circuit with `ATTACHSTREAM`. *Source:* UP:d02f923
  `src/exitmap.py:81`; RB:review/exitmap/emulator/README.md "What the fake tor
  implements". [public]

### 1.2 Threads in exitmap's process

- **L1.4** Four threads matter (code of UP:d02f923):
  1. the main thread: `main()` -> `run_module()` -> `iter_exit_relays()`,
     which requests one circuit per exit and sleeps the build delay between
     two requests, then `wait()` and `shutdown()`;
  2. stem's reader thread ("Tor listener"), which reads the control socket;
  3. stem's event thread ("Event notifier"), which calls exitmap's listener
     `new_event()` -> `new_circuit()` / `new_stream()`;
  4. exitmap's queue reader (`EventHandler.queue_reader`), which reads the
     probes' messages.
  *Source:* UP:d02f923 `src/eventhandler.py`, `src/exitmap.py`;
  RB:review/stem/issue.md "Cause" (thread names). [public]
- **L1.5** stem's two threads are daemon threads. exitmap's queue reader was
  not a daemon thread until !63. *Source:* `STEM:control.py:929`, `:934`
  (`setDaemon(True)`); UP:d02f923 `src/eventhandler.py:226` (`daemon =
  False`); UP:477f2da5, same line (`daemon = True`). [public]

### 1.3 Who talks to Tor, and that nothing has a time limit

- **L1.6** Every stem request goes through `msg()`. It takes `_msg_lock`,
  sends, and waits for the reply in `self._reply_queue.get()` without a time
  limit. *Source:* `STEM:control.py:614` and `:663`. [public]
- **L1.7** Three exitmap threads send requests. The main thread sends
  `EXTENDCIRCUIT` (via stem's `new_circuit()`) and, at the end, `SETEVENTS`
  (via `remove_event_listener()`); `close()` then needs the socket's send
  lock (`STEM:socket.py:192`). stem's event thread, inside
  exitmap's callbacks, sends `GETINFO desc/id` in `new_circuit()` and
  `ATTACHSTREAM` in `new_stream()`. The queue reader sends `ATTACHSTREAM`,
  `CLOSECIRCUIT` and, since !33, `GETINFO circuit-status` (`get_circuit()`).
  *Source:* RB:review/exitmap/emulator/README.md "The 17 scenarios in which
  Tor goes away"; thread lines in
  RB:review/exitmap/gitlab/mr03-mr05-results/death_up.txt. [public]
- **L1.8** So a thread with a request "waits behind" another thread's request:
  it waits for the msg lock that stem holds until the earlier request has
  its reply. *Source:* RB:review/exitmap/emulator/README.md ("Waits behind
  it"). [public]

### 1.4 The IPC queue and the queue reader

- **L1.9** The IPC queue is a `multiprocessing.Queue` since !36 (2026-03-09);
  before, it was a `Manager().Queue()` proxy. Producers: every probe puts
  `[circ_id, sockname]` for each connection it opens (`torsocks.send_queue`)
  and `(circ_id, None)` when it ends (`module_call`). The main process puts
  `(circ_id, None)` for a circuit without descriptor (since !60) and the stop
  sentinel `None` in `shutdown()`, through its feeder thread. *Source:*
  UP:d02f923 `src/eventhandler.py`, `src/torsocks.py`; UP:626f237 (!36).
  [public]
- **L1.10** There is one consumer, the queue reader. It pairs each socket with
  Tor's STREAM event and attaches the stream, closes finished circuits and
  counts finished probes. Nothing else does these things: it is a single
  point of failure. *Source:* P1U:efcbd11 message ("Without the thread
  reading from the IPC queue, no stream of a module process can be attached
  to its circuit, as only that thread learns which circuit a connection
  belongs to, and no module process is counted when it reports back.").
  [public]

### 1.5 When is a scan done?

- **L1.11** `check_finished()` ends a module's scan when all circuits are
  built or failed (`failed + successful == total`) and
  `finished_streams >= successful - failed`, or when the controller is dead.
  It sets `finished_event`, and `wait()` waited for that event without a
  limit until !62. *Source:* UP:d02f923 `src/eventhandler.py:291-333`.
  [public]
- **L1.12** The rule `finished >= successful - failed` dates from 2014
  (UP:cd18ff2, "Improve control over subprocesses", 2014-07-25). All modules
  of one run share one `Statistics` object, so a count that is off carries
  over to the next module. *Source:* `git show cd18ff2` in a clone of
  upstream; P1U:dde2b17 message. [public]

### 1.6 One picture

There is no published diagram. This one is drawn from L1.4 to L1.10 and
from L2.1 to L2.3.

```
                          exitmap process
+----------------------------------------------------------------------+
|  main thread             stem event thread        stem reader thread |
|  iter_exit_relays():     calls exitmap's          reads the control  |
|    EXTENDCIRCUIT ...     listener:                socket. On EOF it  |
|  wait()                  new_circuit():           takes the send     |
|  shutdown():               GETINFO desc/id,       lock, closes, and  |
|    SETEVENTS               starts a probe         JOINS the event    |
|  close()                 new_stream():            thread, and only   |
|                            ATTACHSTREAM           then hands out     |
|                                                   SocketClosed       |
|  exitmap queue reader: reads probe messages from the IPC queue;      |
|    ATTACHSTREAM, GETINFO circuit-status, CLOSECIRCUIT; counts probes |
+---------------------------|------------------------------------------+
                            | one control connection:
                            | msg lock, send lock, reply queue,
                            | event-listener lock
                            v
                 Tor (owned by exitmap)   <-- SOCKS --  probes, one
                                                        process per
                                          IPC queue <-- built circuit
```

| Lock or queue in stem | Held by | Waited for by |
| --- | --- | --- |
| msg lock (`control.py:614`) | a thread inside `msg()`, until its reply arrives | every other request |
| send lock (`socket.py:192`, `:291`) | the reader thread while it closes the socket after Tor hung up | `close()`; a listener's send |
| event-listener lock (`control.py:4040`) | the event thread while a listener runs | `remove_event_listener()` (`control.py:3253`) |
| reply queue (`control.py:663`) | - | a thread inside `msg()`, until a reply or `SocketClosed` arrives |

*Source for the table:* stem 1.8.2 at the lines named; RB:review/stem/issue.md
"Cause". [public]

---

## 2. The stem deadlock (stem#11), and its fix (stem!11)

### 2.1 How it happens

- **L2.1** When Tor closes the control connection (it died, was restarted, or
  was sent `QUIT`), stem's reader thread gets `SocketClosed` in `_recv()`,
  takes the socket's send lock and calls `close()`
  (`STEM:socket.py:290-293`). `BaseSocket.close()` calls the controller's
  `_close()` under that lock, and `_close()` joins the reader and event
  threads without a limit (`STEM:control.py:860-862`). The reader puts
  `SocketClosed` on the reply queue only after that join
  (`STEM:control.py:958-964`). *Source:* RB:review/stem/issue.md "Cause";
  GL stem#11. [public]
- **L2.2** So an event listener that, at that moment, waits for the send lock,
  for a reply (`control.py:663`) or for another thread's msg lock never
  returns, and the join never returns either. From then on `close()`, `msg()`
  and `remove_event_listener()` block forever in every other thread,
  although `is_alive()` is already False. *Source:* GL stem#11 "Summary"
  and "Cause". [public]
- **L2.3** No listener of the application is needed: stem's own listener for
  SIGHUP takes the send lock too (`STEM:control.py:1071-1074`), so a queued
  `SIGNAL RELOAD` event is enough. *Source:* GL stem#11 "Cause". [public]
- **L2.4** In exitmap the whole chain looks like this: stem's event thread,
  inside exitmap's callback, waits for a reply that never comes
  (`control.py:663`) and holds the event-listener lock (`:4040`) and the msg
  lock (`:614`), which it took before it sent the request. stem's reader
  thread holds the send lock and waits in the join (`:862`). exitmap's queue
  reader waits for the msg lock. In the three `*_qr_hang_evt_blocked`
  moments it is the other way round: the queue reader's own request waits
  for its reply, and the event thread waits for the msg lock. The main
  thread waits in `wait()` (from !36 on, L4.1; no limit before !62), or for
  the msg lock in `extend_circuit()`, or for the listener lock in
  `remove_event_listener()` (`:3253`), or for the send lock in `close()`
  (`socket.py:192`). The probes keep running and report into a queue nobody
  reads. *Source:* thread lines in
  RB:review/exitmap/gitlab/mr03-mr05-results/death_up.txt (redact the first
  three lines if you copy that file: they hold a scratch path); for the main
  thread in `close()`, GL stem#11 "Cause" (`main stem/socket.py:192 close`).
  [public]

### 2.2 How old it is

- **L2.5** The join that causes it dates from 2012 (stem commit `fa2aeb91`).
  stem's `maint` (`0782931d`) hung with Python 3.10 to 3.13, and so did the
  tags 1.8.3, 1.8.2 and 1.8.1. *Source:* GL stem#11 "Summary". [public]

### 2.3 The link to exitmap#61 is plausible, not proven

- **L2.6** stem#11 says: "I think this is the hang of
  tpo/network-health/exitmap#61." gk's instrumented stem pointed to
  `close_circuit()` (note_3326414: "Indeed we get stuck there it seems:"),
  and after Tor died the next `close_circuit()` never returned although
  `is_alive()` was False (note_3330817). No thread dump from those
  production runs exists. *Source:* GL stem#11; GL #61 note_3326414,
  note_3330817; RB:review/stem/README.md "The bug" ("the log there fits, but
  there is no thread dump from those runs"). [public]

### 2.4 The fix

- **L2.7** stem!11 lets the reader thread wait for the event thread at most
  `EVENT_THREAD_JOIN_TIMEOUT = 1.0` seconds in `BaseController._close()`. An
  application's own `close()` still joins both threads as before. Two lines
  in `_event_loop()` make an event thread that a reconnect keeps forget the
  earlier close. *Source:* GL stem!11; `git -C stem grep -n
  EVENT_THREAD_JOIN_TIMEOUT 8d9a1241 -- stem/control.py` (lines 301, 867,
  877); RB:review/stem/README.md "The fix". [public]
- **L2.8** Size: `stem/control.py` 19 lines changed (+18, -1), of them five
  lines of code; a 48-line integration test. *Source:* `git -C stem diff
  --stat 0782931d 8d9a1241` (`stem/control.py | 19`, `base_controller.py |
  48`); RB:review/stem/README.md "The fix". [public]
- **L2.9** Why one second: no wait at all fixes the hang but breaks an
  immediate reconnect whenever a listener call is under way at the
  disconnect, in every run. 0.1 s (a constant stem already has) fixes it,
  but stem then announces "closed" before queued listener calls have run.
  One second behaves like current stem while one listener call takes less
  than about a second (0.9 s measured) and two queued calls less than about
  half a second each (0.45 s measured). With 60 queued calls of 5 ms,
  current stem and the fix announced "closed" after the last call in 5 of 5
  runs; with 0.1 s one call began after the notice in 5 of 5; with no wait
  20 or 21 calls did. *Source:* RB:review/stem/README.md "Why one second"
  and "Questions the maintainers may ask". [public]

### 2.5 What the fix costs

- **L2.10** It adds one deadlock that current stem does not have. It needs
  four things at once: a listener call still running 1 s after the
  disconnect, an application that reconnects at once, a Tor that accepts at
  once, and the listener using the controller after that.
  `reproduce_reconnect.py` hangs with a 1.2 s listener and works with 0.9 s.
  The cause is older: `reconnect()` and a listener that makes a request take
  the same two locks in opposite order. exitmap, sbws and onionprobe never
  reconnect. *Source:* RB:review/stem/README.md "The cost";
  RB:review/stem/reproduce_reconnect.py; B:rerun/results/
  stem-reconnect-*.txt. [public]
- **L2.11** It announces "connection closed" earlier when a listener call is
  long: with a 2 s listener after 1.0 s instead of 2.0 s. A reviewer's
  listener that worked 2 s and then wrote a file lost the file in 5 of 5 runs
  with the fix and kept it in 5 of 5 on current stem. *Source:*
  RB:review/stem/README.md "The cost". [public]

### 2.6 How it was tested

- **L2.12** 35 scripted scenarios, 994 runs per stem tree: all against a
  fake Tor on a socket pair, 29 also against a Tor on a ControlPort and 20
  of those also on a ControlSocket (Tor 0.4.9.11, Python 3.10 to 3.13). The
  13 scenarios of the bug blocked on `maint` (375 of 391 runs; two of the 13
  depend on a race) and returned in every run with the fix. The 13 that work
  on `maint` still do. The other 9 belong to the cases the fix does not
  cover and block on both. *Source:* GL stem!11 description ("Tested").
  [public]
- **L2.13** Killing a real Tor at a random moment, with a listener that asks
  Tor on every event and two or four threads sending in a loop: with the
  fix, 467 of 480 disconnects were clean; 13 were left in one of the
  uncovered cases (a `msg()` caller closes the socket before the reader
  does): 3 of 240 on a ControlPort, 10 of 240 on a ControlSocket. A
  reviewer's rerun on current stem deadlocked in 43 of 43 trials. *Source:*
  GL stem!11 ("Not covered") for the 13 of 480; for the 43 of 43 only,
  RB:review/stem/README.md "How it was checked" (the reviewer's rerun on
  current stem; its count with the fix is held: README.md of this bundle,
  "Rules for the blog"). [public]
- **L2.14** The new integration test fails after 10 s on unmodified `maint`
  and passes in 1 s with the fix. *Source:* GL stem!11 ("Test"). [public]
- **L2.15** Rerun on 2026-12-02 with stem 1.8.2 against `maint` `8d9a1241`:
  `reproduce_kill.py` (kills a real offline Tor while a listener waits for a
  reply): 1.8.2 "listener: still waiting for its reply", "close(): still
  blocked"; `8d9a1241` "listener: SocketClosed", "close(): returned".
  `reproduce_quit.py` (sends `QUIT`): 1.8.2 hangs, `8d9a1241` returns in 3 s.
  Scenario `5b`: 1.8.2 `RESULT BLOCKED`, `8d9a1241` `RESULT OK`. *Source:*
  B:rerun/results/stem-kill-*.txt, stem-quit-*.txt, notor-5b-*.txt,
  withtor-5b-*.txt; RERUN.md section 5. [bundle]

### 2.7 Merged, not released

- **L2.16** gk merged stem!11 into `maint` on 2026-12-02 at 12:10:29 UTC
  (merge commit `8d9a1241`, head `afb81f63`); stem#11 was closed by that
  merge (closed with commit `afb81f63`). *Source:* GitLab API
  `/api/v4/projects/2128/merge_requests/11` (merged_at, merge_commit_sha);
  B:data/gitlab/timeline.tsv, inventory.tsv (`closed_with`). [public]
- **L2.17** No release has it. The newest tag is 1.8.3 (2024-02-08); the
  newest version on PyPI is 1.8.2 (uploaded 2023-06-06); `maint` calls
  itself 1.8.3. stem!4 (merged 2026-03-11) is not released either. *Source:*
  https://pypi.org/pypi/stem/json; `git -C stem for-each-ref refs/tags`;
  `git -C stem show maint:stem/__init__.py`. [public]
- **L2.18** exitmap names stem without a version (`requirements.txt`,
  `pyproject.toml`), so a fresh install gets 1.8.2, without the fix.
  *Source:* UP:477f2da5 `requirements.txt`, `pyproject.toml`. [public]
- **L2.19** How the maintainers describe stem's maintenance, in their words:
  gk on stem!1 (2023-07-10): "We are essentially only backporting things and
  do point releases to keep things running." juga on stem!7 (2026-07-15):
  "So far, we're only maintaining bugfixes, so it could take some time to fix
  test for Python 3.14 while 3.13 is supported." gk on #67 (2026-03-10): "We
  can then do a new bugfix stem release which we wanted to do anyway sooner
  than later." *Source:* GL stem!1 note_2920748; GL stem!7 note_3435509;
  GL #67 note_3364687. Do not infer reasons for the missing release.
  [public]

### 2.8 What the fix does not cover (hold: drafts not filed)

- **L2.20** stem#11 lists, in its section "Known, and not covered by that
  fix", four related lock problems, each in one to three sentences (with
  stem line numbers for two of them), and offers to file them separately
  with reproducers. On 2026-12-02 at 11:42:21 UTC gk quoted
  that offer and replied: "Please do, thanks!" Four issue drafts exist; none
  is filed. *Source:* GL stem#11; GL stem#11 note_3506656. [public, except
  the drafts]
- **L2.21** HOLD. The four further stem problems: until they are filed,
  write only what stem#11 and stem!11 say about them; use no draft,
  reproducer, scenario or run of them, and ask the user before anything
  more. The blog may say that they exist, that stem#11 names them, and that
  they are being filed. The 13 of 480 in L2.13 is already public in
  stem!11's text. *Source:* README.md of this bundle, "Rules for the blog"
  and "Ask the user first". [rule]

---

## 3. The 17 emulated Tor deaths

### 3.1 The emulator: what it is, and what it is not

- **L3.1** `RB:review/exitmap/emulator/` holds a fake Tor (`faketor/tor`, a
  small Python program) and a driver (`run.py`) that runs the real
  `bin/exitmap` and stem against it, without Tor and without network. The
  fake Tor answers PROTOCOLINFO, AUTHENTICATE, SETEVENTS, GETCONF,
  EXTENDCIRCUIT, CLOSECIRCUIT, ATTACHSTREAM, QUIT and GETINFO
  version/circuit-status/desc/id. It sends a CIRC event 0.2 s after each
  EXTENDCIRCUIT, with purpose GENERAL and no build flags. *Source:*
  RB:review/exitmap/emulator/README.md "What the fake tor implements".
  [public]
- **L3.2** It is not Tor. It builds no circuit, passes no data, contacts no
  relay, and its timing is the scenario's. A result shows how exitmap and
  stem handle one sequence of replies and events, not that Tor produces it.
  *Source:* RB:review/exitmap/emulator/README.md. [public]
- **L3.3** Groups: 17 `@death` scenarios (the fake Tor exits at a chosen
  moment), 14 `@normal`, 10 `@bound`. A scenario counts as a HANG when
  exitmap still runs after 25, 40 or 60 s; `run.py` then prints every
  thread's stack. *Source:* RB:review/exitmap/emulator/README.md, run.py.
  [public]
- **L3.4** The 17 moments differ in two ways: which of the three requesting
  threads has a request without a reply when Tor exits, and what the main
  thread is doing at that moment. MATRIX.md has one row per moment.
  *Source:* RB:review/exitmap/emulator/README.md table "The 17 scenarios in
  which Tor goes away". [public]
- **L3.5** A newer copy of the emulator (`emulator-current/` in this bundle)
  adds 23 scenarios (among them a dying queue reader, a probe that ignores
  SIGTERM, a 551 refusal, late circuits, a last circuit built after 400 s,
  gk's own #61 steps) and a signal runner. It keeps the 17 death and the 14
  normal scenarios as they are. *Source:* B:emulator-current/README.md.
  [bundle]

### 3.2 The results in one table

Counts of hangs out of the moments that can occur on the tree: 17 from !36
on, 14 on `3c23d89` and 16 on `629df73` and `992621a` (L4.2). Stem 1.8.2
unless named, Python 3.13. One run per cell, except: `629df73` (three runs,
as named); `477f2da5` (four runs per stem, all alike); and `d02f923` with
the stem fix, which comes from the published emulator README ("Expected
results", row 2: at least five runs). MATRIX.md has every other cell with
times and exit statuses.

| exitmap tree | stem 1.8.2 | stem with the fix |
| --- | --- | --- |
| `3c23d89` (2025-06-16, before !33) | 11 of 14 (10 when `G_die_idle` ends: a race, L4.1) | - |
| `629df73` (!33, 2026-01-28) | 8 of 16 (two runs), 9 of 16 (one run): a race, L4.5 | - |
| `992621a` (!35, 2026-03-02) | 10 of 16 | - |
| `2eb2a1a` (!36, 2026-03-09) | 11 | - |
| `2227bd6` (!53, 2026-03-10) | 11 | - |
| `d02f923` (!60, 2026-08-05) | 11 | 1 (`G_die_idle`; published README, at least five runs) |
| `d02f923` + !62 | 6 | - |
| `d02f923` + !62 + !63 | 1 (`H_die_in_getinfo`) | 0 |
| `6e6e3e24` (+ !61, 2026-12-01) | 11 | 1 (`G_die_idle`) |
| `f817b30d` (+ !62 merged) | 6 | - |
| `477f2da5` (+ !62 to !66, today) | 1 (`H_die_in_getinfo`) | 0 |
| `3536731` (`phase1-upstream`) | 1 (`H_die_in_getinfo`) | 0 |

- **L3.6** Every count in this table, with times, exit statuses and the file
  behind it, is in MATRIX.md (columns 1 to 14, S1 to S8), except the cell
  `d02f923` with the stem fix. *Source:* MATRIX.md; for that cell
  RB:review/exitmap/emulator/README.md "Expected results", row 2 ("upstream
  main | fixed | 1 | 16 | G_die_idle", each row run at least five times).
  [public for the `d02f923` rows and the published summary counts; bundle
  for the others]

### 3.3 Why each fix ends which moments

- **L3.7** !62 (#70) ended 5 of the 11 hangs on `d02f923`. `G_die_idle`: no
  thread is inside stem; `wait()` now checks `is_alive()` once a second
  (exit after 4.5 s). `H2_die_in_getinfo_wait` and `AT_evt_prompt_wait`: the
  main thread is at the end; on a dead controller `shutdown()` now skips
  `remove_event_listener()` and `main()` skips `close()`.
  `H3_getinfo_prompt_iter` and `AT_evt_prompt_iter`: the main thread sleeps
  between circuits; `iter_exit_relays()` now checks `is_alive()` before the
  next request. *Source:* RB:review/exitmap/gitlab/mr03-mr05-results/
  death_up.txt and death_mr03.txt; P1U:f402c77 message; GL !62. [public]
- **L3.8** !62 also cut `F_die_creating` from 9.3 s to 2.3 s: `d02f923`
  requested every remaining circuit after Tor died and slept the build delay
  after each failure. gk had posted 46 minutes of "could not be created"
  lines from 2025-10-06 (#61 note_3286040). *Source:* death_up.txt,
  death_mr03.txt; P1U:f402c77 message; GL #61 note_3286040. [public]
- **L3.9** With !62 alone, 6 hang. In one (`H_die_in_getinfo`) the main
  thread is already inside a request. In the other five (`*_hang_*`), the
  main thread now waits forever in `shutdown()` for a queue reader stuck
  inside stem (`eventhandler.py:372`). *Source:* death_mr03.txt thread lines;
  B:rerun/results/f817.s182.death.txt. [public]
- **L3.10** !63 (#71) makes the queue reader a daemon thread; `shutdown()`
  joins it for at most 5 s, then logs "Thread reading from IPC queue did not
  terminate." and calls `cancel_join_thread()`. That ends the five `*_hang_*`
  moments after 7.3 to 7.5 s. The reader is left behind inside stem, not
  released. Its commit says it helps only together with !62: "without it,
  exitmap does not get as far as stopping the thread." *Source:*
  death_both.txt; P1U:d738df9 message; GL !63; B:rerun/results/
  477f.s182.death.txt. [public]
- **L3.11** With the stem fix as well, the same five end after 2.6 to 3.0 s
  because the reader is released. *Source:* death_both_stemfix.txt;
  B:rerun/results/477f.s8d9a.death.txt. [public]
- **L3.12** In the three `*_qr_hang_evt_blocked` moments, the fake Tor reports
  a circuit exitmap did not ask for, with build flag `NEED_CAPACITY`.
  Upstream asks for that circuit's descriptor, so its event thread waits
  behind the reader. With MR A (L5.4) exitmap ignores that circuit; on the
  series these moments end in 1.7 to 2.0 s even with stem 1.8.2. *Source:*
  RB:review/exitmap/emulator/README.md ("Waits behind it");
  B:runs/series/P.s182.main.r1.txt. [public; bundle]
- **L3.13** !61 alone does not make a Tor death exit with 1: on `6e6e3e24`
  the six moments that end still exit with 0, because `main()` returns 0.
  !62 adds `return 1` when the controller died. On `477f2da5` every Tor death
  that ends exits with 1. *Source:* B:rerun/results/6e6e.s182.death.txt,
  477f.s182.death.txt; P1U:f402c77 message ("return 1 from main() rather
  than running the remaining modules"). [bundle; public for the code]

### 3.4 The last hang: H_die_in_getinfo

- **L3.14** Tor exits 0.5 s after the first EXTENDCIRCUIT, while stem's event
  thread waits 1 s for the reply to `GETINFO desc/id`. The dump shows three
  threads waiting on each other: the main thread at `control.py:614 msg <-
  extend_circuit <- new_circuit <- iter_exit_relays`, waiting for the msg
  lock; stem's event thread at `control.py:663 msg <- get_info <-
  get_server_descriptor`, waiting for a reply that never comes; stem's
  reader thread at `control.py:862 _close <- socket.py:229 close <- _recv`,
  joining the event thread while it holds the send lock. *Source:*
  RB:review/exitmap/gitlab/mr03-mr05-results/death_both.txt;
  B:runs/today/main477f.pub.s182.death.txt. [public]
- **L3.15** No exitmap check can help here: the main thread is already
  inside stem, past any `is_alive()` check. Three things end it: stem!11
  (exit after 2.1 to 2.2 s on `477f2da5` with `8d9a1241`); path 2's design,
  in which stem's event thread sends no request (L9.3); or one SIGINT with
  MR D (exit 1 0.03 s after the signal, with `teardown()`, statistics and
  Tor's directory removed). *Source:* B:rerun/results/477f.s8d9a.death.txt
  (2.1 s) and the other three runs of MATRIX.md column 14;
  B:runs/path2/efree.s182.death.txt; B:runs/signals/SIG_H_INT.s182.*.txt.
  [bundle]

### 3.5 Neither fix alone is enough

- **L3.16** The stem fix alone, without !62 and !63, leaves `G_die_idle`:
  exitmap waits in its own `wait()`, and no thread is inside stem. The
  exitmap fixes alone leave `H_die_in_getinfo`. Together they end all 17.
  *Source:* RB:review/exitmap/emulator/README.md "Expected results" (row
  "upstream main | fixed | 1 | 16 | G_die_idle"); B:rerun/results/
  6e6e.s8d9a.death.txt; death_both_stemfix.txt. [public]

### 3.6 Today's upstream main

- **L3.17** Upstream `main` `477f2da5` (after the merges of 2026-12-02), with
  the published emulator, Python 3.13.18: with stem 1.8.2, 16 of 17 exit, all
  with status 1, and `H_die_in_getinfo` hangs with the same three-thread
  stacks. With stem `maint` `8d9a1241`, 17 of 17 exit with status 1. Four
  runs per stem on 2026-12-02 agree. *Source:*
  B:rerun/results/477f.s182.death.txt, 477f.s8d9a.death.txt;
  B:runs/today/main477f.pub.s182.death.txt, main477f.pub.s8d9a.death.txt,
  main477f.s182.death*.txt, main477f.s8d9a.death*.txt. [bundle]
- **L3.18** The same `main` still has the counting bug of L5.1 (`N_failed`:
  6 of 8 probes) and still waits forever for a probe that never reports
  (`B_stuck`, `B_killed` hang with the main thread in `wait()`). *Source:*
  B:runs/today/main477f.pub.s182.normal.txt, main477f.pub.s182.bound3.txt.
  [bundle]

---

## 4. Changes that moved the hangs (2014 to 2026)

The emulator runs below are one run each unless named. Write about the
mechanisms. This is not a scorecard of anyone's fix: several hangs had been
ending only by accident (L4.6).

### 4.1 2014 to 2025: no handling

- **L4.1** Until 2026 exitmap did not handle a dead Tor. Depending on the
  thread that hit it: the queue reader died of an uncaught `SocketClosed`
  from `close_circuit()` or `attach_stream()` (only `InvalidArguments`, or
  `OperationFailed`, was caught) and exitmap exited 0 with partial results;
  or the main thread counted every remaining circuit as failed, sleeping the
  build delay each time; or stem deadlocked and exitmap hung (#61). On
  `3c23d89`, the code of the #61 hangs, 11 of the 14 moments that can occur
  there hang (L4.2; `G_die_idle` not always, see below). Before !36,
  `run_module()` returned right after its last circuit request (there was
  no `wait()`), and Python then waited at exit for exitmap's queue reader, a
  non-daemon thread; stem's threads are daemon threads. So in 8 of the 11
  hangs on `3c23d89` the main thread had already returned (an empty `other:`
  line in the thread lines; with `run.py --keep`, `output.txt` shows it in
  `threading._shutdown`). In the other
  three (`H_die_in_getinfo`, `H3_getinfo_prompt_iter`,
  `AT_evt_prompt_iter`), as on `629df73` and `992621a`, the main thread
  itself waits for stem's msg lock in `extend_circuit()`; in both `629df73`
  runs no queue reader is left in these three, nor in `AT_evt_prompt_iter`
  on `992621a`. In `F_die_creating` and `G_die_idle` (`G_die_idle` also on
  `992621a`) no thread is inside stem: the queue readers wait (two in
  `G_die_idle`) on the Manager queue for messages that never come. On
  `3c23d89`, `G_die_idle` depends on timing: when the last circuit's probes
  report after Tor has exited, both queue readers (one per module) die of
  the uncaught `SocketClosed` from `close_circuit()`, and exitmap exits 0
  after 3.6 to 3.8 s. On 2026-12-03 that happened in 4 of 40 repeats (3 of
  20 two at a time, 1 of 20 one at a time); all three full `@death` runs
  in this bundle hung (MATRIX.md, "A second race"). In
  `H2_die_in_getinfo_wait` stem's threads deadlock, but it is the queue
  reader that keeps the process alive.
  *Source:* `git show 95698a1` (2014, the reader's `close_circuit()`); `git
  show 3c23d89:src/eventhandler.py` (lines 122-125 and 228-231, the two
  `except` clauses; line 202, `daemon = False`); `git show
  3c23d89:src/exitmap.py` (`run_module()` ends with `iter_exit_relays()`,
  line 452); stem 1.8.2 `control.py:929` and `:934` (`setDaemon(True)`);
  B:runs/history/hist.3c23d89.s182.death.txt, hist.629df73.s182.death.txt,
  hist.629df73.s182.death.r2.txt and hist.992621a.s182.death.txt (thread
  lines); B:runs/history/race.3c23d89.G_die_idle.*.txt (four batches of
  ten). [bundle; public for the code]
- **L4.2** On `3c23d89`, `CC_qr_prompt` and `AT_qr_prompt` "end" because the
  queue reader dies of an uncaught `stem.SocketClosed` ("Received empty
  socket content."): exit 0, with partial results. That traceback is the
  last one printed for `CC_qr_prompt` in both runs and for `AT_qr_prompt` in
  the earlier run. Three moments cannot occur on `3c23d89`: the fake Tor
  dies only when exitmap sends the request the scenario waits for.
  `GC_qr_prompt` and `GC_qr_hang_evt_blocked` wait for a `GETINFO
  circuit-status`, which the queue reader sends only from !33 on
  (`get_circuit()`), and `Q_die_at_end` waits for the SETEVENTS that ends
  a scan, which exitmap sends only from !36 on (`remove_event_listener()`
  in `shutdown()`). On `629df73` and `992621a` only `Q_die_at_end` cannot
  occur. In those cells the fake Tor's log ends with "control connection
  closed, exiting" and exitmap runs a normal scan; they are "n/a (no
  death)", not deaths that exitmap survived. *Source:*
  B:runs/history/hist.3c23d89.s182.death.txt;
  B:runs/history-earlier/sweep-3c23d89.txt; B:runs/history/fires.txt (the
  kept `faketor.log` of every moment on ten trees); RB:review/exitmap/
  emulator/faketor/tor and run.py (the triggers); `git grep -n get_circuit
  <commit> -- src/` (no match at `3c23d89`) and L4.13's command (no
  `remove_event_listener` at `ba34476`). [bundle; public for the code]

### 4.2 !33: check that Tor is alive (2026-01-28)

- **L4.3** !33 (juga, `629df73`, "Closes #61", merged by gk on 2026-01-28 at
  10:27 UTC) added `is_alive()` checks before requests, a `break` in the
  reader loop, `get_circuit()` before `close_circuit()`, and a 5 s timeout
  on `queue.get()`. *Source:* GL !33; `git show 629df73:src/eventhandler.py`
  (lines 228-240). [public]
- **L4.4** It ended the emulated form of gk's one-exit reproduction
  (`GK_steps` exits 0 on `629df73`, L4.15). It could not help a request that
  is already pending when Tor dies: 8 of the 16 moments that can occur there
  still hung (L4.2). In three, the main thread is inside stem's
  `new_circuit()`. In two, the queue reader waits behind a stuck listener.
  In three, the listener waits behind the queue reader's own pending
  request. *Source:* RB:review/stem/README.md ("8 right after !33");
  B:runs/gk-steps/gk.629df73.s182.txt;
  B:runs/history/hist.629df73.s182.death.r2.txt (thread lines);
  B:runs/history-earlier/sweep-629df73.txt. [public for the count; bundle]
- **L4.5** A race: `AT_evt_prompt_wait` sometimes hangs on `629df73` too. On
  2026-12-02, with the published emulator, it hung in 2 of 53 runs: in 1 of
  3 full `@death` runs (one is in `runs/history/fires.txt`) and in 1 of 40
  repeats with two scenarios at a time (two batches of 20: one hang, then
  none); in 10 repeats one at a time it never hung (nor in 10 on `992621a`).
  In this moment the fake Tor dies on the first `ATTACHSTREAM` and never
  answers it, so no probe can finish before Tor exits. In both hangs, a
  probe's report reached the queue reader after Tor had exited but before
  stem's reader thread had marked the connection closed. The reader's
  `is_alive()` check still returned True, and the reader then waited for the
  msg lock in `get_circuit()`, the request !33 added before
  `close_circuit()`; stem's event thread held that lock while it waited for
  the reply to its `ATTACHSTREAM`. A check before a request without a time
  limit leaves a window; so the published "8 right after !33" is 8 or 9 (of
  the 16 moments that can occur there) depending on timing. A second race,
  `G_die_idle` on `3c23d89`, runs the other way: there a late report ends
  a scan that otherwise hangs (L4.1). *Source:*
  B:runs/history/hist.629df73.s182.death.txt (thread lines),
  hist.629df73.s182.death.r2.txt, fires.txt,
  race.629df73.AT_evt_prompt_wait.x20.jobs2.txt,
  race.629df73.AT_evt_prompt_wait.x20.jobs2.r2.txt,
  race.629df73.AT_evt_prompt_wait.x10.txt,
  race.992621a.AT_evt_prompt_wait.x10.txt; RB:review/exitmap/emulator/
  run.py (`AT_evt_prompt_wait`: `hang("ATTACHSTREAM", 0)`) and faketor/tor
  (a SOCKS connection completes only after its `ATTACHSTREAM`); `git show
  629df73:src/eventhandler.py` (lines 245-253); MATRIX.md "The race".
  [bundle]
- **L4.6** `H2_die_in_getinfo_wait` and `G_die_idle` ended on `629df73` only
  because the queue reader crashed of the uncaught `queue.Empty` from the
  new timeout: exit 0. Before !36 the main thread did not wait for the scan
  (L4.1), so the reader was the last non-daemon thread (stem's threads are
  daemon threads), and Python could exit. *Source:*
  B:runs/history-earlier/sweep-629df73.txt (the reader's `_queue.Empty`
  traceback); B:runs/history/hist.629df73.s182.death.txt. [bundle]
- **L4.7** In their words: juga on !33: "The important part is the `break`
  inside `while True`, so that the process doesn't freeze." juga: "Ah, what
  i didn't figure out is why the exceptions you added in your patch weren't
  being printed, and now instead detecting the controller is not alive
  before works. Threading mysteries... ;)" gk: "Yeah, I was interested in
  solving those mysteries but realized that this would be harder than
  expected. :) Given that exitmap + stem is not the future as we move to arti
  I thought just checking for aliveness might be a sufficient crutch at this
  point..." *Source:* GL !33 note_3331355, note_3331368, note_3332573.
  [public]
- **L4.8** Our explanation of the "mystery" (ours, not theirs): no exception
  existed to print. The request never returned, because stem hands
  `SocketClosed` to waiting callers only after its reader thread has joined
  the event thread. *Source:* L2.1; GL stem#11. [public; our reading]

### 4.3 #64: a timeout that killed the reader

- **L4.9** !33's code was `circ_id, sockname = self.queue.get(timeout=5)`
  with only `except EOFError`. The first 5 s without a message (a build
  delay, a slow first circuit) raised `queue.Empty` and killed the reader.
  From then on no stream was attached and nothing was counted. *Source:*
  `git show 629df73:src/eventhandler.py` (lines 236-239). [public]
- **L4.10** gk reported it on 2026-02-02 (#64): "However, while that does not
  affect a test for single relays it breaks network scans with:" juga
  answered: "i didn't have a well-founded reason, just to avoid that the get
  hangs forever if the thread that at adds data to the queue stops." juga's
  !35 removed the timeout; gk merged it on 2026-03-02 at 16:16 UTC.
  *Source:* GL #64 (description), note_3357679; GL !35. [public]
- **L4.11** A plain `multiprocessing.Queue` raises the same `_queue.Empty`.
  Reproduce: `python3 -c 'import multiprocessing as m;
  m.Queue().get(timeout=0.2)'`. *Source:* the command. [public]

### 4.4 !35 fixed #64, and two hangs came back

- **L4.12** !35 (`992621a`) fixed #64. It also brought back `G_die_idle` and
  `H2_die_in_getinfo_wait`, which `629df73` had ended only through the
  reader's crash: 10 of the 16 moments that can occur there. Of the `except
  (EOFError, queue.Empty)` it added, the `queue.Empty` part cannot trigger
  once the timeout is gone. juga wrote at the time: "I don't know if this
  code would still fail in other cases, but for #61 and this issue seems
  enough." *Source:* B:runs/history/hist.992621a.s182.death.txt;
  B:runs/history-earlier/sweep-992621a.txt; `git show
  992621a:src/eventhandler.py` (lines 237-238); GL #64 note_3357679.
  [bundle; public for the code and quote]

### 4.5 !36 (1aeo's): four waits without a limit

- **L4.13** !36 (1aeo, merged by gk on 2026-03-09 at 09:48 UTC) replaced the
  Manager queue and ended each scan in the main thread. It added four
  places that can block without a limit: `wait()` (`eventhandler.py:329` at
  `2eb2a1a`), the reader's join (`:354`), `remove_event_listener()` in
  `shutdown()` (`:358`) and `controller.close()` in `main()`
  (`exitmap.py:327`). None of the four exists at `ba34476`, the last merge
  before !36. *Source:* `git grep` in a clone of upstream, with `ba34476`
  (no match) and `2eb2a1a` (four matches: `eventhandler.py` 329, 354, 358;
  `exitmap.py` 327) as `<commit>`; command:
  ```
  git grep -n -e 'finished_event.wait()' -e 'queue_thread.join()' -e 'remove_event_listener' -e 'controller.close()' <commit> -- src/
  ```
  [public]
- **L4.14** Two of them block when Tor dies while a callback uses the
  controller. `AT_evt_prompt_wait`, which ended after !33 in our earlier run,
  hangs again from `2eb2a1a` on, in `remove_event_listener()`. From
  `2eb2a1a` on, all 17 moments can occur: `Q_die_at_end` is triggered by the
  SETEVENTS that `remove_event_listener()` sends. *Source:*
  B:runs/history/hist.2eb2a1a.s182.death.txt; B:runs/history-earlier/
  sweep-2eb2a1a.txt; B:runs/history/fires.txt. [bundle]
- **L4.15** gk's own #61 steps, emulated (one exit, gk's 5 s sleep before
  `attach_stream()`, Tor killed during that sleep; scenario `GK_steps` with
  `--gk-sleep`, stem 1.8.2, one run per tree on 2026-12-02, except P): HANG
  on `3c23d89` (the queue reader stuck in `close_circuit()`, the spot of
  gk's log); exit 0 after 2.8 s on `629df73` (!33), `992621a` (!35) and
  `ba34476` (the last merge before !36); HANG in `remove_event_listener()`
  on `2eb2a1a` (!36), `2227bd6` (!53), `d02f923` and `6e6e3e24`; exit 1
  after 2.7 to 2.8 s on `f817b30d` (!62), `477f2da5`, `3536731` and P
  (`ba99e59`; two runs per stem on 2026-12-01). 1aeo said so publicly on
  !62 on 2026-12-02: "In an emulation of your steps from #61 (stuck DNS
  scans), exitmap exits after !33 (dead-controller check) and !35 (removed
  queue timeout), but hangs again from my !36 (queue and shutdown) on, in
  `remove_event_listener()`." *Source:* GL !62 note_3506551; gk's steps: GL
  #61 note_3330854; B:runs/gk-steps/ (scenario `GK_steps`,
  emulator-current `--gk-sleep`). [public; bundle for the runs]
- **L4.16** gk on !36 before merging: "@1aeo: I've been testing your patch for
  a while now." and "Those read/peek of closed file `stem` errors are new.
  I'll merge your branch as-is, thought, for now as it solves a bunch of
  things." ("thought" is gk's spelling.) *Source:* GL !36 note_3363353.
  [public]

### 4.6 !53: the same hang, on another line

- **L4.17** !53 (`2227bd6`, merged 2026-03-10) moved `remove_event_listener()`
  to the start of `shutdown()`, "so event callbacks don't race with resource
  cleanup". For hangs it changed nothing: the same hang now sits at the
  first line of `shutdown()` (`eventhandler.py:335`), still 11 of 17.
  *Source:* GL !53; `git show 2227bd6` (message);
  B:runs/history/hist.2227bd6.s182.death.txt;
  P1U:ba99e59 message ("it only makes them fewer"). [bundle; public]

### 4.7 !60: probes that never report back

- **L4.18** !60 (juga, `c9e9676`, merged by gk on 2026-08-05) makes a module
  that raises, and a circuit without a descriptor, still report on the queue.
  Before merging gk wrote: "I applied the patch to prod and we'll see
  tomorrow or so whether we hit any snags..." Killed, blocked and unstartable
  probes still never report. *Source:* GL !60 note_3430611; `git show
  c9e9676`. [public]

### 4.8 `sys.exit()` in a thread stopped stem's events

- **L4.19** Before !36, `check_finished()` ended the scan with `sys.exit()`
  in whichever thread completed it. `SystemExit` in a thread that is not the
  main thread ends only that thread: `threading` ignores it there. When that
  thread was stem's event thread, stem stopped dispatching events for the
  rest of the run. In an emulated two-module scan on `629df73`, the first
  module completed after CIRC 15 BUILT; the fake Tor then sent CIRC 16 to 19
  BUILT, and exitmap handled none of them. !36 removed the `sys.exit()`
  calls (a real fix). Its merge request description (item 3, as edited on
  2026-03-05) gives the right reason ("only raises `SystemExit` in that
  thread"); its commit message says that `sys.exit()` "could terminate the
  process from a background thread". *Source:* Python docs,
  `threading.excepthook` ("If exc_type is SystemExit, the exception is
  silently ignored."); `git show 626f237` (message and diff); GL !36
  description (as edited on 2026-03-05), item 3; the scenario
  `N_two_modules` on `629df73` (`run.py --keep DIR --exitmap <629df73>
  N_two_modules`, then read `faketor.log` and `exitmap.log`). [public for
  the docs, the commit message and the description; reported for the
  emulated run]

### 4.9 `/tmp/pymp-*` directories

- **L4.20** From 2014 to !36, every completed module run left one
  `/tmp/pymp-*` directory: `check_finished()` sent SIGTERM to all of
  `multiprocessing.active_children()`, the Manager's server process
  included, and a Manager stopped that way cannot remove its directory. Our
  2026 statements that the Manager leaked a process on every scan and that
  `teardown()` never ran were false: `check_finished()` terminated the
  Manager's process (no shutdown, so its directory stayed, but no process
  did) and called `teardown()`. 1aeo's #64 note of 2026-12-02 says so
  (note_3506547: "terminated by `check_finished()`, not shut down", "in a
  normal run no process was left behind", "cleanup did run before !36").
  *Source:* GL #64 note_3506547; two normal runs of `3c23d89` left 3 new
  directories, the same runs of `2eb2a1a` none (count `/tmp/pymp-*` before
  and after `run.py ... N_fakemod N_two_modules`); `git grep` at `ba34476`,
  the last merge before !36 (`active_children()` at lines 307 and 324,
  `teardown()` at 314-316 of `src/eventhandler.py`); command:
  ```
  git grep -n -e teardown -e active_children ba34476 -- src/eventhandler.py
  ```
  [public for the correction; reported for the count]

### 4.10 Exit status 0 since 2022 (!16 -> #69 -> !61)

- **L4.21** !16 (merged 2022-09-27 at 09:13 UTC, a squash of petlix's !14 for
  #26) replaced `sys.exit(main())` with `main(); sys.exit(0)` and a `finally`
  block ending in `sys.exit(failed)`. From then on exitmap exited with 0 after
  every error, and the `sys.exit()` in `finally` swallowed exceptions and
  tracebacks. *Source:* `git diff b7e9ef3^1 b7e9ef3 -- bin/exitmap` in a
  clone of upstream. [public]
- **L4.22** juga had suggested that code in !14's review and added: "i'm not
  sure it actually exits safely, since the threads are not closed properly."
  *Source:* GL !14 note_2836110. [public]
- **L4.23** 1aeo reported it as #69 on 2026-11-28; !61 (+17/-4 in
  `bin/exitmap` and its test) was merged unchanged by gk on 2026-12-01 at
  16:41:45 UTC (`6e6e3e24`). gk wrote: "FWIW: Thanks for the tests in this MR
  and the other ones, much appreciated!" *Source:* GL #69, !61,
  !61 note_3506164; `git diff --shortstat d02f923 6e6e3e24`. [public]
- **L4.24** That !16 caused #69 is our reading of the diff in L4.21; no
  published text of ours says it yet. *Source:* L4.21. [our reading]
- **L4.25** On the Tor network, when Tor did not finish bootstrapping within
  300 s (4 of 44 runs in round 5), the runs without !61's change exited 0 and
  the one with it exited 1; rounds 2 and 4 had three more such failures, all
  with exit 1. *Source:* RB:review/exitmap/production/README.md, round 5
  item 6. [public]

### 4.11 The moment that matches gk's production log

- **L4.26** gk's log of 2026-01-26 shows Tor dying while circuits were still
  being requested and a callback's `ATTACHSTREAM` pending. The matching
  moment is `AT_evt_prompt_iter`. It hangs on every upstream tree from
  `3c23d89` to `6e6e3e24` and ends with !62. *Source:* GL #61 note_3330817;
  MATRIX.md row `AT_evt_prompt_iter`; GL !62 note_3506551 ("the moment that
  matches your log of 2026-01-26 ... hangs before and after !33"). [public;
  bundle]

---

## 5. Counting: when is a scan done?

### 5.1 The 2014 rule drops running probes (mr02, part of MR C)

- **L5.1** `finished >= successful - failed` stops waiting for up to one
  running probe per failed circuit, and `shutdown()` then terminates it. A
  built circuit does not fail afterwards, so the subtraction is wrong.
  *Source:* P1U:dde2b17 message. [public]
- **L5.2** Reproducer with one failed and one built circuit: "Scan finished
  after 0.0s with 0 of 1 modules done"; with the fix 2.0 s and 1 of 1.
  Emulated `N_failed` (10 exits, circuits 3 and 6 fail): upstream 6 probes,
  with the fix 8. *Source:* RB:review/exitmap/phase1-upstream-issue-drafts.md
  section 7; RB:review/exitmap/emulator/README.md table `@normal`;
  B:rerun/results/477f.s182.normal.txt, 3536.s182.normal.txt. [public;
  bundle]
- **L5.3** Tor network: without a build delay, 1 or 2 probes were lost in 6
  of 16 scans without the fix and in 0 of 16 with it (Fisher's exact test,
  p = 0.018). At upstream's default build delay, `main` lost a running probe
  in 6 of 10 round-5 scans; no scan with the fix ran at that delay. The fix
  needs the idle limit: without it, one silent probe hangs every scan.
  *Source:* RB:review/exitmap/production/README.md round 5 item 4;
  P1U:dde2b17 message. [public]

### 5.2 Tor's own circuits and second reports (mr19, MR A, not filed)

- **L5.4** `new_circuit()` counts every BUILT or FAILED CIRC event. That
  includes Tor's own circuits (one-hop directory tunnels, predicted circuits
  and conflux legs, which Tor can launch before exitmap sets
  `__DisablePredictedCircuits`) and, since Tor 0.4.9.14 (tor#41412), a second
  report about a circuit whose first hop did not answer in time. Each extra
  event adds one to `failed + successful`: the scan ends early or never.
  *Source:* P1U:82de85c message; RB:review/exitmap/mr19/README.md. [public]
- **L5.5** MR A ignores the events of circuits whose purpose is not GENERAL or
  that carry build flags. It relies on Tor reporting circuits created with
  `EXTENDCIRCUIT 0 <path>` as GENERAL without build flags
  (`TOR:src/feature/control/control_cmd.c:817`, `origin_circuit_init(
  intended_purpose, 0)`). A Tor that labelled them otherwise would make
  exitmap ignore all of its own circuits. *Source:* P1U:82de85c message (last
  paragraph); the Tor source line. [public]
- **L5.6** Tor network: the one run of upstream `main` with `rtt` over 100
  exits in round 1 never ended (16 failed + 87 built = 103 counted for 100
  circuits, and a `KeyError` for a conflux leg). Upstream `main` against
  `main` with mr19, alternated: 7 of 13 scans with a circuit neither built nor
  failed, against 0 of 13 (Fisher p = 0.005), with no measurable difference
  in duration (-8 s, p = 0.89). The deployment: at least 38 of 78 scans ended
  with 1 to 3 circuits unresolved before mr19, none of 48 after. *Source:*
  RB:review/exitmap/production/README.md round 1 item 2, round 5 item 3,
  and the superseding note; RB:review/exitmap/production/evidence.md
  (mr19). [public]
- **L5.7** The cost: a scan waits for its own last circuits instead of ending
  when the counts add up. In three alternated pairs of a fork scan task the
  runs with mr19 took 1410 to 1485 s against 1084 to 1301 s; earlier runs of
  the same task varied as much (1256 s without, 1121 s with). *Source:*
  RB:review/exitmap/production/README.md round 5 item 2. [public]
- **L5.8** Rerun on 2026-12-02: the reproducer `own_circuits.py` on
  `477f2da5` ends a scan while circuit 6 is still being built (case 1) and
  never ends another (case 2, `KeyError`); on `3536731` both are right. MR A's
  commit applies to `477f2da5` without conflict; 4 of its tests fail without
  its code. *Source:* B:rerun/results/own_477f.txt, own_3536.txt,
  mra-tests-*.txt; RB:review/exitmap/mr19/results/own_circuits.txt.
  [bundle]
- **L5.9** In 2021 gk wrote on #36: "Thus, full control over *all* circuits
  might be important for the current architecture..." In 2022 gk asked on
  !12, which set `__DisablePredictedCircuits` only after bootstrap: "I wonder
  why setting that option at runtime works and whether the `exitmap`
  behavior is still the same after doing that." That the behaviour changed
  (L5.4) is our finding from 2026, not their statement. *Source:* GL #36
  note_2749667; GL !12 note_2815609. [public; our reading]

### 5.3 A circuit Tor refuses is counted twice (accepted)

- **L5.10** When Tor creates a circuit and then rejects the EXTENDCIRCUIT
  (reply 551), `iter_exit_relays()` counts the error and `update_circs()`
  counts the CIRC FAILED that follows: 22 failures counted for 20 circuits in
  a test. A scan can then stop waiting one circuit early. No patch fixes it;
  the commits name it as a known limit. Emulated `X_reject551_slow8`: 8 of 9
  probed on P. *Source:* RB:review/exitmap/phase1-review-report.md, section
  "The outside review"; P1U:82de85c and P1U:dde2b17 messages;
  emulator-current scenario `X_reject551_slow8`;
  B:runs/series/P.s182.bound5.r1.txt (line 33: `X_reject551_slow8 ...
  probes=8`). [public; bundle for the emulated count]

### 5.4 Late reports after a give-up (mr18, folded into MR C)

- **L5.11** When `wait()` gives up, it counts pending circuits as failed and
  silent probes as finished. A report that arrives before `shutdown()`
  finishes was then counted again, and the next module ended too early.
  After Ctrl-Z for longer than the limit the window is wide. Emulated (limit
  5 s, two modules, exitmap stopped for 7 s, Python 3.11 to 3.13): without
  the guard `wait()` gave up in 17 of 28 runs and the second module ran 0 to
  3 of its 10 probes; with it, 10 of 10 in 28 of 28 runs. *Source:*
  RB:review/exitmap/mr18/README.md, results/ctrlz_*.txt; P1U:2aa3a22
  message. [public]

### 5.5 Failures reported before `new_circuit()` returns (mr12)

- **L5.12** A FAILED event that stem handles before `controller.new_circuit()`
  returns cannot be attributed to an exit. On a private Tor network the
  FAILED came 40 to 300 microseconds after the reply when the first hop
  refused at once. A proposed lock-free fix still lost 83 in 100,000 runs; a
  small lock lost none (fork-only commit `ffdda25`). *Source:*
  RB:review/exitmap/phase1-review-report.md finding 11 and "How this was
  checked"; `git show ffdda25` (branch `main` of 1aeo/exitmap). [public]

### 5.6 The n-th connection is announced n times (#46, mr17, not filed)

- **L5.13** `_Torsocket.__init__` wraps an entry of PySocks' class-level
  `_proxy_negotiators` dict, so each new socket wraps the previous wrapper,
  and the n-th connection of a probe is announced n times. exitmap then
  attaches stream `None`, and the next stream is never attached ("0x06: TTL
  expired" after Tor's SocksTimeout). It dates from the Python 3 port
  (`4d678bc`, 2020). The fix is three lines. *Source:*
  RB:review/exitmap/torsocks/README.md, mr-description.md; `git show
  2e4e15a` (branch `mr17/send-queue-once` on the review branch's history).
  [public]
- **L5.14** Tor network (`rtt`, 100 exits, 3 scans each, both sides on top
  of our other patches, none of which touches `torsocks.py`): all 10
  measurements in 42 of 270 probes without the fix, 263 of 272 with it;
  "Unknown stream None" 1149 times against 0. Private Tor network:
  connection 2 failed in 27
  of 27 probes upstream, 0 of 24 with the fix. *Source:*
  RB:review/exitmap/production/evidence.md (mr17);
  RB:review/exitmap/torsocks/results/privnet_tally.txt. [public]
- **L5.15** gk on #46 in 2023: "Thanks for the great analysis. I think you are
  correct in what is happening." and later: "My gut feeling is that your
  effort might be a bit wasted right now given that arti is looming on the
  horizon and switching over to that for exit scanning is what we want to do
  sooner than later." art, who opened #46: "I ended up rewriting exitmap using
  txtorcon focusing on the subset of features I needed". *Source:* GL #46
  note_2901015, note_2976536, note_2973022. [public]

---

## 6. Tor behaviour that matters

- **L6.1** CircuitBuildTimeout counts only from a circuit's first cell, once
  the connection to the first hop is open. Before that, a TCP connect that
  never completes fails after about 131 s with Linux defaults
  (`tcp_syn_retries` 6). A connection whose handshake stalls is closed about
  299 to 301 s after Tor last wrote to it (KeepalivePeriod), and each write
  restarts that time. With one stall Tor needs about 431 s to fail such a
  circuit or about 471 s to build it (estimated from Tor's code, not
  observed). *Source:* P1U:2aa3a22 message ("Why ten minutes");
  RB:review/exitmap/phase1-review-report.md superseding note. [public]
- **L6.2** Observed on the Tor network: circuits without a single hop failed
  with CHANNEL_CLOSED 134 s and 300.3 s after Tor created them; one first hop
  answered after 283 s, and its circuit was built 301 s after exitmap
  requested it. *Source:* RB:review/exitmap/production/evidence.md (mr16);
  RB:review/exitmap/production/README.md round 3 item 2 and round 4 item 5.
  [public]
- **L6.3** Predicted circuits and prebuilt conflux sets come from
  `circuit_predict_and_launch_new()`, which is skipped while
  `DisablePredictedCircuits` is set (`TOR:src/core/or/circuituse.c`, about
  line 1459). exitmap sets the option only after bootstrap, so Tor can launch
  them first. A conflux leg of an unlinked set that closes is relaunched by
  `unlinked_circuit_closed()` -> `conflux_launch_leg()` whatever the option
  says (`TOR:src/core/or/conflux_pool.c`, about lines 1495 and 1537).
  *Source:* the Tor source; UP:d02f923 `src/exitmap.py:309`;
  RB:review/exitmap/mr19/README.md. [public]
- **L6.4** Since Tor 0.4.9.14, a circuit whose first hop does not answer within
  CircuitBuildTimeout may be reported FAILED and then kept with purpose
  MEASURE_TIMEOUT: `circuit_build_times_mark_circ_as_measurement_only()`
  sends the FAILED event first, then changes the purpose
  (`TOR:src/core/or/circuitstats.c`, lines 775-790). About a minute later Tor
  reports it again (FAILED, usually MEASUREMENT_EXPIRED, or BUILT and then
  closed). A filter on purpose and flags therefore counts each circuit once.
  28 second reports in 21 of 50 debug-level scans of rounds 1 and 2.
  *Source:* the Tor source; RB:review/exitmap/mr19/README.md;
  RB:review/exitmap/production/README.md round 3 item 4; tor#41412. [public]
- **L6.5** gk wondered why Tor died more often than in the past, and filed
  the underlying Tor issue as tor#41204: "I wonder, though, why Tor is
  dying here way more often than it used to be in the past when running the
  DNS resolution check..." and
  "FWIW, I \"reproduced\" the underlying tor issue and filed
  https://gitlab.torproject.org/tpo/core/tor/-/issues/41204 accordingly."
  tor#41204 is not readable anonymously (404 on 2026-12-02), so do not
  describe its content. *Source:* GL #61 note_3330821 (quote only that
  sentence, as in data/gitlab/quotes.json Q08), note_3333810. [public]
- **L6.6** No published round reports a Tor death during a scan; round 5
  states it for its 136 debug-level scans. So in our measurements, !62, !63,
  stem!11 and MR D have not yet had a Tor death to act on. The death moments
  are known from gk's reports and from the emulator. *Source:*
  RB:review/exitmap/production/README.md round 5 item 7. [public]

---

## 7. Python behaviour that matters

### 7.1 Start methods: fork, forkserver, spawn

- **L7.1** Python's default start method on Linux was fork up to 3.13 and is
  forkserver since 3.14; on macOS it has been spawn since 3.8. The docs:
  "Changed in version 3.14: On POSIX platforms the default start method was
  changed from fork to forkserver to retain the performance but avoid common
  multithreaded process incompatibilities." and "Code that requires fork
  must explicitly specify that via get_context() or set_start_method()."
  *Source:* https://docs.python.org/3/library/multiprocessing.html#contexts-and-start-methods.
  [public]
- **L7.2** Without fork, Python pickles a process's arguments. A module
  without destinations (`dnsresolution`, `dnspoison`, `dnssec`, `rtt`) gets an
  instance of `UniversalSet`, a class defined inside
  `relayselector.get_exits()` (UP:d02f923 `src/relayselector.py:341`; from
  UP:a9f6091, 2016). It cannot be pickled, so `proc.start()` raises in stem's
  event thread, stem logs a warning, the circuit stays counted as built, and
  the scan never ends unless enough circuits fail. *Source:* P1U:f6b8c67
  message; `git show d02f923:src/relayselector.py`. [public]
- **L7.3** Emulated on upstream `477f2da5` with Python 3.14.6 and stem 1.8.2:
  10 of 14 normal scenarios hang with `probes=0`; each log has stem's "Event
  listener raised an uncaught exception (Can't pickle local object <class
  'relayselector.get_exits.<locals>.UniversalSet'>)". The 4 that end stop
  before any circuit is built. Earlier runs with the newer emulator (17
  normal scenarios): 13 of 17 hang on `d02f923` with 3.14.6, and on
  `6e6e3e24` with 3.15.0b4. *Source:* B:runs/today/
  main477f.pub.py314.normal.txt, py314_pickle_line.txt; B:runs/python314/.
  [bundle]
- **L7.4** Modules with destinations still start, but without what their
  `setup()` prepared and without exitmap's logging configuration. INFO and
  DEBUG lines of the probes are lost; WARNING and ERROR lines go to stderr
  unformatted. The DNS modules report their findings through such log lines.
  Emulated `X_setup_state_dest` without fork: `token=unset`, `handlers=0`;
  with fork requested: `token=set-by-setup`, `handlers=1`. *Source:*
  P1U:f6b8c67 message; B:runs/python314/ (the `X_setup_state*` lines).
  [public; bundle]
- **L7.5** MR B's fix requests fork in `bin/exitmap` where it is available,
  except on macOS, and warns elsewhere. CI gets Python 3.14. With it, P on
  Python 3.14.6 behaves as under fork. On macOS emulated on Linux (spawn, the
  request skipped) the series exits 1 with one "Could not start module
  process" error per process instead of hanging. *Source:* P1U:f6b8c67,
  P1U:dd0bbba; B:rerun/results/3536.py314.n2.txt, 3536.macemu.*.txt.
  [public; bundle]
- **L7.6** Side finding: the console script in `pyproject.toml` fails at
  import ("No module named 'src'"), so `bin/exitmap` is the only working
  entry point. *Source:* P1U:f6b8c67 message. [public]
- **L7.7** Upstream CI tests Python 3.10 to 3.13 only (`.gitlab-ci.yml` at
  UP:477f2da5). DocB wrote on stem!7 (2026-11-25): "Just FYI: openSUSE
  project plans to switch to python 3.15 as default interpreter in
  Tumbleweed (the rolling release) before xmas 2026". Python 3.15.0b4 also
  defaults to forkserver on Linux. *Source:* UP:477f2da5 `.gitlab-ci.yml`;
  GL stem!7 note_3502796. [public; the 3.15 beta default: reported]

### 7.2 Fork while logging (mr15, part of MR B)

- **L7.8** With fork, exitmap forks every probe from stem's event thread. If
  another thread is writing a log line at that moment, the child inherits the
  log stream's buffer lock in the locked state and blocks forever at its own
  first log line. It never reports back. The fix holds the logging handlers'
  locks during `proc.start()`; the logging module re-initialises them in the
  child. *Source:* P1U:e7516a0 message; RB:review/exitmap/repro/forklog.py,
  exitmap_forklog.py. [public]
- **L7.9** Standalone loop: 20 of 20 forked processes blocked on Python 3.10 to
  3.13. Emulated scans with 0.05 s between circuits: 16 of 240 never
  finished without the fix, 0 of 190 with it; with 0.5 s or more between
  circuits, none in about 20,000 forks. PYTHONUNBUFFERED=1 hides it on
  stderr. *Source:* RB:review/exitmap/phase1-review-report.md decision 1 and
  finding 5; RB:review/exitmap/phase1-upstream-issue-drafts.md section 5.
  [public; the scripts behind the emulated counts are not published]
- **L7.10** Not covered: writes that bypass logging handlers, such as the
  traceback Python prints when a thread dies. The bug, and so the patch,
  matter only with the fork start method; under forkserver or spawn nothing
  forks exitmap's process. *Source:* P1U:e7516a0 message (its first
  paragraph, "With the fork start method ...", and its last paragraph);
  RB:review/exitmap/production/README.md superseding note, item on finding
  5 ("only with the fork start method, the default on Linux up to Python
  3.13"). [public]

### 7.3 Threads and Python's exit

- **L7.11** At exit, `multiprocessing` terminates its daemonic children once
  more and then waits for each without a limit, so a probe that survives
  SIGTERM (it handles the signal, or it is stopped with SIGSTOP) keeps
  exitmap alive. Python also joins the queue's feeder thread at exit; that
  never finishes if the pipe is full or a terminated writer held the queue's
  write lock. MR D's `a43ee82` waits up to 5 s in all, then kills, and never
  lets Python wait for the feeder. *Source:* P1U:a43ee82 message. [public]
- **L7.12** Emulated: a probe that ignores SIGTERM kept exitmap waiting at
  exit until it was killed from outside; with `a43ee82`, exitmap exits 5 s
  after terminating it (`Y_term_ignored`: exit 0 after 12.4 s). In a test,
  a dead reader with four writers filling the pipe: still running 40 s after
  the start; with the change it exited right after `shutdown()`. *Source:*
  P1U:a43ee82
  message; B:rerun/results/3536.newemu.b5.txt (`Y_term_ignored`). [public;
  bundle]
- **L7.13** #71's third case (a module process terminated while its feeder
  held the queue's write lock, so the stop message never arrives) was
  reproduced after filing: 12 of 12 `shutdown()` calls hung on upstream's
  code; 6 of 6 returned after 5 s with !63. *Source:*
  RB:review/exitmap/phase1-review-report.md superseding note (item on #71).
  [public]

### 7.4 Green unit tests on 3.14 did not mean working scans

- **L7.14** `tox` on `477f2da5`: 34 tests passed on Python 3.13 and on 3.14;
  upstream CI passed on 3.10 to 3.13. Yet every emulated scan that builds a
  circuit hangs on 3.14 with that tree (L7.3). *Source:* B:rerun/results/
  tox-477f2da5-py313-py314.txt; GitLab pipeline 437040. [bundle; public]

---

## 8. Limits, signals and exit statuses

### 8.1 The idle limit: 300 s withdrawn, 600 s chosen

- **L8.1** mr16 first gave up after 300 s without a message. The reasons given
  for 300 s were wrong: the time exitmap gives Tor to start; CircuitBuildTimeout,
  which counts only from the first cell; and SocksTimeout, which bounds
  streams. *Source:* RB:review/exitmap/phase1-review-report.md superseding
  note. [public]
- **L8.2** The three longest waits on the Tor network whose logs were read
  (271.5, 270.8 and 260.9 s without a message) ended when Tor failed the
  scan's last circuit, 294, 304 and 297 s after the last circuit request.
  At the default build delay, the silence covered all but 0 to 4.6 s of that
  time (up to 270.3 of 274 s). The longest wait measured (round 5, a scan
  without a build delay) is 277.5 s. So 300 s races Tor.
  *Source:* superseding note; RB:review/exitmap/production/README.md round 5
  item 5. [public]
- **L8.3** Emulated: a last circuit built after 400 s was given up after
  302.5 s with a 300 s limit and probed with 600 s (exit 0 after about
  402 s). *Source:* superseding note; P1U:2aa3a22 message; B:runs/series/
  Popt.s182.real300.txt, P.s182.real.txt. [public; bundle]
- **L8.4** MR C uses 600 s: above Tor's one-stall worst case (about 471 s),
  and six times the longest silence measured while a probe ran (97 s,
  `rtt`, a connection waiting for Tor's two-minute SocksTimeout). Our own rule
  (a silence above about 200 s needs a larger limit) was met and at first not
  applied. *Source:* P1U:2aa3a22 message; RB:review/exitmap/production/
  README.md section 1 (the rule) and round 5 item 5. [public]
- **L8.5** The 300 s limit never gave up on the Tor network: 0 give-ups in 293
  scans over rounds 1 to 5. 12 of 136 debug-level scans waited more than
  200 s. While a probe ran, the longest silence was 46 s with the DNS modules
  (and 97 s with `rtt`). *Source:* RB:review/exitmap/production/README.md
  round 5 item 5 and round 3 item 1. [public]
- **L8.6** The price: a stuck scan ends 10 minutes after the last message, a
  healthy probe silent for more than 10 minutes (while no other probe sends
  anything) is cut off, and stopped time (Ctrl-Z) counts. *Source:*
  P1U:2aa3a22 message. [public]

### 8.2 What the idle limit is not: #64's timeout

- **L8.7** Both restart with every message. #64's was 5 s on `queue.get()` in
  the reader thread, ran during the whole scan including the build delay,
  and killed the reader with an uncaught exception. MR C's is 600 s, runs in
  the main thread only after the last circuit request, and ends the scan
  through the normal shutdown while the reader goes on reading without a
  limit. *Source:* P1U:2aa3a22 message ("Like the timeout which caused #64").
  [public]

### 8.3 `--idle-timeout` (MR E)

- **L8.8** MR E adds `--idle-timeout N` (or `idle_timeout = N` in the config
  file): whole numbers above 0, default 600. There is no value for "no
  limit": with MR C, a probe that never reports back would hang the scan
  again. *Source:* P1U:bf9077f message. [public]

### 8.4 Exit statuses

- **L8.9** After the series: 0 when every module's scan ran to its end, by
  completion or by a give-up (the probed exits have valid results); 1 when
  Tor could not start or died, an exception or Ctrl-C ended the run, a module
  could not be loaded, a module process could not be started, or the queue
  reader died or did not stop; 2 for an invalid option. "No exit selected"
  stays 0. *Source:* P1U:dd0bbba, P1U:efcbd11, P1U:2aa3a22, P1U:f402c77
  messages. [public]

### 8.5 Ctrl-C and SIGINT

- **L8.10** Ctrl-C sends SIGINT to the whole process group, Tor included, so
  Tor goes away just as `KeyboardInterrupt` ends the scan. If a callback is
  inside a request at that moment, stem has not yet marked Tor dead, so
  `shutdown()`'s `remove_event_listener()`, or `close()` in `main()`,
  deadlocks (stem#11). *Source:* P1U:ba99e59 message. [public]
- **L8.11** Emulated with a reply delayed by 3 s and SIGINT at 2 s: exitmap
  hung in `remove_event_listener()` in 3 of 3 runs before MR D. With
  `ba99e59` (no request to Tor and no wait for the reader after an
  exception) it exited with 1, 0.03 to 0.06 s after the signal in the four
  runs, after `teardown()` and its statistics. Three figures exist for such
  runs: "within a tenth of a second" (`ba99e59`'s message), "within 0.11 s"
  (the published superseding note) and 0.03 to 0.06 s (the run files); use
  the run files' figure. *Source:* P1U:ba99e59 message;
  RB:review/exitmap/phase1-review-report.md superseding note;
  B:runs/signals/SIG_INT_desc3.*.txt. [public; bundle]
- **L8.12** The code review found that the first version still waited 5 s for
  the reader after Ctrl-C: with ten probes running, 3 of 40 runs ended 5.08 s
  after the signal. After the fix, 0 of 50 (40 with stem 1.8.2, 10 with the
  fixed stem). A race that shows once in about ten runs: only a batch of 40
  found it. *Source:* P1U:ba99e59 message; B:runs/signals/sigint10/
  (summaries). The "before" tree is a build-stage commit that was never
  published; the "after" tree is `ba99e59`. [public; bundle]
- **L8.13** On upstream `main` a SIGINT does not end a scan stuck in stem's
  deadlock while the main thread is inside a request (emulated: still hung
  20 s later). Advice for unattended runs: `timeout -s INT -k 2m <limit>`,
  whose SIGKILL ends a run that SIGINT does not. *Source:*
  RB:review/exitmap/phase1-review-report.md superseding note (bullet on
  `timeout -s INT 8h`). [public]
- **L8.14** Rerun on 2026-12-02, with stem `maint` `8d9a1241` (the command in
  RERUN.md 3.7 passes `--stem stem`; the result files do not name the stem,
  the smoke run does): SIGINT to the group 2 s into a 5-exit scan exits with
  1 after 2.1 s on `477f2da5` and 2.0 s on `3536731`, with `teardown()` and
  Tor's data directory removed (no callback was inside a request at that
  moment). *Source:* B:rerun/results/sig-int-*.txt;
  B:runs/smoke/cur.sig.477f.txt. [bundle]

### 8.6 What stays open after the merges

- **L8.15** Until a stem release has stem!11, `H_die_in_getinfo` (L3.14)
  still hangs on today's `main` with the stem that `pip` installs.
  *Source:* L3.17; https://pypi.org/pypi/stem/json. [bundle; public]
- **L8.16** Tor dies on its own between !62's `is_alive()` check and
  `remove_event_listener()` or `controller.close()` while a callback is in a
  request. Inferred, not emulated. stem!11 removes the listener case, not an
  application's `close()`. *Source:* P1U:ba99e59 message (last paragraph);
  GL #64 note_3506547 ("address most of that"). [inference]
- **L8.17** A Tor that stops answering but keeps the connection open blocks
  any stem request with `is_alive()` True; nothing handles it. A SIGINT ends
  it with MR D (emulated: exit 1 within 0.06 s in 16 of 16 variant runs).
  *Source:* P1U:ba99e59 message; B:runs/signals/T8_*.txt. [public; bundle]
- **L8.18** The lesson: an `is_alive()` check before a request without a time
  limit cannot close the window (L4.5). Only bounding the wait (stem!11) or
  sending no request from stem's event thread (path 2, L9.3) removes it.
  *Source:* L4.5, L8.16. [our reading]

---

## 9. Two designs: path 1 and path 2

- **L9.1** Path 1 is the series filed and planned: keep "check, then request"
  and add small fixes. Merged: !61, !62, !63 (and !64 to !66). Planned, not
  filed: MR A (count only exitmap's own circuits), MR B (start probes
  reliably), MR C (wait for every probe, but not forever: 600 s), MR D (never
  hang at the end), MR E (`--idle-timeout`); stem!11 in stem. *Source:*
  RB:review/README.md; P1U:3536731 (`git log --reverse 6e6e3e24..3536731`).
  [public]
- **L9.2** Five root causes behind every failure mode, as we summarised them:
  (a) stem's event thread is allowed to wait for Tor; (b) the scan counts
  events instead of its own circuits; (c) it waits for probes it cannot hear
  from without telling them apart; (d) its waits have no bounds, or bounds
  taken from the wrong Tor timers; (e) the probes rely on inheriting the
  parent by fork. *Source:* session design notes (not published). [reported;
  our reading]
- **L9.3** Path 2 (prototype only): stem's event thread sends no request to
  Tor; the queue reader fetches descriptors, starts probes and attaches
  streams (`mrE`); circuits are counted by ID (`mrC`, which would also close
  the 551 double count); fork plus a picklable `UniversalSet` (`mrF`). Its
  prototype (`cf8a081` + mrE) ended 17 of 17 death moments with the released
  stem 1.8.2, all with exit 1, none through a 5 s join. But 6 of its 55 unit
  tests failed, it was never reviewed and never ran on the network. *Source:*
  B:runs/path2/efree.s182.death.txt; session design notes. The prototype's
  code is not published. [bundle for the run; reported for the rest]
- **L9.4** Complexity, counted the same way on public commits
  (`check_finished_lock` blocks / `is_alive()` calls / `already_finished`):
  `6e6e3e24` 1/5/4; with !62 and !63 (`d738df9`) 1/11/4; P (`ba99e59`)
  6/14/9. *Source:* counted in a clone of 1aeo/exitmap with upstream
  fetched (re-run for this bundle; it prints `1 5 4 1 11 4 6 14 9`); command:
  ```
  for c in 6e6e3e24 d738df9 ba99e59; do git show $c:src/eventhandler.py | grep -c 'with self.check_finished_lock'; for w in 'is_alive()' already_finished; do git grep -h "$w" $c -- src/eventhandler.py src/exitmap.py | wc -l; done; done | tr '\n' ' '
  ```
  [public]
- **L9.5** Which path to take was the user's decision (1aeo, owner of the
  fork). Ask the user before you describe that decision or their reasons. No
  public note of gk's or juga's says whether they favour or oppose moving
  requests out of stem's event thread; do not write anything about their
  preference. *Source:* README.md of this bundle. [rule]

---

## 10. How it was tested

### 10.1 The emulator

- **L10.1** It showed in seconds which thread was stuck where, because `run.py`
  dumps every thread at a hang. It made many repeats cheap: 890 scenario
  runs for one verification of P on 2026-12-01. *Source:*
  RB:review/exitmap/emulator/README.md "How to read the output"; session
  verification notes. [public; reported for 890]
- **L10.2** It cannot show real Tor timing, Tor's own circuits and second
  reports, or how often a race strikes on a real network. The bug of MR A
  was found only on the real network. *Source:* RB:review/exitmap/emulator/
  README.md "What the fake tor implements"; RB:review/exitmap/mr19/README.md.
  [public]
- **L10.3** Scenario details matter. `N_nodesc` probes 6 or 7 exits upstream
  and 7 or 8 patched, depending on exitmap's shuffle. *Source:*
  RB:review/exitmap/emulator/README.md table `@normal`. [public]

### 10.2 Unit tests, mutations and adversarial reviews

- **L10.4** mr16's first tests passed on 16 of 23 altered versions of the
  change, one of which made `wait()` never return. Rewritten to patch the
  clock, they caught every alteration that applied except two. mr18: 26
  altered versions; 22 caught by the tests, the 3 without a lock caught by a
  trace script, 1 harmless. mr19: six mutants of the filter, each caught.
  *Source:* RB:review/exitmap/phase1-review-report.md finding 6 and "How
  this was checked"; RB:review/exitmap/mr18/results/mutate18.txt (line 1
  holds a scratch path; redact if copied); RB:review/exitmap/mr19/results/
  mutations.txt. [public]
- **L10.5** The review cut the 14 original patches from 1,653 added lines to
  479. Examples: mr09 from +237/-20 to +15/-2 (a validation subsystem
  replaced by `.upper()`); mr04 from +121/-2 to +32. *Source:*
  RB:review/exitmap/phase1-review-report.md "What the review changed".
  [public]
- **L10.6** An outside review raised six concerns; each was tested. A lock
  around mr16's give-up changed nothing (the counting threads did not take
  it). Testing those concerns turned up the 551 double count (L5.10).
  *Source:* RB:review/exitmap/phase1-review-report.md, section "The outside
  review". [public]
- **L10.7** Every commit of `phase1-upstream` passed the unit tests on Python
  3.10 to 3.13, 3.14.6 and 3.15.0b4; tests grew from 31 at the first commit
  to 71 at the tip. Three reviews of the plan's commits (code, texts, plan)
  gave 55 findings; all were applied before publishing. *Source:*
  RB:review/exitmap/phase1-review-report.md "How this was checked" (last
  bullet); session review notes. [public; reported for 55]

### 10.3 A private Tor network

- **L10.8** One machine, Tor 0.4.9.11, one directory authority and two relays,
  inside a network namespace with only loopback. Tor killed once the first
  circuit was built: upstream went on and exited 0 11.8 s later; with mr03
  (!62) exitmap exited 2.9 s after. Relays stopped and Tor killed 2 s after
  the last circuit request: upstream still hung 90.1 s later; mr03 exited
  after 1.0 s. *Source:* RB:review/exitmap/gitlab/mr03-mr05-results/
  pn_creating.txt, pn_waiting.txt, privnet_death.py;
  RB:review/exitmap/torsocks/scripts/privnet.py. [public]

### 10.4 The real Tor network

- **L10.9** Five measurement rounds ran from 2026-11-28 to 2026-12-01 on the
  fork's server from published briefs, with Tor 0.4.9.15, Python 3.13.5 and
  stem 1.8.2; A/B runs alternated; Fisher's exact test. Each scan had its
  own Tor and data directory. *Source:*
  RB:review/exitmap/production/README.md ("Rules for every run", round
  results); RB:review/exitmap/production/round2.md to round5.md (briefs;
  they describe the deployment: do not copy those details);
  RB:review/exitmap/production/evidence.md (intro). [public]
- **L10.10** They found a new upstream bug (L5.4), measured the silences at
  the end of scans (L8.2, L8.5), and confirmed mr02 and mr17 and !61's exit
  status. The fork's own runs include changes of its own, so they are
  context, not evidence for one patch. *Source:*
  RB:review/exitmap/production/README.md "Not for upstream";
  RB:review/exitmap/production/evidence.md. [public]
- **L10.11** Use only the published aggregates of these rounds. Round 6 is
  in progress and has no published results. Round 6 is left out unless its
  results are published in `review/exitmap/production/README.md` and the
  user agrees. *Source:* README.md of this bundle, "Rules for the blog".
  [rule]

---

## 11. Process lessons

- **L11.1** Small merge requests, one issue each. gk on !34 (2026-03-02): "I
  think filing an issue and then providing a branch with all the commits
  might be the smoothest way forward." 1aeo: "Going forward will open an
  issue for each merge request to have discussion there." On commits, gk on
  #68, asked how to structure a change: "Not much apart from the usual
  guideline of making it as easy as possible for the reviewer to avoid
  overlooking mistakes etc. ... If it's a large change then split it up in
  smaller commits ..." *Source:* GL !34 note_3357597, note_3361426; GL #68
  note_3366223. [public]
- **L11.2** gk merged !61 to !66 and stem!11 locally, with a merge commit of
  the branch and no squash ("merged manually" in the system notes; "Merge
  remote-tracking branch 'origin/merge-requests/N'" in git), so each commit
  landed as filed and its message is final. Some earlier merge requests
  (!12, !33, !34, !53, stem!5) were fast-forwarded instead. *Source:* system
  notes of !61 to !66; `git log --first-parent main` in a clone of upstream;
  B:data/gitlab/inventory.tsv (column `merge_kind`). [public]
- **L11.3** Time from opening to merge: !61 3 d 8 h 35 min; !62 3 d 20 h 50
  min; !63 3 d 21 h 0 min; !64 3 d 18 h 32 min; !65 3 d 18 h 38 min; !66 3 d
  18 h 49 min; stem!11 4 d 7 h 26 min. *Source:* GitLab API created_at and
  merged_at; B:data/gitlab/inventory.tsv. [public]
- **L11.4** gk has tried patches before merging them. On !36: "@1aeo: I've
  been testing your patch for a while now." (the note goes on with log
  lines of a run of 2 h 20 min). On !60: "I applied the patch to prod and
  we'll see tomorrow or so whether we hit any snags..." *Source:* GL !36
  note_3363353; GL !60 note_3430611. [public]
- **L11.5** Correct in public, with a new note, not by editing. 1aeo's #64
  note of 2026-12-02: "A correction to my comment above and to the
  description of my !36 (queue and shutdown): the `Manager().Queue()` did not
  cause this issue." stem#11 corrected 1aeo's earlier "No deadlock." on #67.
  *Source:* GL #64 note_3506547; GL #67 note_3364597; GL stem#11 section
  "Not caused by !4, but its safety note missed the event thread". [public]
- **L11.6** Other public statements of ours that turned out false or
  imprecise (our verdicts): !36's description as edited on 2026-03-05,
  "Root-cause fix for #64 — `Manager().Queue()` was the source of the
  `_queue.Empty` exception" (false: L4.11); in the same description,
  "leaking a process ... on every scan" and "cleanup (`controller.close()`,
  `teardown()`) is bypassed"; in 1aeo's #64 note of 2026-03-05, "... so
  cleanup actually runs" (false for the process and for `teardown()`:
  L4.20); 1aeo's #21 note of 2026-03-11, "I can't find a code path where
  `circuit_id=None` reaches `_attach()` through normal operation"
  (imprecise: a doubled announcement attaches stream `None` (L5.13), and the
  stale stream entry it leaves can give circuit `None` when the port is
  reused; no run shows the latter); the 300 s limit and its reasons (L8.1);
  "That is the failure of #64" in the published review. *Source:* GL !36
  description; GL #64 note_3361341, note_3506547; GL #21 note_3366142; L5.13
  (`git show 2e4e15a`); for circuit `None`, `Attacher.prepare()` at
  UP:d02f923 (a stored partial `_attach()` called with `stream_id` only)
  [inference]; RB:review/exitmap/phase1-review-report.md superseding note.
  [public; our reading for the verdicts]
- **L11.7** not used.
- **L11.8** Rules adopted after the corrections: call emulator numbers
  "emulated"; make no production claim without a log; quote the maintainers'
  words rather than our reading of them; correct with a new note. *Source:*
  session plan (not published). [reported]
- **L11.9** gk's notes on the licence of an agent-written patch, on stem!4:
  "@1aeo: I assume your Cursor Agent buddy and its master are happy with the
  `stem` code we have being licensed under LGPLv3 and are providing the patch
  in this MR under the same or a compatible license, right?" 1aeo: "Yes, all
  good. Thanks for confirming!" *Source:* GL stem!4 note_3365110,
  note_3366055. Whether and how the blog talks about tools is the user's
  choice. [public]

---

## 12. Status on 2026-12-02 and what is open

- **L12.1** Merged upstream: !61 (2026-12-01 16:41:45 UTC), !62 12:51:06, !63
  13:02:03, !64 13:23:49, !65 13:29:34, !66 13:40:30 (all 2026-12-02);
  upstream `main` is `477f2da5`; CI passed after each merge. stem!11 merged
  into `maint` 12:10:29 (`8d9a1241`), not released. *Source:* GitLab API;
  TIMELINE.md. [public]
- **L12.2** Prepared, not filed: MR A (`82de85c`), MR B (`f6b8c67`,
  `e7516a0`, `dd0bbba`), MR C (`2aa3a22`, `dde2b17`), MR D (`a43ee82`,
  `efcbd11`, `ba99e59`), MR E (`bf9077f`), mr12 (`3f8e4d6`), mr11
  (`3536731`), all on `phase1-upstream`; mr17 (`2e4e15a`). Present them as
  prepared, not merged. *Source:* P1U:3536731; RB:review/README.md.
  [public]
- **L12.3** Drafted, not filed: four stem issues (L2.20, L2.21). *Source:*
  GL stem#11 note_3506656 (gk's reply to the offer to file them). [public:
  the offer and gk's reply; the drafts are not]
- **L12.4** In progress, no published results: round 6 on the Tor network.
  *Source:* RB:review/exitmap/production/round6.md (the brief only; it
  describes the deployment: do not copy from it). [public]
- **L12.5** The published review texts on GitHub predate the merges of
  2026-12-02; their status lines are out of date. *Source:* RB:review/README.md
  ("gk merged !61 on 2026-12-01"). [public]
