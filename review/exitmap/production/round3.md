# exitmap measurements, round 3 (no new scans)

Thank you for round 2. This round only reads the logs you already have and
records two system settings; it starts no exitmap and no Tor. Same rules as
before: work in your measurement folder, change nothing of the deployment,
commit and push nothing.

## 0. The new scan_gaps.py

Fetch `review/exitmap/production/scan_gaps.py` from the branch
`claude/gallant-newton-bdte6o` of `1aeo/exitmap` on GitHub (commit
`ff91c20` or later), as before, and check that its SHA-256 is
`83ea7ac48c96acd04c1430450663412d85426dbe7b70ccfbabad643ce5ed6a8b`.
It has one new column, `silence while a probe ran`: the longest time after
the last circuit request in which no module process sent a message
although at least one was running.

## 1. The new column for every scan

Run it on every debug-level exitmap log of rounds 1 and 2 (the 16 of Task
1c, Task 3, Task 4 `r1-A`, the 6 of Task 5, and every `round2/*/exitmap.log`)
and include the whole table.

## 2. What ended the long silences of round 2

`scan_gaps.py --context 8` on `b2a-r1-A`, `b2a-r2-B`, `b2a-r4-B`,
`b2a-r5-A-retry`, `b2a-r6-B`, `b2b-r4-B`, `b3-r2-B`, `b3-r6-B` and
`b1-r2-B`; include the context blocks. For `b1-r2-B` also give, from its
`watcher.jsonl`, every event of the last 300 s before exitmap ended, so that
we can tell whether its lost probe was running during the silence.

## 3. Circuits reported twice, and scans that end too early

- Every event of circuit 37 in `round2/b1-r5-A/watcher.jsonl`, as raw lines.
- In every debug-level log of both rounds: the number of lines containing
  `Circuit failed because: MEASUREMENT_EXPIRED`.
- In every log of the regular cron runs since the deployment was updated to
  `ffdda25` (and in the Phase B and Phase C logs): every line containing
  `unresolved circuit failures` or `Wrote ` ... `circuit failures`, with the
  `failedCircs`/summary line of the same scan if there is one, so that we can
  see how often a scan ended with some of its circuits not yet built or
  failed. Say which exitmap commit each cron run used: GitHub's `main` moved
  from `ffdda25` to `e842f99` on 2026-11-29 (it adds mr19, which stops
  counting circuits which Tor builds on its own and second reports about
  ours). Only report what the deployment ran; do not update it.
- From `task4-r1-A/exitmap.log`, lines 106 and 111 in full (not cut at 300
  characters).

## 4. System settings

The output of `uname -r` and of
`sysctl net.ipv4.tcp_syn_retries net.ipv4.tcp_syn_linear_timeouts` on the
server.

## What to send back

One markdown report with the sections 0 to 4, lines cut to 300 characters
except where asked for in full, at most about 1,500 lines.
