# The public GitLab record, as data

Made on 2026-12-02 (last checked 18:33 UTC) from anonymous, read-only
requests to gitlab.torproject.org: every issue and merge request of
tpo/network-health/exitmap (project 590: 74 issues, 66 merge requests) and
tpo/network-health/stem (project 2128: 12 issues, 11 merge requests), and the
694 notes of the 74 items that matter here. For each of the 74, the number of
user notes read equals GitLab's `user_notes_count`. Only public data is in
these files. #68, its notes and the quotes Q71 to Q73 were added from
requests made at 21:47 to 21:49 UTC; the excerpts added to Q01, Q19, Q20 and
Q32 at the same time were checked against the texts fetched then. After a
second check (texts fetched again on 2026-12-02 at 23:44 to 23:46 UTC), Q71
gives gk's whole answer, Q72 has the time of the description edit that
added its excerpts, and `xrefs.tsv` has #68's mention in !54.

Q72 is from !36's description as edited by 1aeo on 2026-03-05 at 03:53 UTC
(system notes 3361331 and 3361344; the second edit, at 04:47 UTC, changed
only the first sentence). None of its three excerpts was in the text of
2026-03-03, when !36 was opened.

How it was fetched:

- lists: `GET https://gitlab.torproject.org/api/v4/projects/590/issues?state=all&per_page=100`
  (and `/merge_requests`, and project 2128);
- notes: `GET https://gitlab.torproject.org/tpo/network-health/exitmap/-/issues/<N>/discussions.json?per_page=100`
  (and `/-/merge_requests/<N>/...`, and the same for stem). The notes API
  (`/api/v4/.../notes`) answers 401 to anonymous requests; without
  `per_page` some notes are missed;
- one issue or merge request with its description:
  `GET https://gitlab.torproject.org/api/v4/projects/590/issues/<N>` (and
  `/merge_requests/<N>`);
- events and pipelines: `GET /api/v4/projects/590/events`,
  `/api/v4/projects/590/pipelines?ref=main`;
- stem tags and PyPI: `git for-each-ref refs/tags` in a clone of stem;
  https://pypi.org/pypi/stem/json.

Issue web URLs now redirect to `/-/work_items/N`; the `/-/issues/N` and
`#note_N` links used here resolve.

| File | What |
| --- | --- |
| `quotes.json` | 73 exact quotes (46 by gk, 10 by juga, 13 by 1aeo, 4 by others), each with speaker, UTC time, item, link with `#note_N`, topic and context. 75 excerpts from notes were re-checked word for word against the fetched notes; 11 quotes come from issue or merge request descriptions. The excerpts hold only the speaker's own words; where a note first quotes someone else, `replying_to` gives that text and its speaker (Q33: gk's "Please do, thanks!" answers 1aeo's offer on stem#11; Q71: gk's answer to 1aeo's question on #68). The `context` labels are ours. |
| `timeline.tsv` | 191 events in UTC: filings, merges, closes, reopenings, review requests, the rebase of !62, CI results, stem tags, PyPI uploads and the quoted notes; each row has its source link. A quote cell gives the whole first excerpt of that quote, with line breaks joined by spaces. |
| `inventory.tsv`, `inventory.json` | 50 items with URL, title, author, state, UTC dates, merged_by, closed_by, merge commit, how it was merged, how an issue was closed, time open, note authors. The column `why_it_matters_our_reading` is our reading, not the maintainers'. |
| `xrefs.tsv` | 84 "mentioned in" links between the items, exitmap and stem both ways. |
| `counts_1aeo.json` | 1aeo's totals upstream: 25 exitmap merge requests (23 merged; !42 and !45 closed and re-filed as !47 and !46), 9 exitmap issues, 3 stem merge requests (all merged), 1 stem issue. |
| `matrix_public.tsv` | the 17 death moments on `d02f923`, `+ !62`, `+ !62 + !63`, `+ the stem fix`, read from the four published result files (`review/exitmap/gitlab/mr03-mr05-results/death_*.txt`). |

Every GitLab quote the bundle uses is in `data/gitlab/quotes.json` with its
link; a quote that is not there may be used only if it is taken exactly from
the public note or description itself, with its link. gk, juga, 1aeo and
the user are "they".

One exception: from #61 notes 3286043, 3330821 and 3330854, #64's
description and note 3361341, #21 note 3504112, !36's description, and
#68's description and note 3375354, quote only the excerpts in
`quotes.json` (there are none from #61 note 3286043 and the two #68 texts);
the rest of those texts holds paths, deployment details, production
numbers, IP addresses or domains of the user's services.
