# host_roundtrip_pick.py: the narrative

A pair is two adjacent commits of the first-parent history (the older is the newer's first
parent). For one host the newest pairs are read in turn, and the first one that is worth running
and has not been tested already is chosen:

- a pair whose newer release changes nothing the host applies is passed over (`empty`);
- a pair the round trip would refuse before a container starts, because it changes a role the
  scenario skips, is passed over (`refused`), by the reach reader the round trip itself uses (after
  a pre-filter that passes over, as `empty`, any pair that changes no path under `ansible/`);
- a pair older than the scenario can apply (the host playbook is missing at a commit, a role the
  scenario skips is in neither playbook, or the commit is older than the scenario file) is
  passed over (`too old`);
- a pair that landed before the oldest run read is passed over (`beyond`), because an earlier
  night may have tested it and the record of that is gone;
- a pair an earlier night gave a verdict on (clean, changed nothing, or left something behind) is
  tested and passed over for good (`tested`). A pair is two fixed commits, so running it again
  could only give the same answer; the night that finds a leftover goes red, and that is the
  finding. This counts against CANDIDATE_LIMIT pairs that would have run. If those are all tested,
  or none exists in SCAN_LIMIT pairs, the leg has no pair, says so, and proves nothing;
- a pair a leg picked and that gave no verdict (an infrastructure failure, a scenario or harness
  fault, not proven) is not tested. It is picked again, but after MAX_TRIES (two) tries in the
  records read it is passed over (`tried`), so it cannot block the host.

An earlier night's pair is known from that night's own leg. The pick step prints a notice naming
the pair it picked (`Round trip pair picked`), and a leg that returned clean, whose pair changed
nothing, or that found a leftover prints a notice naming its pair and standing
(`host_roundtrip_summary.py --annotate`). GitHub keeps both on the job. The leg reads the notices of
the last HISTORY_RUNS completed scheduled runs, green or red, through the job's own read-only token
(public run data; no new permission, secret or action). A pair is tested when any leg gave a
verdict on it; else the legs that picked it are its tries. When the notices cannot be read the
newest pair is chosen and the record says so.

Why the oldest run's tip is a horizon. A verdict is forgotten once its run is more than
HISTORY_RUNS runs old, and a quiet repository keeps the same newest pairs among the candidates for
longer than that, so a leftover pair would be picked again as if new. The leg therefore weighs only
pairs whose newer commit is after the tip the oldest run read ran on: no run before that one could
have picked them. The limit this sets is that on a quiet stretch the nights say `Nothing proven
tonight` rather than reach back to releases older than the nights read.

A leg that printed the pick notice and ended `cancelled` (a hang that reached timeout-minutes)
counts as one try; its verdict notices are never read. Only completed scheduled runs of this
workflow on main are read, checked again in the listing, and a truncated reply is `not read`.

Coverage: one pair is tested a night, so the leg also counts the pairs that change the host since
last night's run, and how many of them are not tested, and says so in its summary and in the tally.

The leg also records every leftover the runs it read named, with the run, for the job that counts
the legs to print.

A dispatch that names a pair is run as named. Usage: host_roundtrip_pick.py --host H
[--older ID] [--newer ID] [--repo DIR] [--tip REV] [--record PATH] [--proof PATH]
Reads GITHUB_REPOSITORY, GITHUB_TOKEN; writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY when set.
