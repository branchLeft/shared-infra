# host_roundtrip_pick.py: the narrative

A pair is two adjacent commits of the first-parent history (the older is the newer's first
parent). For one host the newest pairs are read in turn, and the first one that is worth running
and has not been proven already is chosen:

- a pair whose newer release changes nothing the host applies is passed over (`empty`);
- a pair the round trip would refuse before a container starts, because it changes a role the
  scenario skips, is passed over (`refused`), by the reach reader the round trip itself uses;
- a pair older than the scenario can apply (the host playbook is missing at a commit, a role the
  scenario skips is in neither playbook, or the commit is older than the scenario file) is
  passed over (`too old`);
- a pair an earlier night proved clean (or that changed nothing when it ran) is passed over
  (`tested`), for at most CANDIDATE_LIMIT pairs that would have run. If those are all proven, or
  none exists in SCAN_LIMIT pairs, the leg has no pair, says so, and proves nothing;
- a pair that left something behind is not proven. It is run again, ahead of the rest, on a night
  when last night's leg did not leave something behind; on the night after one that did, every
  such pair rests (`rest`) and the first pair not yet run is chosen. A red pair is therefore run
  every second night until it is fixed, and the other nights cover other releases.

An earlier night's pair is known from that night's own leg: a leg that returned clean, whose pair
changed nothing, or that found a leftover prints a workflow notice naming its pair and standing
(`host_roundtrip_summary.py --annotate`), which GitHub keeps on the job. This reads the notices of
the last HISTORY_RUNS completed scheduled runs, green or red, through the job's own read-only
token (public run data; no new permission, secret or action). A pair that later ran clean is
proven, whatever it did before. When the notices cannot be read the newest pair is chosen and the
record says so.

A dispatch that names a pair is run as named. Usage: host_roundtrip_pick.py --host H
[--older ID] [--newer ID] [--repo DIR] [--tip REV] [--record PATH] [--proof PATH]
Reads GITHUB_REPOSITORY, GITHUB_TOKEN; writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY when set.
