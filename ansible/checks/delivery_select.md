# delivery_select.py: which shards a delivery runs

Nothing calls this program now: `release.yml` runs no shard, so it passes no `prepare-command`.
The program prints the two answers below, which the shard rules of the checks read:
`shards` (`true` when any shard must run) and `directories` (the globs it tests in place of the
`role-directories` input, one directory per line). The files it
asks `ci_select.py` about are those changed since a base commit, with the pull request rules
(`ci_select.select`, event `pull_request`), so a delivery and the gate read one rulebook.
On top of them, a change to `delivery_select.py` runs every
shard. The fresh-role skeleton is not a delivery shard (the delivery's globs never matched
it), so a change to it alone selects none.

- **A comment-only edit of a lint setting is not a change.** `.ansible-lint` and `.yamllint` are
  read by every shard, so `ci_select.py` runs every shard for any change to them. A delivery
  reads their text at the base and at the pushed commit, and drops the file from the changed
  list only when the two differ in full-line comments and blank lines alone. Any other
  difference, a file that appears or disappears, text git cannot read, a block scalar and a
  line with an odd number of quote marks or a backslash in a double-quoted string (where a `#` line
  could be content), a blank or comment line before a deeper-indented continuation line (a plain
  scalar, where a blank line is a newline in the value) and an edit of indentation all leave the
  file in the list, so every shard runs. Without this, a one-line comment edit queued about 80
  container jobs (3 Dec 2026, `.ansible-lint` in #1227), and every push after it queued 80
  more until a delivery finished green.
- **A failure selects every shard, never none.** Any error in the program (git, GitHub, the
  shard list, the rules, a bad argument) prints every role and pattern and exits 0. The release
  workflow's own `role-directories` input is the same two globs (`check_delivery.py` pins it to
  `roles/*` and `patterns/*`).
- **The release calls pin `run-shards-on-delivery` to `false`.** `check_delivery.py` holds that
  input at the boolean `false` for each of the release's calls. The daily scheduled run of `ansible.yml` still runs every shard and covers
  drift.
