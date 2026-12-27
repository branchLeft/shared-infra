# Comment narrative for `test_plan_output_size.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-22)

```text
The plan job of the gated apply reads one host's check-mode output and withholds all of it when it
is over 350,000 bytes (900,000 in all) or matches the secret scan. demo1's plan was once
1,029,385 bytes, far more than the files its roles ship, so two things are held here:

- a task of demo1's roles loops over nothing the host decides. A loop prints one line per item in
  every run, and a list made by a command on the host (the links under the scanned roots) has as
  many items as the host has links. A loop over a fixed list or a registered result of one is
  bounded by the role, and is not a finding. The one loop over a host list that remains is named in
  BOUNDED_HOST_LOOPS with the reason it is small.
- the refusal of the host scan (roles/demo1_build/tasks/_holder_scan.yml) names a bounded part of
  the unlisted paths. A host once held thousands, and a message naming every one was 486,151 bytes,
  printed twice, in front of the credential scan.
- the files the roles copy, with their diffs shown, add up to less than SHOWN_DIFF_BUDGET bytes in
  the worst single plan. Ansible skips the diff of a source over 104,448 bytes, and a task that sets
  `diff: false` shows none, so only the rest is counted, once per loop item. A copy that runs only
  on a host that already holds its files (PRESENCE_GUARDS) is skipped in the plan of a fresh host,
  so its bytes and a fresh host's other bytes never meet in one plan (see worst_plan_bytes).

See README.md, "test_plan_output_size.py".
```

## Block 2 (above `SHOWN_DIFF_BUDGET = 350_000`)

```text
The shown diff of the files demo1's and app1's roles copy, in bytes, for the worst single plan.
The plan's cap per host is 350,000, and this is not an estimate of a plan: Ansible shows a diff
only for a file that changes, and the plans measured on 27 Nov for hosts that were not changing
were 35,000 to 134,000 bytes in all. Two plans are held to the budget, and worst_plan_bytes
takes the larger:
- a fresh host's first plan shows every copied file as new, except the files a presence-guarded
  copy would write (PRESENCE_GUARDS): those copies are skipped there, because the directory they
  write into does not exist in check mode (export_bundler README "Check mode", proven by its
  `plan` scenario). Counted as if every other file were new.
- a bump of the guarded files on a host that already holds them, with OTHER_ROLES_IN_A_BUMP of
  the host's other roles changed in the same plan: the guarded files shown as new (an upper bound
  for a diff that shows hunks) and the largest other role's copies.
Two stress plans are held to the budget as well, though no delivery has produced them:
- a bump with STRESS_OTHER_ROLES of the host's other roles changed in the same plan;
- a rewrite of the guarded files, each shown at REWRITE_FACTOR times its size, since the old and
  the new text are both in the diff, with the largest other role's copies.
The guarded files are the vendored, built files of the bundler and nobody reads them in a plan,
so they show no diff: only their lines of size and sha256 are counted, as they print. When
they were diffed whole, the bump of the bundler to 664ef25f took them from 69,099 to 130,866
bytes, and a rewrite of them with one other role was 401,217 bytes on app1 and 389,868 on demo1,
and a bump with two other roles 310,011 on app1: all over the cap, so withheld from the approver.
Not modelled: a rewrite together with two other roles, and a rewrite of any non-guarded role's
files, which the plans count once.
```

## Block 3 (above `sized = [(size, where) for size, where, _guarded in shown_diff_source...`)

```text
Return (total, per-source sizes) of the copied files whose diff the plan would show.

Every file is counted as new and the presence guards are ignored: the most a plan could show if
nothing were skipped.
```

## Block 4 (above `sources = shown_diff_sources(root, names, guards)`)

```text
Return (held plans, stress plans, per-source sizes), each plan as (bytes, which plan).

Both kinds are held to the budget (the stress plans are the ones no delivery has produced):
- a fresh host's first plan: every copy shown as new, the guarded ones skipped;
- a bump of the guarded files, with OTHER_ROLES_IN_A_BUMP other roles changed as well;
- a bump with STRESS_OTHER_ROLES other roles changed (stress);
- a rewrite of the guarded files (REWRITE_FACTOR times their size) with one other role (stress).
Each plan carries the report lines of the vendored files shown by digest (digest_report_lines), as they print.
```

## Block 5 (above `role_dir = root / "ansible" / "roles" / role`)

```text
Return what is wrong with the role's report of its vendored files by size and sha256.

The role must have a debug task whose message holds a file's size and sha256, the line it makes
for each vendored file must not match the plan's secret scan (a file is named operatorToken.js,
and a `:` or `=` after it reads as an assignment), and one printed line must weigh no more than
DIGEST_LINE_BYTES.
```

## Block 6 (above `self.assertEqual("export_bundler", demo1_role_names()[-1])`)

```text
Order is asserted for demo1 only.

demo1.yml gives the reason: export_bundler is last of all, after the roles that place the
files its promotion runs. The guard and the budget's model read demo1 with the bundler last.
app1 lists the bundler 14th of 16 and nothing here shows it needs a place, so app1's order
is not asserted and this test does not claim one.
```
