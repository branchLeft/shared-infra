# Comment narrative for `test_plan_diff_scan.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-5)

```text
This module holds the scan's `credential-assignment` pattern as a constant and fails when a task
the playbooks reach copies a file with a matching line and does not set `diff: false`, or sets it
over a file that does not match. See README.md, "test_plan_diff_scan.py".
```

## Block 2 (source lines 34-41)

```text
Files whose text on a host still holds a line the scan matches, though the file in the checkout
no longer does. The diff of a copy is the old text against the new one, so the removed line is in
the plan: the host's text cannot be reworded from here, only hidden for the one apply that
replaces it. Each entry is the path in the checkout and the line the host holds. The test fails
when the line no longer matches or the checkout still has a match (the entry is not retired
text), and when a task shows the diff of an entry's file. Delete the entry, and the file from its
role's hidden list, once the apply that rewrites the text is live. Nothing is added here for a
line that can be reworded in the checkout.
```

## Block 3 (source lines 43-53)

```text
The scan's named allowances: a repository path and the one whole line the scan does not read in
that file. This is a copy of the `allowances` array of the ssh-check-hosts action in
github-workflows, which the code owners approve; a new entry is a reviewed change to both. A line
is let through only when its text, trimmed, is exactly the entry's and its file is the entry's.

There is none today. The one entry was the placeholder line of the deploy verifier when it was a
shell program (hetzner/provision/branchleft-verify-image); the verifier is now a Python program in
the deploy_verifier role, none of whose lines the scan matches (RealTreeCase holds that), so it
needs no entry. The action's own array still lists the retired shell path, which names no file
any more and passes nothing; it is dropped there in its own reviewed change. The mechanism is
kept, and its tests run against EXAMPLE_ALLOWANCE, which is never a real entry.
```

## Block 4 (source lines 90-93)

```text
grep splits its input on the newline alone, so this does too: str.splitlines also splits on
form feeds and other separators, which would move a match to another line. ``path`` is the
repository path of the file the text is from; a line named by SCAN_ALLOWANCES for it is not
a match.
```

## Block 5 (source lines 130-132)

```text
Only the filters a split loop needs are understood: intersect(name), difference(name),
selectattr('attr', 'in', name), rejectattr('attr', 'in', name) and list. Any other filter, or a
name that is not a list, leaves the text as it was, so the loop is unresolved and is a finding.
```

## Block 6 (source lines 182-185)

```text
The role makes the list while it runs (tasks/_classify.yml): the static CrowdSec files of its
vars, then every regular file directly in the acquisition directory of the stack directory,
found on the controller by a `find` with delegate_to: localhost. The stack directory is in the
checkout, so the same list is made here.
```

## Block 7 (source lines 313-319)

```text
A task that sets diff: false is still resolved and read, so a pass shows the walk reached
the file. It hides every file it copies, so each of those files must have a matching line: a
file without one is a finding, and the loop is split into a hidden task and a visible one. A
task that sets no_log renders a secret and is not held to that (see below).

``retired`` (RETIRED_MATCHES when not given) names files whose text on a host matches though
the checkout's does not: such a file must have its diff hidden, and may.
```

## Block 8 (source lines 781-783)

```text
There is no list of exceptions in the roles: a file that reads as secret is reworded, or,
when it is a variable reference that cannot change, its task sets diff: false. The scan's
own named allowances (SCAN_ALLOWANCES) are the only line it passes by name.
```

## Block 9 (source lines 824-826)

```text
The walk above resolves the role's copy tasks against the estate profile's stack directory. The
tenant profile reads `hetzner/edge-t/stack` instead, which that walk does not reach, so each of
its files is read here with the same pattern and the same rule about a name held apart.
```

## Block 10 (source lines 861-863)

```text
The scan reads a host's failed output and withholds the whole plan on a hit, even when the
failed task copies nothing. A failing assert prints its fail_msg, so a message that names a
token with `=` and a word after it withholds demo1's plan.
```

## Block 11 (source lines 35-35)

```text
Vendored, built trees whose files are all copied with their diff hidden and shown in the plan by
size and sha256 instead, whether or not a line of one matches the scan: a file of these needs no
matching line to be hidden. That every file of a tree is hidden, and shown by digest, is held by
test_plan_output_size.py, not here.
```

## Block 12 (source lines 37-37)

```text
The scan's named allowances: a repository path and the one whole line the scan does not read in
that file. This is a copy of the `allowances` array of the ssh-check-hosts action in
github-workflows, which the code owners approve; a new entry is a reviewed change to both. A line
is let through only when its text, trimmed, is exactly the entry's and its file is the entry's.

There is none today. The one entry was the placeholder line of the deploy verifier when it was a
shell program (hetzner/provision/branchleft-verify-image); the verifier is now a Python program in
the deploy_verifier role, none of whose lines the scan matches (RealTreeCase holds that), so it
needs no entry. The action's own array still lists the retired shell path, which names no file
any more and passes nothing; it is dropped there in its own reviewed change. The mechanism is
kept, and its tests run against EXAMPLE_ALLOWANCE, which is never a real entry.
```
