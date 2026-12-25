# release_cut.py: may this host release tag be cut on this commit

`release_cut.py` answers one question and does nothing else: may the tag `<host>/YYYY.MM.DD.N` be
cut on this commit now? It never creates a tag, never calls a write endpoint of any API, and is
wired into no workflow. The program that will cut a tag asks it first and cuts only on a yes.

- `release_cut.py check --host H --tag T --commit C --ref R --rulesets FILE` exits 0 and prints the
  tag when it may be cut. Any refusal, and any input it cannot read, exits 1 with the rule
  broken. `--delivered` is the list of hosts and `--today` the date (default: today, UTC). The
  caller does not choose the tip of `main`: see rule 8.
- `release_cut.py next-tag --host H` prints the first name of that host after all its tags.
- The same functions are importable: `check_cut`, `next_tag`, `parse_tag`, `ruleset_refusal`,
  `load_delivered`, `playbook_problems` and `return_switch_problems`.

The caller fetches `main` and all tags just before it asks, so the answer is about the repository
as it is now. A re-run of an old job therefore meets the tags a newer run made.

## A tag is an asset

`release_select.py since-tags` reads a host's newest tag as "this host runs this commit". A tag
that is wrong, forged or older than the host's latest drops a host's changes from every later
range, silently. Each rule below closes one way that happens. They are tried in this order and
the first that fails is the refusal.

1. **The name is read whole.** `parse_tag` takes `[a-z0-9]+/\d{4}\.\d{2}\.\d{2}\.\d+` with
   `fullmatch`, ASCII only, never a `<host>/` prefix. On top of it the day must exist and the number
   must be written from 1 with no leading zero, so one release has one name. The tag ruleset's
   pattern `*/*` does not cover a deeper name (`edge1/x/y`), so anyone with write access can create
   one: every reader of host tags holds the same reading, `release_select.host_tag_parts`, the whole
   form with the real day and the number check, and ignores any other name under `<host>/` with a
   warning. The host in the name is the host asked for.
2. **The host is delivered.** `delivered_hosts.json` lists the hosts a release reaches, each with
   its route (`pull`, or `push` for the one the trigger serves by bundle), then `excluded` (empty
   now) and `not_enrolled` (empty now). micros1 and mx1 are `pull` hosts; mx1 is held: the gate holds every release decision
   for it, and only the owner's approval tags it (`release_steps.py cut-held`). A host in none of
   them, a prefix of a host (`edge`), and a host with a number added (`edge2`) are refused. A test
   fails on any playbook in none of the three sections, and on a section naming a host without a
   playbook, so enrolling a host is one line in the enrolment change. A list that is missing,
   malformed, has a key twice or a host in two sections refuses every cut.
3. **The run is on `main`.** The ref must be exactly `refs/heads/main`. A manual run can be started
   on any branch or tag, so this is checked inside the job as well as by the environment's rule.
4. **The tag ruleset exists and is active.** `ruleset_refusal` reads the repository's list of
   rulesets: exactly one named `host release tags`, of target `tag`, enforcement `active`. Who may
   bypass it is not read here: standards' ruleset checks own that. A `bypass_actors` that is null or
   not a list is what a token without admin rights is shown, so a document carrying one is refused as
   unreadable and is never taken to mean that nobody may bypass. A list that is present is not read.
5. **The date is not after today.** A tag dated ahead would sort above every later name.
6. **The host is not held.** `hold_reader()` names the hosts held after a return; a held host is
   refused, and a hold that cannot be read is a refusal.
7. **The commit is a whole commit id** that this checkout holds as a commit (not an abbreviation, a
   branch name, the null id or the id of a tag object).
8. **The commit is an ancestor of `main`'s tip.** The tip is `refs/remotes/origin/main`, fixed in
   the program and not given by the caller. `actions/checkout` leaves that remote-tracking ref for
   the branch a run was started on (and with full history, for every branch), and the caller's
   `git fetch origin main` moves it to the live tip. A local `refs/heads/main` is never read: a
   job or a person can move it, and a ref the caller names would let any commit be "on main".
9. **The commit and the name are after every tag the host has.** Each existing tag of the whole form
   must name a commit that is strictly behind the new commit, and a name that sorts strictly below
   the new one (by day, then by number as a number, so `.10` follows `.9`). A tag that equals the
   new name, names the same commit, names a commit the new one lacks, names no commit, or has the
   form of a name but not a real day is a refusal. So a re-run of a cut that was already made, and
   a re-run that carries the output of an earlier decision after a newer tag was cut, make nothing.

A name made by a person with write access below the pattern (`edge1/x/y`, `edge1/2026.12.09.1/x`)
neither blocks a cut nor counts as a tag.

## The return switch

The automatic return of a host is a later part of the programme. A return needs the host to be
held at the commit it went back to, or the next release delivers the bad commit again. The hold
marker is read through one function, `hold_reader`, which today is `empty_hold`, a stand-in that
names no host. While it is still `empty_hold`, `return_switch_problems` names every place that
sets `pull_trigger_return_enabled` to anything but false, no, off or 0, and a test runs it on this
tree, so switching returns on fails the build until the real reader replaces the stand-in.

What it reads: every file of the repository (not `.git` or `node_modules`) that mentions the
name.

- A YAML or JSON file, and any file below a `host_vars` or `group_vars` directory whatever its
  name, is parsed as a tree (`ruamel.yaml`). Every key of that name counts, wherever it sits: a
  vars file, a role's `defaults/` or `vars/`, `vars:` of a play, a role entry or a task,
  `set_fact`, an inventory. Its value is off only if it is the boolean false, 0, or the text
  false, no, off or 0 in any case and quoting. `true`, `yes`, `on`, `1`, a template, a block
  scalar, an empty or null value, a list and a mapping are all on: a value not understood is on.
- Every string in those files, and every other file (workflows, scripts, `.j2` templates), is read
  as text for the name given a value (`-e name=value`, `{"name": value}`, `name: value`), so an
  `-e` in a workflow or script of this repository counts. A line that starts with `#` does not.
  A use (`name | bool`) or a comparison (`name == x`) gives no value and is not a setting.
- A file that mentions the name and cannot be parsed (a syntax error, a duplicate key) is reported
  as on: it is not known to leave returns off.
- A name written with escapes (`"pull_trigger_return_\x65nabled"`, `\u0065`, `\U00000065`, a
  line continuation) is the name once decoded, so a YAML or JSON file is parsed when the name is
  in it as written or once its escapes are decoded (or when it loads a file, below), and the
  parsed keys are compared. A text that cannot spell the name in either way is not parsed, which
  keeps the scan under a second on this tree where parsing every YAML file takes about seven. A
  file with a UTF-16 byte order mark is read as UTF-16, as YAML reads it.
- A symbolic link is read as a file at the link's own path, whatever its target: a link in
  `group_vars/` to a file in a `molecule/` directory is a vars file, and a link to a directory is
  walked at the link's path. A directory already on the way down is not entered again.

What it does not count, and why that is safe:

- The role's `meta/argument_specs.yml` entry for the option. It declares the option and sets
  nothing. Only that entry's `default` is read, so `default: true` (or any template) is on and
  `default: false` or no default is clean, and its `description` and `short_description` are
  prose. Any other shape in the file (the name outside `argument_specs.<entry>.options`, or an
  entry that is not a mapping) is read as an ordinary key, and so is on unless false.
- Markdown documents (`*.md`) are prose, as in `release_select.md` rule 1.
- Under `ansible/`: `ansible/tests/`, a `tests/` or `molecule/` directory directly inside a role
  or pattern, and any `test_*.py`. `release_select.md` rules 2 and 3 say no host applies those
  paths, and no workflow or role loads them, so a setting there cannot reach a host. A test of
  the scan itself plants its files in a temporary tree and plants none in this one.
- Those exclusions assume no host loads the files. That is checked for the cheap case: a read file
  that names an excluded file or a document through `include_vars` (`file`, `dir`, or a bare
  name), `vars_files`, `lookup('file', ...)` or `-e @file` has that file read too, and so on
  through the files it loads. A written reference loads every excluded file whose path ends with
  it. A templated one (`{{ role_path }}/tests/x.yml`) that names a `tests` or `molecule`
  directory or a document loads every excluded file of the role or pattern it sits in, since what
  the template fills in is not known; one that names no such place is not followed.

Known limits. The scan cannot see an `-e` passed by a workflow in another repository, or one
built from pieces in a script, nor a name built or concatenated in a template. It does not read
`{'return_enabled': true}` merged unconditionally into the pull route's configuration in the
`pull_trigger` role's tasks, which does not use the name at all. That change is guarded by the
role's own tests, which pin the expression, and by the owner owning the role's path in CODEOWNERS.

The return mode of the cut program, which cuts a new tag on the commit gone back to,
does not exist yet and every older commit is refused (rule 9), so no host can be returned under a
stale tag.

## Not here

- Creating the tag, the annotated message, the environment and the key are the release workflow's.
- The task record of the previous run, which the plan and apply summaries read to flag a host that
  fails on the same task twice, is read by `ssh_task_record.py` in `branchLeft/github-workflows`,
  which looks only at earlier push runs; it is changed there, not here.
- The release checks' git helpers (`delivery_select.git`, `is_commit`, `changed_since`) are the
  four `delivery_select.py` keeps; no base lookup is left there (see `delivery_select.md`).

## Tests

`test_release_cut.py` holds a table of refused cases (each with the words of its refusal) over
throwaway repositories, and for each rule the cases that only that rule refuses. The sabotage test
breaks one rule at a time and fails unless those cases are then allowed. The cases vary the host,
the ref, the commit and the tags; they include a bad name, a commit off `main`, a tag older than the
host's latest, mx1, a stale re-run, a null bypass list and a disabled ruleset. Further tests hold the
delivered list to the playbooks and to the trigger role's list of pushed hosts, hold the command to
exit codes and to read-only git, and run the return-switch scan over planted trees.
