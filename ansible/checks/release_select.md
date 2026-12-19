# release_select.py: which hosts a range of commits affects

`release_select.py` names, for each host, whether a range of commits changes anything that
host's playbook uses. It answers two questions:

- `release_select.py affected <older-commit> <newer-commit>` prints one line per host.
- `release_select.py since-tags <newer-commit>` does the same, where each host's older commit is
  the commit of its newest usable tag matching `<host>/*` (see "Tags"). A host with no usable tag
  is affected.

Each line is the host, then `affected` or `unaffected`, then the first three paths that decided
it (with `(+N more)` when there are more). A host with no usable tag reads `no tag <host>/*`, or
`no usable tag <host>/*` or the reason the tags could not be ordered.

The one error it must not make is to call a host `unaffected` when a changed file reaches it. Every
rule below that cannot be sure names more hosts, not fewer.

It reads the role graph of the working tree, so the working tree must be the newer commit and
clean. It refuses (exit 2, saying so) when `HEAD` is another commit or the tree has changes or
untracked files, rather than read a graph from a tree the answer is not about: with the tree left
at the older commit a playbook added in the range would have no row at all. The alternative, to
read both ends and take the union, was not chosen: every edge a range adds or drops sits in a
file of the unit that owns it, and that file is itself a changed path that names the owner's
hosts, so the newer graph is enough, and one tree leaves no second tree to build from an archive.
Exit 2 is also the answer for an id that is not a commit, a tag or changed file name that is not
UTF-8, or a git failure. It is not wired into any workflow.

## The role graph

The graph is `ci_select.RoleScan`, read fresh (so the cache `ci_select` keeps is not touched) as
`ReleaseScan`. Every role and pattern is a unit. Each top-level playbook
`ansible/playbooks/<host>.yml` and each `ansible/playbooks/bootstrap/<host>.yml` is a caller of
the units it names: a `roles:` entry, an `include_role` or `import_role`, or a role's
`dependencies:`, all followed through the scan's own name resolution, with one change: a role
name that is a variable on its own (`name: '{{ chosen_role }}'`) is unresolved however the unit
defines it, because a role default, a vars file, an `owner_vars` file, an inventory or a play can
give the variable another value on the host. A name built from `role_path` or `playbook_dir`
resolves as the scan resolves it.

Edges run from the callee to its callers, so a change to a unit is followed upward to the
playbooks that reach it, transitively. Two kinds of edge are added to the scan's:

- The text edges of `ci_select.references`: a unit whose files name another by `../name`,
  `roles/name`, `patterns/name` or `branchleft.name` (an `import_tasks: ../../lender/...`, an
  `include_tasks` or a `template: src:` through `role_path`) is a caller of it. The rule is the
  shard picker's own, called from `ci_select`, so `ci_select.needed_units` and this program agree
  on a borrowed file. It reads every file of the unit, prose and tests too, so it errs towards
  naming more hosts.
- The same text form read in each playbook file, which `ci_select` does not read (a task of a
  playbook that copies `../roles/lender/files/x`). The form is copied in `named_in_text`, and a
  test holds it to `ci_select`'s answer.

The hosts are the top-level playbooks. Other playbook and task files (`ansible/playbooks/includes/`,
`ansible/service_register.yml`, `ansible/requirements.yml`) are shared: a role one of them calls
runs on every host.

## Classification rules

Tried in this order, for each changed path. The first rule that matches decides the path.

1. **Documentation.** Any `*.md` file affects no host. A document a role ships to a host from
   `files/` is not a case today (none is in a delivery list).
2. **CI and checks.** Anything under `.github/`, `ansible/checks/` or `ansible/tests/` affects no host.
3. **Molecule and role tests.** A file under `molecule/` or `tests/` inside a role or pattern
   affects no host.
4. **Roles.** A file under `ansible/roles/<name>/` affects the hosts whose playbooks reach
   `<name>` through the graph. A role that no playbook reaches affects no host (but see "Unsure
   hosts"). A role that is not in the graph (a deleted or unknown name) affects every host.
5. **Patterns.** Any file under `ansible/patterns/<name>/` affects every host.
6. **Host-owned files.** `ansible/playbooks/<host>.yml`, `ansible/playbooks/bootstrap/<host>.yml`,
   `ansible/owner_vars/<host>.yml` and `ansible/trust/<host>.yml` affect only `<host>`. The same
   files under a name that is no host affect every host. A test pins that each host playbook
   loads only its own two files.
7. **Tools (`ansible/tools/`).** A file under `ansible/tools/` affects the hosts that run a unit
   which names it, and no other host. A unit names a file when one of its files (not its docs,
   molecule or tests) holds a path string that resolves to it: a literal `ansible/tools/x`, a
   path built from the role's path such as `{{ role_path }}/../../tools/x`, or a bare `tools/x`
   string. A name that is a directory (`tools/look/`) covers every file under it. The unit
   reaches hosts through the role graph as any other unit does, so a tools file a shared playbook
   file names affects every host. A tools file that no applied unit names affects no host.
   The rule is fail-closed for the directory as a whole: a unit that names `ansible/tools`
   without one file has every file under it count for that unit's hosts. That is any of
   `tools/` followed by a template or a partial name followed by a template
   (`tools/{{ item }}`, `tools/prog_{{ name }}.py`), a shell variable or a glob (`tools/$NAME`,
   `tools/*.py`), `tools` closing a quoted string or a line or followed by a space, `&&`, `;`,
   `|`, `:` or a brace (`cd {{ role_path }}/../../tools && ...`), `cd tools`, and a
   `{{ ... tools ... }}` variable whose definition is not in the unit's `vars/` or whose value
   names a tools path. A variable with `tools` in its name defined in the unit's `vars/` with a
   value naming no tools path reaches nothing; a default can be overridden, so does not count.
   A tools file that an applied tools file imports (`import x`, `from x import y`) or names by a
   `tools/` path counts as that file does, however many steps down. Limits: a path assembled from
   variables whose names do not contain `tools` is not seen; a program one tool runs by its bare
   name, with no import and no `tools/` path, is not followed; a file that CI runs, rather than a
   host (`.github/workflows/host-look.yml` runs `host_look_client.py` on a runner), is not a
   host's reference, so such a file affects no host; a full-line comment (a line starting with
   `#`, but not a `#!` line) is prose and does not count, while an inline comment does; molecule
   and test files do not count, as they run on no host.
8. **Any other `ansible/` path** affects every host: shared variables (`ansible/owner_vars/` and
   `ansible/trust/` files that are not a host's), `ansible/playbooks/includes/`, requirements,
   lock and config files, `ansible/inventories/`, `ansible/harness/`,
   `ansible/role_skeleton/`, and anything else not named above.
9. **Outside `ansible/`.** A path that a role reads affects the hosts that reach the roles that
   read it. A role reads a path when `ci_select.reads_by_path` finds it (from the role's molecule
   and tests, and its symlinks), or when one of the role's own files (its tasks, defaults, vars,
   templates and shipped files, not its docs, molecule or tests) names it: a literal
   (`hetzner/x`, `mail/y`), a joined path, or a path climbed to from `role_path` or
   `playbook_dir` (`{{ role_path }}/../../../website/x`). A climb out of `ansible/` to a name the
   scan cannot read (`.../../../{{ dir }}/x`) makes the role read everything outside `ansible/`.
   An outside path that no role reads affects no host.

## Unsure hosts

A unit whose reference the scan cannot resolve (`RoleScan.unresolved`: a role name that is a
variable, a form the scan does not parse, a link it cannot read), or whose files name a unit by a
templated or partial path (`../{{ x }}/`, `roles/{{ x }}/`, `roles/pre_{{ x }}`), or climb out of
`ansible/` to an unreadable name, marks every host that reaches it as unsure. A reference in a
unit's molecule or tests does not count: no host applies those files. A reference that cannot be
placed in a unit at all makes every host unsure.

Every path that some unit could use (every path except those of rules 1 to 3, and an outside path
no role reads) affects every unsure host, **whether or not the graph says any host reaches it**:
the unresolved reference could be running the role that path changes, one nothing else names.

## Tags

For `since-tags`, a host's tags are the refs named exactly `<host>/YYYY.MM.DD.N`, and its newest tag
is chosen by history, never by the tag's or the commit's date:

- A name is read only when it matches `[a-z0-9]+/\d{4}\.\d{2}\.\d{2}\.\d+` whole, never by the
  `<host>/` prefix. The tag ruleset's pattern `*/*` does not cover a deeper name (`edge1/x/y`), so
  anyone with write access can create one; it is ignored here, with a warning on standard error,
  as is any other name under `<host>/` that is not of that form. The day must exist and the number
  must be written from 1 with no leading zero (`release_select.host_tag_parts`, the one reading that
  `release_cut.py` also uses), so `edge1/2026.13.45.1` and `edge1/2026.12.08.01` are ignored too.
- A tag whose commit is not an ancestor of `<newer-commit>` is ignored, with a warning on
  standard error. A host left with no tag that way has no usable tag, and is affected.
- The newest tag is the one whose commit contains every other usable tag's commit. Tags on two
  commits neither of which contains the other give no answer, and the host is affected.
- A tag that sorts last by name (`--sort=version:refname`, so `.10` follows `.9`) but names an
  older commit than another tag (a rollback cut later on an older commit, or a re-cut) gives no
  answer, and the host is affected: which commit the host runs cannot be read from the tags.
- A tag that names no commit is ignored with a warning.

## Why it errs towards naming more hosts

A missed host is a delivery that never reaches a host it changed. A named host costs one extra
visit. So every `ansible/` path the rules cannot place affects every host (rule 8), an unsure host
is named for any path some unit could use, and a tag that cannot be trusted names its host.

## Reuse

- The role graph, the name resolution, the text edges and the outside reads: `ci_select.RoleScan`,
  `ci_select.text_references`, `ci_select.reads_by_path`, `ci_select.outside_reads`,
  `ci_select.without_comments`. The two cached functions are called through `__wrapped__`, so a
  tree read twice in one process is read again.
- Git: `delivery_select.changed_since` (renames shown as a delete and an add), `delivery_select.git`
  and `delivery_select.is_commit`.

## Tests

`test_release_select.py` tests the classification over hand-built graphs, without git. Its
fixture tests write a small tree and read it with `build_graph`. Each way a host was once named
`unaffected` wrongly is a case (a tree, a changed path, the host that must be named): a role chosen
by a variable and reached by no playbook, a role default overridden by `owner_vars`, a role that
borrows another's file by a relative path, a tools reference that is templated, partial or in a
shell line, a runtime read outside `ansible/` named by no test. A sabotage test breaks the
mechanism each group leans on and reads the red, naming the host and the mechanism. Further tests
hold the program to `ci_select.needed_units` on the borrowed-file cases and on a role file of every
role in the real tree, read the tag cases from throwaway git repositories, and check that the tree
and the tags that cannot be trusted are refused or named.
