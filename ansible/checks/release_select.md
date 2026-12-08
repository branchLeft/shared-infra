# release_select.py: which hosts a range of commits affects

`release_select.py` names, for each host, whether a range of commits changes anything that
host's playbook uses. It answers two questions:

- `release_select.py affected <older-commit> <newer-commit>` prints one line per host.
- `release_select.py since-tags <newer-commit>` does the same, where each host's older commit is
  the commit of its newest tag matching `<host>/*`. A host with no such tag is affected.

Each line is the host, then `affected` or `unaffected`, then the first three paths that decided
it (with `(+N more)` when there are more). A host with no tag reads `no tag <host>/*`.

It reads the role graph of the working tree, so the tree must be checked out at the newer
commit. It is not wired into any workflow.

## The role graph

The graph is `ci_select.RoleScan`, read fresh (so the cache `ci_select` keeps is not touched).
Every role and pattern is a unit. Each top-level playbook `ansible/playbooks/<host>.yml` and each
`ansible/playbooks/bootstrap/<host>.yml` is a caller of the units it names: a `roles:` entry, an
`include_role` or `import_role`, or a role's `dependencies:`, all followed through the scan's
own name resolution. Edges run from the callee to its callers, so a change to a unit is
followed upward to the playbooks that reach it, transitively.

The hosts are the top-level playbooks. Other playbook and task files (`ansible/playbooks/includes/`,
`ansible/service_register.yml`, `ansible/requirements.yml`) are shared: a role one of them calls
runs on every host.

## Classification rules

Tried in this order, for each changed path. The first rule that matches decides the path.

1. **Documentation.** Any `*.md` file affects no host.
2. **CI and checks.** Anything under `.github/`, `ansible/checks/` or `ansible/tests/` affects no host.
3. **Molecule and role tests.** A file under `molecule/` or `tests/` inside a role or pattern
   affects no host.
4. **Roles.** A file under `ansible/roles/<name>/` affects the hosts whose playbooks reach
   `<name>` through the graph. A role that no playbook reaches affects no host. A role that is
   not in the graph (a deleted or unknown name) affects every host.
5. **Patterns.** Any file under `ansible/patterns/<name>/` affects every host.
6. **Host-owned files.** `ansible/playbooks/<host>.yml`, `ansible/playbooks/bootstrap/<host>.yml`,
   `ansible/owner_vars/<host>.yml` and `ansible/trust/<host>.yml` affect only `<host>`. The same
   files under a name that is no host affect every host.
7. **Tools (`ansible/tools/`).** A file under `ansible/tools/` affects the hosts that run a unit
   which names it, and no other host. A unit names a file when one of its files (not its docs,
   molecule or tests) holds a path string that resolves to it: a literal `ansible/tools/x`, a
   path built from the role's path such as `{{ role_path }}/../../tools/x`, or a bare `tools/x`
   string. A name that is a directory (`tools/look/`) covers every file under it. The unit
   reaches hosts through the role graph as any other unit does, so a tools file a shared playbook
   file names affects every host. A tools file that no applied unit names affects no host.
   The rule is fail-closed for the directory as a whole: a unit that names `ansible/tools` with
   no file (`... /tools'`, or `tools/` closing a string or line) has every file under it count
   for that unit's hosts, and so does a unit with a `{{ ... tools ... }}` variable whose
   definition is not in the unit, or whose definition names a tools path. A variable with
   `tools` in its name that is defined in the unit with a value naming no tools path is static
   and reaches nothing. Limits: a path assembled from variables whose names do not contain
   `tools` is not seen; a tools file that another tools file runs is not followed; a file that
   CI runs, rather than a host (`.github/workflows/host-look.yml` runs `host_look_client.py` on
   a runner), is not a host's reference, so such a file affects no host; a full-line comment
   (a line starting with `#`) is prose and does not count, while an inline comment does; molecule
   and test files do not count, as they run on no host.
8. **Any other `ansible/` path** affects every host: shared variables (`ansible/owner_vars/` and
   `ansible/trust/` files that are not a host's), `ansible/playbooks/includes/`, requirements,
   lock and config files, `ansible/inventories/`, `ansible/harness/`,
   `ansible/role_skeleton/`, and anything else not named above.
9. **Outside `ansible/`.** A path that a role reads (the scan's `reads_by_path`, for example
   `mail/provision/` read by `mx1`) affects the hosts that reach the roles that read it. An outside
   path that no role reads affects no host.

## Unsure hosts

A unit whose reference the scan cannot resolve (`RoleScan.unresolved`) marks every host that
reaches it as unsure. Any path that affects some host also affects every unsure host, because
the unresolved reference could name any role. A reference that cannot be placed in a unit at
all makes every host unsure.

## Why it errs towards naming more hosts

A missed host is a delivery that never reaches a host it changed. A named host costs one extra
visit. So every path the rules cannot place affects every host (rule 7), and an unsure host is
named for any change.

## Reuse

- The role graph, the name resolution and the outside reads: `ci_select.RoleScan`,
  `ci_select.reads_by_path`, `ci_select.without_comments`.
- Git: `delivery_select.changed_since` (renames shown as a delete and an add), `delivery_select.git`
  and `delivery_select.is_commit`.

## Tests

`test_release_select.py` tests the classification over hand-built graphs, without git. Its
fixture tests write a three-host tree and read it with `build_graph`: a change to a role one host
includes names that host and no other. Removing that host's include from the fixture turns the
test red, naming the host and the role. Another test checks that every role in every host
playbook resolves to a directory that exists.
