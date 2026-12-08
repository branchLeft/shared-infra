# risk_class: empty, content, proof or unprovable, by one list

`risk_class.py <older-commit> <newer-commit>` prints one class on its first line, exactly one of:

- `empty`: no changed path can reach a host.
- `content`: a path that reaches a host, and only templates, files, defaults or vars of roles not on the list.
- `proof`: tasks, handlers, meta or library changed in a role not on the list, or a new role. It is returnable only if a round trip proves it.
- `unprovable`: anything in the lock-out or data roles, the playbooks, the installed tools files, the trigger program, the delivery and release workflows, the list and its check, and any path of no known kind.

A range takes the most severe class present: `unprovable` > `proof` > `content` > `empty`. Below the class line the program prints each host-reaching path with its class and the rule that matched it, indented by two spaces. It exits 0 for any class. It exits 2, printing `unprovable` first, only for a usage error.

The check does not decide who approves a release. The owner reviews the pull request; the class decides only whether a failed release can go back by itself (see the design note on #4901). It is not wired into any workflow.

## The list

`ansible/checks/risk_class.json` (schema 3) is the only home of the rules. The program reads it from the checkout that runs it, which is the reviewed copy. A change to the list is itself `unprovable` (the `risk_class` prefix). Its parts:

- `lock_out_roles`, `data_roles`: any path in these roles is `unprovable`.
- `content_role_dirs`: `templates`, `files`, `defaults`, `vars`. In a role not on the list, a change under these is `content`.
- `proof_role_dirs`: `tasks`, `handlers`, `meta`, `library`. In a role not on the list, a change under these is `proof`. A new role is `proof` whatever it holds. Any other kind in a role is `unprovable`.
- `installed_tools`: the files under `ansible/tools/` that a host reads. Each is `unprovable`. Every other path under `ansible/tools/` is not host-reaching.
- `unprovable_prefixes`: playbooks, inventories, patterns, owner values, trust, the list and its check, and `.github/` (only the kept release workflows reach the classifier).
- `not_host_reaching`: the kinds a host never applies. A path of one of these kinds is dropped before the class is decided. The file names them: the prefixes `docs/`, `ansible/checks/`, `ansible/tools/`, `.github/`, `ansible/harness/` and `ansible/role_skeleton/`; the suffix `.md`; the directory names `molecule` and `tests`; the name prefix `test_`. `keep` lists the exceptions that stay: the list and its check, the trigger program, and the delivery and release workflows (`ansible-delivery.yml`, `ci.yml`, `publish-edge-caddy.yml`, `publish-hetzner-host.yml`).

A range whose paths are all dropped is `empty`. Any path outside `ansible/` that is not dropped is of no known kind, so it is `unprovable`.

## Fail closed

Each of these is `unprovable`, and each is tested:

- the list is missing, empty, not JSON, not an object, not schema 3, or missing a section or field;
- a role list is empty or holds a name that is not a role name;
- `installed_tools` is empty or holds a path outside `ansible/tools/`;
- a prefix entry lacks a prefix or a rule;
- a path is malformed (absolute, `..`, empty segment, backslash), and a malformed path is never dropped;
- a path under `ansible/` or outside it is of no known kind;
- a revision is not a commit, or git fails.

A rename arrives as its old and new path, and a deletion as its path, because git runs with `--no-renames`.

## References into ansible/tools/

The scan reads every host-reaching file under `ansible/roles/`, `ansible/playbooks/` and `ansible/patterns/` (the same drop rules apply, so molecule, tests, docs and comment lines are not read). Each reference to a path under `ansible/tools/` must then resolve to a file that is on `installed_tools`. A reference that names a directory, names nothing, or cannot be resolved (a variable in the path, `..`, or a missing file) is a problem. So is a file that is read but not on the list. The real tree has no problem.

## Tests

- `test_risk_class.py`: the real list names only existing roles; a change in each listed role is `unprovable`; one test per class boundary (`empty`, `content`, `proof`, `unprovable`); the most-severe rule for a range; each fail-closed case; the reference scan on fixture trees; and the git front end on throwaway repositories.
- `sabotage_risk_class.py`, run by `ansible-offline.yml`: three roles of two kinds (two lock-out, one data) must be guarded by the real list, and dropping a role from a copy turns the assertion red naming it. Dropping an installed tool from a copy turns the reference assertion red naming the file. A planted whole-directory reference in a fixture tree turns it red as a directory reference.

The sabotage was also run by hand on the real list, red then green: `ci_jump` was removed from the lock-out list (red: its template change became `content`, and the assertion named `ci_jump`), and `ansible/tools/seed_host_inputs.py` was removed from the installed list (red: the reference scan named the file and its referencing lines). Each was restored and the suites went green.
