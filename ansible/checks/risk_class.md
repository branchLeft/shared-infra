# risk_class: empty, content, proof or unprovable, by one list

`risk_class.py <older-commit> <newer-commit>` prints one class on its first line, exactly one of:

- `empty`: no changed path is read by a host or by anything that a host applies.
- `content`: only templates, files, defaults or vars of roles not on the list, or a file outside `ansible/` that such a template or copy reads.
- `proof`: everything else a host's playbook takes in, which the whole-host round trip exercises: tasks, handlers, meta or library of a role not on the list; a new role; playbooks, inventories, patterns and owner values; the installed tools files; a file outside `ansible/` that a task or playbook reads without a template or copy.
- `unprovable`: a container round trip cannot prove a return, or policy forbids an automatic return. That is the lock-out and data roles, the roles that use a module a container cannot exercise, the signer include and the trust tree, the trigger program, the delivery and release workflows, the list and its check, any role or playbook file that reads an outside path from a locked role, and any path of no known kind inside `ansible/`.

A range takes the most severe class present: `unprovable` > `proof` > `content` > `empty`. Below the class line the program prints each non-empty path with its class and the rule that matched it, indented by two spaces. It exits 0 for any class. It exits 2, printing `unprovable` first, only for a usage error.

The check does not decide who approves a release. The owner reviews the pull request. The class decides only whether a release can go back by itself (see the design note on #4901). It is not wired into any workflow.

## The list

`ansible/checks/risk_class.json` (schema 4) is the only home of the rules. The program reads it from the checkout that runs it, which is the reviewed copy. A change to the list is itself `unprovable`. Its parts:

- `lock_out_roles`, `data_roles`: any path in these roles is `unprovable`.
- `container_unexercisable_roles`: any path in these roles is `unprovable`. These roles run a firewall, kernel or mount tool that a container cannot honestly exercise. See below for how they are found.
- `content_role_dirs`: `templates`, `files`, `defaults`, `vars`. In a role not on the list, a change under these is `content`.
- `proof_role_dirs`: `tasks`, `handlers`, `meta`, `library`. In a role not on the list, a change under these is `proof`. A new role is `proof` whatever it holds. Any other kind in a role is `unprovable`.
- `installed_tools`: the files under `ansible/tools/` that a host reads. Each is `proof`. Every other path under `ansible/tools/` is not host-reaching.
- `unprovable_prefixes`: the trust tree, the signer include, the trigger program, the list and its check, and `.github/` (only the kept release workflows reach the classifier).
- `proof_prefixes`: playbooks, inventories, patterns, owner values.
- `not_host_reaching`: the kinds a host never applies. A path of one of these kinds is dropped before the class is decided. The file names them: the prefixes `docs/`, `ansible/checks/`, `ansible/tools/`, `.github/`, `ansible/harness/` and `ansible/role_skeleton/`; the suffix `.md`; the directory names `molecule` and `tests`; the name prefix `test_`. `keep` lists the exceptions that stay: the list and its check, the trigger program, and the delivery and release workflows (`ansible-delivery.yml`, `ci.yml`, `publish-edge-caddy.yml`, `publish-hetzner-host.yml`).

## Paths outside ansible/

A path outside `ansible/` (for example `hetzner/`, `mail/`) takes its class from what reads it. The scan reads every host-reaching file under `ansible/roles/`, `ansible/playbooks/` and `ansible/patterns/` for path-like tokens. A token that names a file or directory of the repository is a reference, and the path takes the class of that reference:

- a file under a locked or container-unexercisable role: `unprovable`;
- a template or copy task, or a file under a content directory of a role not on the list: `content`;
- any other read: `proof`.

A path that nothing under `ansible/` reads is not part of an Ansible release, so it is `empty` for this check. A token that starts with a top-level name outside `ansible/` and names nothing is unresolvable: it makes its referencing role `proof` for any template change.

The reference scan is a heuristic. It reads path-like text, not Ansible semantics, so a reviewer should still read what a change reads.

## Container-unexercisable roles

The scan reads the tasks and handlers of each role, skipping comments. A role is flagged when a task uses one of `sysctl`, `mount`, `modprobe`, `nftables`, `iptables`, `ufw`, `filesystem`, `lvol`, `lvg`, `parted` or `swapon` as a module (fully qualified names included), or runs one as a command: a `command`, `shell`, `cmd` or `argv` whose first word is a command such as `iptables`, `nft`, `sysctl`, `swapon` or `mkfs`, or a template variable whose name contains one. The real tree has four such roles: `edge_firewall`, `status_page`, `sweego_receiver` and `tenant_compose`.

## Fail closed

Each of these is `unprovable`, and each is tested:

- the list is missing, empty, not JSON, not an object, not schema 4, or missing a section or field;
- a role list is empty or holds a name that is not a role name;
- `installed_tools` is empty or holds a path outside `ansible/tools/`;
- a prefix entry lacks a prefix or a rule;
- a path is malformed (absolute, `..`, empty segment, backslash), and a malformed path is never dropped;
- a path inside `ansible/` is of no known kind;
- a revision is not a commit, or git fails.

A rename arrives as its old and new path, and a deletion as its path, because git runs with `--no-renames`.

## References into ansible/tools/

Each reference to a path under `ansible/tools/` from a host-reaching file must resolve to a file on `installed_tools`. A reference that names a directory, names nothing, or cannot be resolved is a problem. So is a file that is read but not on the list. The real tree has no problem.

## Tests

- `test_risk_class.py`: the real list names only existing roles; a change in each unprovable role is `unprovable`; one test per class boundary; the most severe class decides a range; the attribution of outside paths; the container scan; the reference scan; each fail-closed case; and the git front end on throwaway repositories.
- `sabotage_risk_class.py`, run by `ansible-offline.yml`: the real list must guard three roles of two kinds (two lock-out, one data), and dropping one from a copy turns the assertion red naming it. The real list must name every container-unexercisable role, and dropping `tenant_compose` from a copy turns the assertion red naming it. Dropping an installed tool from a copy turns the reference assertion red naming the file. A planted whole-directory reference turns it red as a directory reference.

The sabotage was also run by hand on the real list, red then green: `ci_jump` was removed from the lock-out list (red: its template change became `content`, and the assertion named `ci_jump`), and `ansible/tools/seed_host_inputs.py` was removed from the installed list (red: the reference scan named the file and its referencing lines). Each was restored and the suites went green.
