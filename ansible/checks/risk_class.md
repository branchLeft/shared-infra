# risk_class: empty, proof or unprovable, by one list

`risk_class.py <older-commit> <newer-commit>` prints one class on its first line, exactly one of:

- `empty`: no changed path is read by a host or by anything that a host applies in an Ansible release.
- `proof`: something a host's playbook takes in, which the whole-host round trip exercises: templates, files, defaults, vars, tasks, handlers, meta or library of a role not on the list; a new role; playbooks, inventories, patterns and owner values; the installed tools files; a file outside `ansible/` that a role reads or delivers through a symlink.
- `unprovable`: a container round trip cannot prove a return, or policy forbids an automatic return. That is the lock-out and data roles, the roles that use a module a container cannot exercise, the signer include and the trust tree, the trigger program, the delivery and release workflows, the list and its check, any role or playbook file that reads an outside path from a locked role, a symlink that leads nowhere, and any path of no known kind inside `ansible/`.

A range takes the most severe class present: `unprovable` > `proof` > `empty`. Below the class line the program prints each non-empty path with its class and the rule that matched it, indented by two spaces. It exits 0 for any class. It exits 2, printing `unprovable` first, only for a usage error.

The check does not decide who approves a release. The owner reviews the pull request. The class decides only whether a release can go back by itself (see the design note on #4901). It is not wired into any workflow.

## What the check covers, and what it does not

The check covers only what an Ansible release puts on a host: the roles, playbooks, patterns, inventories, owner values and installed tools under `ansible/`, and the files outside `ansible/` that those deliver or read. `empty` means that, and nothing wider. It does not say the range is harmless to the estate. It does not cover:

- the delivery programs under `ansible/checks/` and `ansible/harness/` (what the release selects, prepares and tests); a change to them is `empty` here, except the list and its check, which are `unprovable`;
- the Pulumi stack programs (`hetzner/*.ts`, `mail/` programs and stack config) that `ci.yml` plans and applies on a merge by its own gated plan and apply; a change to one is `empty` here unless a role delivers or reads that very file;
- every workflow under `.github/` other than the four release workflows kept in the list.

## The list

`ansible/checks/risk_class.json` (schema 5) is the only home of the rules. The program reads it from the checkout that runs it, which is the reviewed copy. A change to the list is itself `unprovable`. Its parts:

- `lock_out_roles`, `data_roles`: any path in these roles is `unprovable`.
- `container_unexercisable_roles`: any path in these roles is `unprovable`. These roles run a firewall, kernel or mount tool that a container cannot honestly exercise. The classifier also finds such roles itself (see below).
- `proof_role_dirs`: `templates`, `files`, `defaults`, `vars`, `tasks`, `handlers`, `meta`, `library`. In a role not on the list, a change under these is `proof`. A new role is `proof` whatever it holds. Any other kind in a role is `unprovable`.
- `installed_tools`: the files under `ansible/tools/` that a host reads. Each is `proof`. Every other path under `ansible/tools/` is not host-reaching.
- `unprovable_prefixes`: the trust tree, the signer include, the trigger program, the list and its check, and `.github/` (only the kept release workflows reach the classifier).
- `proof_prefixes`: playbooks, inventories, patterns, owner values.
- `not_host_reaching`: the kinds a host never applies. A path of one of these kinds is dropped before the class is decided. The file names them: the prefixes `docs/`, `ansible/checks/`, `ansible/tools/`, `.github/`, `ansible/harness/` and `ansible/role_skeleton/`; the suffix `.md`; the directory names `molecule` and `tests`; the name prefix `test_`. The suffix, directory and name drops never apply inside a role's payload directories (`templates`, `files`, `defaults`, `vars`, `tasks`, `handlers`, `meta`, `library`), because a directory copied whole to a host carries them along. `keep` lists the exceptions to the prefixes that stay: the list and its check, and the delivery and release workflows (`ansible-delivery.yml`, `ci.yml`, `publish-edge-caddy.yml`, `publish-hetzner-host.yml`).

## Symlinks

A role delivers some files from outside `ansible/` through a tracked symlink (for example `ansible/roles/<role>/files/stack` leading into `hetzner/`, or `files/docker-compose.yml` leading into `mail/`). The program reads every symlink from git's tree (mode 120000, the blob is the target text), at both commits of the range, and resolves each to a repository path, following a link to a link and a link through a linked directory. A change to the target, or to anything under a linked directory, takes the class a change to the link's own path has: that of the role that holds the link. When several links lead to one target, the most severe holder wins. A link inside `ansible/` is treated the same way, so a locked role that links a file of another role makes that file `unprovable`. A link held in a not-host-reaching place delivers nothing.

A symlink whose target is absolute, leaves the repository, loops, or names nothing the commit tracks is `unprovable`, in every range, and its finding names the link.

## Paths outside ansible/

A path outside `ansible/` (for example `hetzner/`, `mail/`) takes its class from what reads it, by a symlink as above or by text. The scan reads every host-reaching file under `ansible/roles/`, `ansible/playbooks/` and `ansible/patterns/` for path-like tokens. A token that names a file or directory of the repository is a reference, and the path takes the class of that reference:

- a file under a locked or container-unexercisable role: `unprovable`;
- any other read: `proof`.

A path that no role, playbook or link reads is not part of an Ansible release, so it is `empty` for this check.

The reference scan is a heuristic. It reads path-like text, not Ansible semantics, so a reviewer should still read what a change reads.

## Container-unexercisable roles

The list names the roles that run a firewall, kernel or mount tool. The classifier does not rely on the list alone: it scans the tasks and handlers of every role at both commits of the range, skipping comments, and a role found to use one of `sysctl`, `mount`, `modprobe`, `nftables`, `iptables`, `ufw`, `filesystem`, `lvol`, `lvg`, `parted` or `swapon` as a module (fully qualified names included), or to run one as a command (a `command`, `shell`, `cmd` or `argv` whose first word is a command such as `iptables`, `nft`, `sysctl`, `swapon` or `mkfs`, or a template variable whose name contains one), is `unprovable` for every path in it, listed or not. A test also holds the list itself current: `unlisted_container_users` names any role the scan finds that the list does not. The real tree has four such roles: `edge_firewall`, `status_page`, `sweego_receiver` and `tenant_compose`.

The scan reads the common forms only. Forms it does not read (a multi-line script whose first line is not the tool, a `sudo`, `env` or `bash -c` prefix, a block `argv:` list, `raw`, `script`, `firewalld`, `iptables_state`, a `lineinfile` on `/etc/fstab`, a `copy` or `template` into `/etc/sysctl.d`, among others) are known gaps: a reviewer must read a new role's tasks.

## Fail closed

Each of these is `unprovable`, and each is tested:

- the list is missing, empty, not JSON, not an object, not schema 5, or missing a section or field;
- a role list is empty or holds a name that is not a role name;
- `installed_tools` is empty or holds a path outside `ansible/tools/`;
- a prefix entry lacks a prefix or a rule;
- a path is malformed (absolute, `..`, empty segment, backslash), and a malformed path is never dropped;
- a path inside `ansible/` is of no known kind;
- a symlink leads nowhere;
- a revision is not a commit, or git fails.

A rename arrives as its old and new path, and a deletion as its path, because git runs with `--no-renames`.

## References into ansible/tools/

Each reference to a path under `ansible/tools/` from a host-reaching file must resolve to a file on `installed_tools`. A reference that names a directory, names nothing, or cannot be resolved is a problem. So is a file that is read but not on the list. The real tree has no problem.

## Tests

- `test_risk_class.py`: the real list names only existing roles; a change in each unprovable role is `unprovable`; one test per class boundary; the most severe class decides a range; names inside a role's payload are not dropped; the attribution of outside paths; symlinks on throwaway repositories (a file link, a directory link, a link to a link, the most severe holder, a link inside `ansible/`, an unresolvable link, a link in a not-host-reaching place, links read from the tree and not the working copy) and on the real tree (the control-plane compose file and the status-page config are not `empty`); the container scan, in the classifier and as the list's own check; the reference scan; each fail-closed case; and the git front end on throwaway repositories.
- One rule decides a role's place, and the tests write the names out. A role is a data role if it creates or owns a store whose loss or rollback loses information that cannot be rebuilt from the repository: a database, a mail or message spool, a volume of user or tenant content, a key made on the host. A role is a lock-out role if a bad or rolled-back version could stop us or CI reaching the host, or stop a break-glass route: an account or key that CI or a step workflow logs in as, an sshd drop-in, the edge proxy every site is reached through. Any other role stays returnable. In real doubt the role is listed, since listing only means a release is not put back automatically. A release that touches a listed role is `unprovable`, alone or among other changes, and so is a change to a file that the role delivers through a link (`test_risk_class.py`, `RealTree`).
- `sabotage_risk_class.py`, run by `ansible-offline.yml`: every role, every installed tool, every kept path and every unprovable prefix is written out, and the real list must hold exactly them. Dropping any one from a copy of the list turns the matching assertion red, naming it. A planted link from a locked role to an outside file or directory turns red, naming the link, when the holder is dropped from the list or when the link reading is switched off, and is green on the real list. The real tree's linked files turn red, naming them, when the links are not read.
