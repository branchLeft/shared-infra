# risk_class: empty, proof or unprovable, by one list

`risk_class.py <older-commit> <newer-commit>` prints one class on its first line, exactly one of (the form with `--host <host>` is described under "Judged per host"):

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

`ansible/checks/risk_class.json` (schema 6) holds the rules for what reaches a host. The refusals live in the never-list, `ansible/checks/return_never.json` (see "The never-list"), named by the list's `never_list` field; the program reads both from the checkout that runs it, which is the reviewed copy. A change to either is itself `unprovable`. The list's parts:

- `proof_role_dirs`: `templates`, `files`, `defaults`, `vars`, `tasks`, `handlers`, `meta`, `library`. In a role not on the list, a change under these is `proof`. A new role is `proof` whatever it holds. Any other kind in a role is `unprovable`.
- `installed_tools`: the files under `ansible/tools/` that a host reads. Each is `proof`. Every other path under `ansible/tools/` is not host-reaching.
- `never_list`: the path of the never-list. The refusals by role and by path prefix (the trust tree, the signer include, the trigger program, the list, the never-list and their checks, `.github/`) are read from it.
- `proof_prefixes`: playbooks, inventories, patterns, owner values.
- `not_host_reaching`: the kinds a host never applies. A path of one of these kinds is dropped before the class is decided. The file names them: the prefixes `docs/`, `ansible/checks/`, `ansible/tools/`, `.github/`, `ansible/harness/` and `ansible/role_skeleton/`; the suffix `.md`; the directory names `molecule` and `tests`; the name prefix `test_`. The suffix, directory and name drops never apply inside a role's payload directories (`templates`, `files`, `defaults`, `vars`, `tasks`, `handlers`, `meta`, `library`), because a directory copied whole to a host carries them along. `keep` lists the exceptions to the prefixes that stay: the list, the never-list and their checks, and the delivery and release workflows (`ansible-delivery.yml`, `ci.yml`, `publish-edge-caddy.yml`, `publish-hetzner-host.yml`).

## Judged per host

`risk_class.py --host <host> <older-commit> <newer-commit>` (and `decide_hosts` for several hosts at once) gives the class of the range for one host: only what that host applies counts. The host-less form above is unchanged. The per-host class is never above the host-less class of the same range, with two exceptions that are refusals the host-less form cannot make (a listed role switched on or off or called differently, and a path the reader cannot follow; all below). The list needs no change: the per-host form reads the same files.

What a host applies is read from the repository at both commits of the range by the reader the whole-host round trip uses for a skipped role (`ansible/tools/skipped_reach.py`, see `ansible/tools/README.md`): the roles of the host's playbook, every role they pull in by `include_role`, `import_role` or a `meta` dependency (a reference that is a template, or a file that does not parse, stands for every role), and for each such role its directory, the target of each link it holds, each path its payload files name, and the shared plugin directories. A path outside `ansible/` is read by a role only if a role the host applies names it or links to it, or a playbook or pattern does.

A path the reading does not reach is empty for that host, with a finding that names the host and why. Two shapes can be judged so, and nothing else can: any path below the top of a role the host does not apply (its payload, but also any other directory of the role), together with the one document file `README.md` at its top; and a tooling file (`pyproject.toml`) at the top of any role when no file the host applies names it and no task of an applied role could take a role's directory whole. Every other path keeps the class the host-less form gives it, and these stay global for every host: every path prefix of the never-list (the trust tree, the signer include, the trigger program, the list, the never-list and their checks, `.github/`), a malformed path, a path in `ansible/` of no known kind, every file at the top of a role other than `README.md` and `pyproject.toml` (a `Makefile` at the top of an unapplied role keeps the host-less class), a symlink that leads nowhere, and the playbook, inventory, pattern and installed-tool paths.

A task of an applied role "could take a role's directory whole" when the text of any file in an applied role's `tasks`, `handlers`, `meta`, `templates`, `files`, `defaults`, `vars` or `library` holds `role_path` other than as the start of a path into one of the role's own subdirectories (`{{ role_path }}/files/...` or `role_path ~ '/files/...'`, with no `..`), a `synchronize:` or `pip:` key, or a `src:` of `.`, `..` or a run of those. This is decided by text and fails closed: any such text anywhere in an applied role keeps every `pyproject.toml` at a role's top at its host-less class. No task or playbook of the real tree does any of these.

A role the host applies at one of the two commits and not at the other makes the range `unprovable` for that host when it is a role of the never-list (class `never` or `guarded`) or one found by the container scan. The host's roles are read separately at each commit (its playbook, the shared includes, and what each role pulls in), and the rule is the difference between the two sets, in either direction: a listed role added to or removed from the playbook, or pulled in or dropped by a `meta` dependency or an `include_role`, is refused for that host. The finding names the host's playbook, the role and the direction. A first or last application of such a role is the range's change, and the files of a locked role cannot show it. A role the list does not name is not covered by this rule.

How the playbook calls a listed role is covered the same way. When a role of the never-list is applied by the host at both commits and the playbook's entry for it differs (its `vars:`, `when:`, `tags:` or any other key under the entry, read by the reader's `entries_of`), the range is `unprovable` for that host and the finding says the playbook entry of the role changed for the host. An entry of a role not on the never-list is a playbook change, as before.

A path the reader cannot follow turns the host into the host-less reading, by one closed rule and not a list of spellings. In any file of a role the host applies (at either commit), the only followed uses of a base variable are these: `role_path` as the start of a path into the role's own subdirectories (`{{ role_path }}/files/...` or `role_path ~ '/files/...'`), a path that begins with a literal (the reader follows the literal), and a `lookup` or `query` of `file`, `template` (`ansible.builtin.` forms included) whose second argument is a quoted string, or starts with one, or is a bare name that some text of the role sets to a literal path. Everything else turns the host: any other use of `role_path` (kept whole, through a filter, an index, an operator or a call, or followed by `..`, a `roles/` segment or a template), `playbook_dir` or `inventory_dir` put through a filter, an index or an operator, any `include_tasks`, `import_tasks`, `include_vars`, `include_role`, `import_role`, `vars_files`, `with_file`, `with_fileglob` or `with_first_found` whose value is a template, and any such `lookup` or `query` whose second argument is a call, a filter, an index, or a name nothing sets to a literal. Then nothing says the role does not read a file of a role the host does not apply: for that host every path that would have read `empty` as unapplied is `unprovable` instead, and every role's files and every link count as references for the paths outside `ansible/`, as in the host-less form. This is decided by text. The earlier text said a lookup of any unquoted second argument turned the host; the code followed a lookup of a name that text sets, and the rule above is the code's, now stated. On the real tree it flags no role, for each of the eight hosts. Under a strict reading that flags every lookup of a bare name, seven files of applied roles are flagged; each names a variable that the role sets to a literal path in the same role.

Whatever fails after the host has been read (the references scan, the links, the judging, the program's own front end in the `--host` form) is caught at that boundary and reads `unprovable`, with the exception's name and message as the finding. It is never a traceback and never `proof` or `empty`. The host-less form raises as it always did.

It fails closed. Each of these is `unprovable`, and each is tested: a host that is not a host name, has no playbook, or is missing from either commit (a new host has nothing to return to); a playbook, include, task, meta or vars file the reader cannot parse or follow (anything that stops the reader, whatever it raises); a play that includes a task or vars file other than one of the shared includes, or a templated one; a role entry that cannot be read as a name; a role file that names an include it cannot resolve; a tracked symlink that is not a regular file in the shared includes.

Known limits. A value that switches a listed role on or off is not detected by this check: a role gated by an owner value (for example an `*_enabled` flag in `ansible/owner_vars/`) is applied by the host at both commits, so a flip of that value is read as an owner value (`proof`), not as the role's first or last application. A path built from a variable by a form the text patterns above do not name is not followed (the reader reads path-like text, as the round trip does), and is not flagged. A role that pulls another in, or is pulled in by one, counts as applied for both. A tooling file is judged named by its file name appearing anywhere in a role file the host applies. `ansible/playbooks/` is named whole by the trigger program, so a playbook of another host is not judged unapplied.

## Symlinks

A role delivers some files from outside `ansible/` through a tracked symlink (for example `ansible/roles/<role>/files/stack` leading into `hetzner/`, or `files/docker-compose.yml` leading into `mail/`). The program reads every symlink from git's tree (mode 120000, the blob is the target text), at both commits of the range, and resolves each to a repository path, following a link to a link and a link through a linked directory. A change to the target, or to anything under a linked directory, takes the class a change to the link's own path has: that of the role that holds the link. When several links lead to one target, the most severe holder wins. A link inside `ansible/` is treated the same way, so a locked role that links a file of another role makes that file `unprovable`. A link held in a not-host-reaching place delivers nothing.

A symlink whose target is absolute, leaves the repository, loops, or names nothing the commit tracks is `unprovable`, in every range, and its finding names the link.

## Paths outside ansible/

A path outside `ansible/` (for example `hetzner/`, `mail/`) takes its class from what reads it, by a symlink as above or by text. The scan reads every host-reaching file under `ansible/roles/`, `ansible/playbooks/` and `ansible/patterns/` for path-like tokens. A token that names a file or directory of the repository is a reference, and the path takes the class of that reference:

- a file under a locked or container-unexercisable role: `unprovable`;
- any other read: `proof`.

A path that no role, playbook or link reads is not part of an Ansible release, so it is `empty` for this check.

The reference scan is a heuristic. It reads path-like text, not Ansible semantics, so a reviewer should still read what a change reads.

## The never-list

`ansible/checks/return_never.json` (schema `return_never`, version 1) is the one home of what is never put back by itself. It is derived from, and equal to, the three role lists and the prefix list that schema 5 held, so no decision changed when it was introduced (`test_return_never_equality.py` shows this over a recorded sample). Its parts:

- `roles`: one entry per role, with a `class`, a `kind` and a `why`.
  - `never`: every path of the role is `unprovable`.
  - `guarded`: every path is `unprovable` except those matching a `provable` glob. A new file nobody listed is therefore never. A glob may not leave the role and may not carry the kind `key`. A `never` glob beats a `provable` one.
  - `ordinary`: the role is provable except for the files its `never` globs name.
  - `services` (optional): the compose services of the role, each `stateful` or `stateless`.
  - `kind`: `store`, `key`, `kernel`, `mechanism`, `edge` or `external`.
- `paths`: prefixes that are never, with a class, a kind and a `why`.
- `trailer`: the commit trailer, `Return: never`.

Every role the schema 5 lists named is entered whole as `never`, with no relaxation. The two controller roles (`provisioning_controller_host`, `ring_controller_host`) also name the files that make a key (their key module and `tasks/main.yml`) as `never` globs, so that a later relaxation of those roles cannot list them provable. No role or prefix is added beyond what the schema 5 lists held (`mx1_stack` was already listed), so the list is no stricter than before; the stricter reading comes only from the content rules below.

Rules the classifier adds on top of the lists. They read the content of the changed file at the two commits, and each can only make a range stricter:

- a task or handler YAML file in any role that adds or changes a kernel module or command (the container scan's set) or a database module or command (`mysql`, `postgresql`, `psql`, `mysqldump` and kin) is `unprovable`;
- in a role with an entry, a compose file (`compose*.yml`, `docker-compose*.yml`, as a file or a template) is read: any change to `volumes`, `volumes_from` or a named volume, to the image of a stateful service, or a new service, is `unprovable`. A service the entry does not declare counts as stateful. A template with a control tag that changed is unprovable as unreadable;
- a commit in `older..newer` whose message has the line `Return: never` makes the range `unprovable`, host-less and for every host. A range without it is judged as before, and a trailer cannot make a range less strict.

## Container-unexercisable roles

The never-list names the roles that run a firewall, kernel or mount tool. The classifier does not rely on the list alone: it scans the tasks and handlers of every role at both commits of the range, skipping comments, and a role found to use one of `sysctl`, `mount`, `modprobe`, `nftables`, `iptables`, `ufw`, `filesystem`, `lvol`, `lvg`, `parted` or `swapon` as a module (fully qualified names included), or to run one as a command (a `command`, `shell`, `cmd` or `argv` whose first word is a command such as `iptables`, `nft`, `sysctl`, `swapon` or `mkfs`, or a template variable whose name contains one), is `unprovable` for every path in it, listed or not. A test also holds the list itself current: `unlisted_container_users` names any role the scan finds that the list does not. The real tree has four such roles: `edge_firewall`, `status_page`, `sweego_receiver` and `tenant_compose`.

The scan reads the common forms only. Forms it does not read (a multi-line script whose first line is not the tool, a `sudo`, `env` or `bash -c` prefix, a block `argv:` list, `raw`, `script`, `firewalld`, `iptables_state`, a `lineinfile` on `/etc/fstab`, a `copy` or `template` into `/etc/sysctl.d`, among others) are known gaps: a reviewer must read a new role's tasks.

## Fail closed

Each of these is `unprovable`, and each is tested:

- the list or the never-list is missing, empty, not JSON, not an object, not its schema, names a name twice, or is missing a section or field;
- the never-list holds no roles, a name that is not a role name, an entry without a class, a kind and a reason, a glob that leaves its role, a `provable` entry on a role that is not guarded, a provable glob of the kind `key`, or a service state other than stateful or stateless;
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
- `test_risk_class_host.py`: the per-host form on throwaway repositories. A role the host does not apply no longer blocks it and still blocks a host that applies it; a role reached only through a dependency or an include still blocks; each global path blocks every host; an unknown host, a host new in the range, a playbook or include that does not parse or leads outside the shared includes, a dynamic include, a dangling link, and a reader that fails or cannot decide are unprovable; a `pyproject.toml` at a role's top is empty unless a file the host applies names it or a task could take a role directory whole (five forms), and any other top file keeps the host-less class; a listed role added, removed or pulled in by a dependency is unprovable for the host (and a role the list does not name is not); each unfollowable form of the closed rule makes an unapplied role's change unprovable, each followed form does not, a change to how the playbook calls a listed role (vars, when, tags) is unprovable for that host, and such a host reads every role for paths outside `ansible/`; a failure in each step after the host is read is unprovable with its reason, in the library and in the program; the per-host class is never above the host-less class except by those refusals; the program's `--host` form.
- `test_return_never.py`: the real never-list (every role exists, every glob matches a file, the controller roles name their key files, `mx1_stack` is never); the classes of files; a new file in a guarded role is never; the kernel, database, volumes and stateful-image rules; the trailer on throwaway repositories; and `SabotageRules`, which breaks each of these rules in turn and shows its assertion red, then green on the real code.
- `test_return_never_equality.py` with `return_never_sample.json`: the class of a probe path of every role payload kind, and the host-less and eight per-host classes of each of the last 250 adjacent first-parent commit pairs of `main` at the time of recording (the changed paths that reach a host, and the roles each host applied then), recorded from the code before the never-list existed. The test judges them again and fails on any difference. `SabotageEquality` shows a dropped role, a relaxed role (guarded with everything provable, or ordinary), a dropped prefix and a new refusal each turn it red naming the role or path. Re-recording the sample is a change to the owner's approved list of what is returned, so the file is under `ansible/checks/`.
- `sabotage_risk_class.py`, run by `ansible-offline.yml`: every role, every installed tool, every kept path and every never-list prefix is written out, and the real lists must hold exactly them. Dropping any one from a copy of the list turns the matching assertion red, naming it. A planted link from a locked role to an outside file or directory turns red, naming the link, when the holder is dropped from the list or when the link reading is switched off, and is green on the real list. The real tree's linked files turn red, naming them, when the links are not read. The per-host form is broken four ways in `SabotagePerHost`, a class of `test_risk_class_host.py` (not of the sabotage module, whose test count `ansible-offline.yml` pins): scoping switched off, the dependency and include following switched off, the global guard switched off, a reader that reads nothing when it fails, each of which turns the matching assertion red naming the role, host or path, and the real code is green.
