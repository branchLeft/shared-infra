# risk_class: routine, high-risk or empty, by one reviewed list

`risk_class.py <older-commit> <newer-commit>` prints one of three classes on its first line:

- `high-risk`: a path that can reach a host is high-risk. Each deciding path follows, indented by two spaces, with the rule that matched it.
- `routine`: a path can reach a host, and none is high-risk.
- `empty`: no path in the range can reach a host.

It exits 0 for any of the three. It exits 2, printing `high-risk` first, only for a usage error. It is not wired into any workflow.

## The list

`ansible/checks/risk_class.json` (schema 2) is the only home of the rules. The program reads it from the checkout that runs it, which is the reviewed copy. A change to the list is itself high-risk (a `risk_class` entry), so it cannot pass a range as routine. Its parts:

- `lock_out_roles`: any path in these roles is high-risk.
- `data_roles`: any path in these roles is high-risk.
- `role_routine_dirs`: in every other role, only changes under these directories are routine. A change to tasks, handlers or meta, or a top-level file of a role, or a new role, is high-risk. These can add a unit, package, user, key, firewall rule, mount or kernel setting.
- `installed_tools`: the files under `ansible/tools/` that a host reads. Each is high-risk. Every other path under `ansible/tools/` is not host-reaching.
- `high_risk_prefixes`: paths under these prefixes are high-risk, each with its rule.
- `routine_prefixes`, `routine_paths`: the only `ansible/` paths outside roles that are routine.
- `not_host_reaching`: the kinds a host never applies. A path of one of these kinds is dropped before the class is decided. The kinds are named in the file: the prefixes `docs/`, `ansible/checks/`, `ansible/tools/` and `.github/`; the suffix `.md`; the directory names `molecule` and `tests`; the name prefix `test_`. `keep` lists the exceptions that stay, which are the list and its check, the trigger program, and the release workflows (`ansible-delivery.yml`, `ci.yml`, `publish-edge-caddy.yml`, `publish-hetzner-host.yml`).

A range whose paths are all dropped is `empty`.

## Fail closed

Each of these is high-risk, and each is tested:

- the list is missing, empty, not JSON, not an object, not schema 2, or missing a section or field;
- a role list is empty or holds a name that is not a role name;
- `installed_tools` is empty or holds a path outside `ansible/tools/`;
- a prefix entry lacks a prefix or a rule;
- a path is malformed (absolute, `..`, empty segment, backslash), and a malformed path is never dropped;
- a path under `ansible/` is of no routine kind;
- a role directory does not exist at the older commit (new role);
- a revision is not a commit, or git fails.

A rename arrives as its old and new path, and a deletion as its path, because git runs with `--no-renames`.

## References into ansible/tools/

The scan reads every host-reaching file under `ansible/roles/`, `ansible/playbooks/` and `ansible/patterns/` (the same drop rules apply, so molecule, tests, docs and comment lines are not read). Each reference to a path under `ansible/tools/` must then resolve to a file that is on `installed_tools`. A reference that names a directory, names nothing, or cannot be resolved (a variable in the path, `..`, or a missing file) is a problem. So is a file that is read but not on the list. The real tree has no problem.

## Tests

- `test_risk_class.py`: the real list names only existing roles; a change in each listed role is high; the classifier without git; the three classes; each fail-closed case; the reference scanner on fixture trees; and the git front end on throwaway repositories.
- `sabotage_risk_class.py`, run by `ansible-offline.yml`: three roles of two kinds (two lock-out, one data) must be guarded by the real list; dropping a role from a copy turns the assertion red naming it. Dropping an installed tool from a copy turns the reference assertion red naming the file. A planted whole-directory reference in a fixture tree turns it red as a directory reference.

The sabotage was also run by hand on the real list: `ci_jump`, `backup_worker` and `tunnel_account` were each removed in turn, and `ansible/tools/seed_host_inputs.py` was removed from the installed list. Each made the assertion red naming the role or file; restoring each made it green again.
