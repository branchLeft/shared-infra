# risk_class: routine or high-risk, by one reviewed path list

`risk_class.py <older-commit> <newer-commit>` prints `routine` or `high-risk` on its first line.
For `high-risk` it then prints each deciding path and the rule that matched it, indented by two
spaces. It exits 0 for either class. It exits 2, printing `high-risk` first, only for a usage
error. It is not wired into any workflow.

## The list

`ansible/checks/risk_class.json` is the only home of the rules. The program reads it from the
checkout it runs in, which is the reviewed copy. A change to the list is itself high-risk (a
`risk_class` prefix), so it cannot pass a range as routine. Its parts:

- `lock_out_roles`: any path in these roles is high-risk.
- `data_roles`: any path in these roles is high-risk.
- `role_routine_dirs`: in every other role, only changes under these directories are routine.
  Anything else in a role (tasks, handlers, meta, README, or a new role) is high-risk, because it
  can add a unit, package, user, key, firewall rule, mount or kernel setting.
- `high_risk_prefixes`: paths under these prefixes are high-risk, each with its rule.
- `routine_prefixes`, `routine_paths`: the only `ansible/` paths outside roles that are routine.

Paths outside `ansible/` are routine unless a high prefix names them.

## Choices where the layout was ambiguous

The stricter reading was taken each time:

- Playbooks are all of `ansible/playbooks/`. Host inventory structure is all of
  `ansible/inventories/`.
- The release path is all of `.github/`, not only `ansible-delivery.yml`.
- The host trigger program is the whole `pull_trigger` role, which is also a lock-out role.
- `ansible/patterns/`, `ansible/owner_vars/`, `ansible/trust/` and `ansible/tools/` are high,
  because they reach hosts.
- Under `ansible/`, anything not named as routine is high. That includes the top-level
  `pyproject.toml` and `requirements*`, and `ansible/tests/`.
- `ansible/checks/risk_class*` (the list and this check) is high.

## Fail closed

Every one of these is high-risk, and each is tested:

- the list is missing, empty, not JSON, not an object, or missing a field;
- a role list is empty or holds a name that is not a role name;
- a prefix entry lacks a prefix or a rule;
- a path is malformed (absolute, `..`, empty segment, backslash);
- a path is under `ansible/` and of no routine kind;
- a role directory does not exist at the older commit (new role);
- a revision is not a commit, or git fails.

A rename arrives as its old and new path, and a deletion as its path, because git runs with
`--no-renames`.

## Tests

- `test_risk_class.py`: the real list names only existing roles; a change in each listed role is
  high and names it; the pure classifier without git; the fail-closed cases; and the git front end
  on throwaway repositories.
- `sabotage_risk_class.py`, run by `ansible-offline.yml`: three roles of two kinds (two lock-out,
  one data). Each must be guarded by the real list. With the role dropped from a copy of the list,
  the assertion goes red naming the role.

The sabotage was also run by hand on the real list: `ci_jump`, `backup_worker` and `tunnel_account`
were each removed in turn, the assertion went red naming the role, and the list was restored.
