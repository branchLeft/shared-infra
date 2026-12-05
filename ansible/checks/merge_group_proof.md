# merge_group_proof.py: whether the merge queue ran the Ansible workflow on a commit

The merge queue runs the lint and the unit tests only, so a queue run proves nothing about the
containers, and the delivery is the run that tests the merged tree in them. The delivery skips
its lint and Molecule re-run only when this proof is true and `delivery_select.py` found no
shard called for; `check_delivery.py` holds the input `skip-rerun-after-merge-group` at the
boolean `true`, and the reusable workflow applies the two conditions. `delivery_prepare.py`,
which the discover job of the reusable workflow runs (it is a step of a job that runs anyway,
not a job of its own), reads the runs of `ansible.yml` for the pushed commit and
`merge_group_proof.judge` answers `tested=true` only for a run that has all of:

- the workflow `.github/workflows/ansible.yml`, the event `merge_group`, the pushed commit as head;
- a head branch that starts with `gh-readonly-queue/`;
- the status `completed` and the conclusion `success`.

The event is judged here and is never narrowed by the API's own `event` filter, because after a
squash queue main carries a green push run of the same commit under the same check name, from a
job with no diff. A check name, or any success on the commit, is not proof. A merge that skipped
the queue has no queue run, so it gets `tested=false`. An unreadable, truncated or malformed
answer is `false` too. A false answer means the delivery re-tests, with the lint and the shards
the selection names, whatever the selection says.

`check_delivery.py` fixes the three inputs the delivery passes for this: `prepare-command`
(`ansible/checks/delivery_prepare.py`), `skip-rerun-after-merge-group` (the boolean `true`) and
`merge-group-check-name` (the gate job's name in `ansible.yml`, which the reusable workflow
reads only while the skip is on). It also allows the one call and no job before it: a job
before the call is a wait for a runner.

`check_delivery.py` also fixes the push route of both callers. The push list is the
`SSH_PUSH_HOSTS` secret of the `ansible-plan` environment (the owner creates it; the call names it
as `ssh_push_hosts: ${{ secrets.SSH_PUSH_HOSTS }}`, which GitHub replaces with the environment's
value; an unset secret is empty, and empty means every host is pulled). The `push-playbook` input is the one path
`PUSH_PLAYBOOK`, defined once in `check_delivery.py` and imported by `test_drift_caller.py`. The
release floor `MIN_RELEASE` is `v1.0.23`, the first release of `branchLeft/github-workflows` that
declares the per-host key maps (`ssh_host_check_keys` and, for the delivery, `ssh_host_apply_keys`)
as well as the push list: a call that passes a key the called workflow does not declare fails on
GitHub. The delivery reads `ssh_host_check_keys` (the `SSH_HOST_CHECK_KEYS` secret of the `ansible-plan`
environment, which the drift check runs in too, passed by name like every secret of the call) and
names `ssh_host_apply_keys` (the `SSH_HOST_APPLY_KEYS` secret of the `ansible-hosts` environment). Both are optional in the workflow: an unset secret is empty, and a
host with no entry keeps the shared key. The `environment` command reports `ssh_host_apply_keys`
missing from the environment's secrets, because a repository secret of that name would be readable
by every workflow on main without the approval. A
`push-dry-run-stub` is not an allowed input.

After a lock-file merge (for example Dependabot), dispatch the Ansible workflow, because the
venv cache stays cold until the Monday sweep.

Named limit: that only an org-admin pull-request bypass can skip the queue comes from the org
ruleset standard. The ruleset's bypass list could not be read with the App tokens, so the owner
should confirm it from the owner's view.
