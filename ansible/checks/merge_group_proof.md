# merge_group_proof.py: whether the merge queue ran the Ansible workflow on a commit

The merge queue runs the lint and the unit tests only, so a queue run proves nothing about the
containers. `merge_group_proof.judge` answers `tested=true` only for a run that has all of:

- the workflow `.github/workflows/ansible.yml`, the event `merge_group`, the pushed commit as head;
- a head branch that starts with `gh-readonly-queue/`;
- the status `completed` and the conclusion `success`.

The event is judged here and is never narrowed by the API's own `event` filter, because after a
squash queue main carries a green push run of the same commit under the same check name, from a
job with no diff. A check name, or any success on the commit, is not proof. A merge that skipped
the queue has no queue run, so it gets `tested=false`. An unreadable, truncated or malformed
answer is `false` too.

Nothing calls this module in a pipeline now. The push delivery that read its answer (the
`delivery_prepare.py` step of the reusable workflow's discover job) is removed, and the release
workflow's delivery call passes no skip input and no merge-group check name (`check_delivery.py`,
`RELEASE_INPUT_KEYS`). The module and its tests remain in the tree.

After a lock-file merge (for example Dependabot), dispatch the Ansible workflow, because the
venv cache stays cold until the Monday sweep.

Named limit: that only an org-admin pull-request bypass can skip the queue comes from the org
ruleset standard. The ruleset's bypass list could not be read with the App tokens, so the owner
should confirm it from the owner's view.
