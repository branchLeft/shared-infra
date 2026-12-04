# Comment narrative for `test_ci_login_enrolled_hosts.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Pins: ci_login is wired on dbt1 and appt1 as on edge1, after egress_nat.

The full role-list pin in test_check_host_roles.py covers the hosts it names; dbt1 and appt1 are
not among them. This test holds the two new hosts to the same wiring: the role is in the host's
playbook and in its host-roles list, and comes after egress_nat and before the deploy roles. Each
pin runs red on a sabotaged playbook and green once it is put back.
```
