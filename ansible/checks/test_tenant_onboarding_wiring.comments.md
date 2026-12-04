# Comment narrative for `test_tenant_onboarding_wiring.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-16)

```text
Tests that the tenant onboarding role is wired to app1, and that what it installs is what
tenant_compose calls.

tenant_compose calls its volume program at one fixed path and refuses to run unless that file is
executable. The tenant onboarding role installs the program. Three things must hold together: the
host's list in host_roles/app1.yml names the onboarding role, app1's playbook applies it, the
program it installs is the program tenant_compose calls, executable, and the register is
installed in the same directory as the program (the program refuses every slug otherwise). When
both roles are
applied, the onboarding role comes first, so the program exists before the compose role looks for
it.

The checks are plain functions over values. The real-tree tests read the real files; the
sabotage tests change one value in memory and require the named check to refuse it, so each
control is seen red and then green without editing a file.
```
