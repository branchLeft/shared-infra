# Comment narrative for `test_deploy_tooling_links.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
Checks that bind the deploy_tooling role to the programs and scripts it must agree with.

The role installs four programs: two read from `hetzner/provision/`, the single home of each
(the role holds no copy and no link of them), and the policy program and its unit, which the
role holds in its own `files/` (the targets that say `home: role`). Two hand-run scripts
install the same paths until they are retired, so the role's paths and modes must match what
those scripts install, and the role's README carries no hostname or address (ANS-14). Each
check is a function that returns the problems it found, so the tests run it on the real tree
(no problems) and on a broken fixture (the problem).
```
