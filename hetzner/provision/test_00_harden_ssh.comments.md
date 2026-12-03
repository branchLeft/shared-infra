# Comment narrative for `test_00_harden_ssh.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-15, module docstring body)

```text
This is the check that decides whether a freshly created host is considered
hardened, and a false failure here aborts the base run sequence before the three
scripts that install unattended upgrades, fail2ban, Docker and the deploy
tooling ever run -- so its pass/fail behaviour is covered directly rather
than only smoke-tested by a real provisioning run.

The script itself talks to the live `sshd` and `systemctl` and writes into
`/etc/ssh/sshd_config.d/`, none of which a test process may do. Both are
substituted: `sshd` and `systemctl` are replaced by fakes earlier on `PATH`,
and the drop-in path is redirected by passing it as the script's first
argument. A decoy `DROPIN` environment variable is set on every run to prove
the script no longer reads one.
```
