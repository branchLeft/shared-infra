# Comment narrative for `test_host_baseline_matches_scripts.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
host_baseline's files are the bytes the provisioning scripts wrote on the hosts they built.

The scripts 00-harden-ssh.sh, 10-harden-updates-fail2ban.sh and 20-install-docker.sh built the
baseline on edge1, edget and db1. The role converges the same state from its own copies of the
files, so each copy must equal the heredoc the script writes, byte for byte, and the Docker apt
line the template renders must equal the line the script writes for amd64 on trixie. Without this
test the role's README claim that the two agree is only a claim. Each pin is red on a sabotaged
copy and green on the copy left alone.
```

## Block 2 (source lines 169-178)

```text
Return whether the role's ignoreip assert would refuse, evaluated by Ansible's templar.

The variables are the role's defaults with `case` laid over them, as the role sees them, and
`drop` removed. The task's `when` is evaluated first: a false `when` skips the task, so it
refuses nothing. Each `that` item is then evaluated, and the task fails on the first that is
false or that cannot be evaluated (an undefined variable fails the play too).

Raises:
    AssertionError: the task file holds no ignoreip assert, or more than one.
```

## Block 3 (source lines 255-261)

```text
The mx1 jail is the mail script's jail: no ignoreip line, and the opt-out writes that.

The mail host's scripts wrote the jail with no ignore list and the sshd drop-in as 99-.
The role writes the same bytes as 01-, so mx1 holds an identical duplicate it keeps (the
accepted duplicate is left in place). Each pin is red on a sabotaged template or task and
green on the copy left alone.
```
