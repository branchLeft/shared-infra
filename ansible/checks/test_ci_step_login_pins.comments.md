# Comment narrative for `test_ci_step_login_pins.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-13)

```text
Pins on the ci_step_login role: the step account can run one command and hold one key, and
the owner's values for ops1 are the key and the step list the sender expects.

The role carries its own copy of the ed25519 key shape (the sudoers_and_keys pattern is not
called, so the role imports no pattern) and of the trigger program's path (pull_trigger owns it).
Each pin is shown red on a sabotaged copy of the files it reads, and green again once the file is
put back. Nothing here runs ssh or sudo: the sudo half runs in the role's container scenario.

The sender is ansible-gated-step.yml in the workflows repository. It sends
`ssh -- USER@HOST "SHA STEP WORD"` as a step account named `[a-z_][a-z0-9_-]{0,31}`, and judges the
step against the `pull_trigger_steps` list of the host's inventory file. The shapes it enforces are
copied below, so the step list of ops1 cannot hold an entry the sender would refuse to send.
```

## Block 2 (source lines 97-104)

```text
One variable of the role's vars, with the names it holds filled in from the same file.

Every name a value refers to is plain text, so one pass of the template engine is the whole
of what Ansible would do.

Raises:
TypeError: the variable is not text.
```
