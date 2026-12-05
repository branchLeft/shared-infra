# Comment narrative for `test_deploy_verifier_coverage.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-17)

```text
Check that the deploy verifier is applied before every role that runs the deploy wrapper.

The deploy wrapper refuses a registered image unless the verifier and its pinned gh are on the host.
A host that runs the wrapper with no verifier refuses every registered deploy, so the role that
installs the verifier has to be applied on each such host, and before the first role that runs the
wrapper. This file holds that to three things:

  * the table of wrapper roles is complete: any other role that names the wrapper's path in its
    tasks, vars or defaults fails here until it is added to the table;
  * every playbook that applies a wrapper role applies deploy_verifier earlier in the same play, and
    exactly the listed wrapper hosts apply a wrapper role at all;
  * the paths the wrapper reads and the pins the role installs agree, and the pins sit in vars/
    where no caller can override them.

The role's pins are read from vars/main.yml. The wrapper's constants are read from
hetzner/provision/branchleft_deploy.py as text, so this test does not import the program.
```
