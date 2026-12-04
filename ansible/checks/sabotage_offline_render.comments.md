# Comment narrative for `sabotage_offline_render.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
Red-then-green proof that offline_render.py catches what it claims (run by ansible-offline.yml).

A temporary copy of the tree gets planted defects (scenario 1 to scenario 6, and scenario 9), and one run must exit 1
and name each by host, role and output; the clean copy must exit 0. scenario 7 plants a sentinel in a
rendered line and requires it in no captured output, then removes each of the two layers that
keep it out and shows the leak the test looks for is real. scenario 8 puts secret-looking values in the
environment and requires a template that reads them to render empty. A tool the test needs
(docker, visudo, ssh-keygen) that is missing fails the test: a proof that cannot run is not one.
Named sabotage_* so the lint job's test_*.py discovery does not run its minutes of Ansible.
```
