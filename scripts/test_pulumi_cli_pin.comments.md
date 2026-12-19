# Comments moved from `test_pulumi_cli_pin.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Pin test: every `Install Pulumi CLI` step names one exact Pulumi CLI version.

pulumi/actions is pinned by commit, but without `with: pulumi-version` the CLI it downloads is
whatever release resolves that day, so a plan or apply can change with no change in this repo.
This test reads every workflow under .github/workflows and fails when a step installs the CLI without the input, or when the input is not one exact version, or
when two steps name different versions. Dependabot does not bump this string; the version is
decided by the owner and changed here in one place per workflow.
```
