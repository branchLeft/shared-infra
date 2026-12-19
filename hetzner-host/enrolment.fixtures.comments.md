# Comments moved from `enrolment.fixtures.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `function productionSignerKey(): string {`)

```text
GitHub's public signing key for commits it makes, read from edge1's trust file, the one place
the signer allowlist lives, so the tests check the key the first boot will really be given
and not a copy.
```
