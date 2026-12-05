# Comments moved from `projectGuard.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `describe('mailProjectServersIn', () => {`)

```text
What is not covered here is one line — handing `hcloud.getServers()` to
`checkServersResult` — because it needs a live token, which is the one thing
CI never has. Everything either side of it is: the decision itself, and the
shape-reading that feeds it.
```

## Block 2 (above `it('never repeats the other servers it was shown', () => {`)

```text
The list the guard is handed is the mail project's inventory, and a failed
preview is the kind of output that gets pasted into an issue. Only the
sentinel names — already public in this repository — may appear.
```

## Block 3 (above `describe('checkServersResult', () => {`)

```text
The seam between the provider's result shape and the decision. A guard that
reads the wrong field does not fail loudly — it passes everything, which is
indistinguishable from a correct guard right up until it matters.
```
