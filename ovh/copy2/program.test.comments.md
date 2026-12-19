# Comments moved from `program.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const PROJECT = '0123456789abcdef0123456789abcdef';`)

```text
`index.ts` under the mock runtime: the stack config it reads is the real
path from the committed probe stack file to the guards. A program that
stopped calling `buildStack`, or read the wrong config key, would pass every
unit test of the guards and refuse nothing.
```
