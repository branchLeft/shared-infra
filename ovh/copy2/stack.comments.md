# Comments moved from `stack.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export function buildStack(`)

```text
Runs both guards, then registers users, S3 credentials, user policies and
buckets from the stack config. Nothing is registered until every guard has
passed, and every resource carries the allowed project id explicitly so none
of them falls back to the environment variable.
```
