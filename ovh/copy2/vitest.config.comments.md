# Comments moved from `vitest.config.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export default defineConfig(`)

```text
`node`, and coverage scoped to this package's own top-level modules: the
shared default globs `src/` and `app/`, neither of which exists in a flat
Pulumi program. `index.ts` only reads stack config and calls `declare`, so
it is excluded; `program.test.ts` imports it under mocks to prove the wiring.
```
