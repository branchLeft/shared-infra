# Comments moved from `vitest.config.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export default defineConfig(`)

```text
`node`, and coverage scoped to this package's own top-level modules: the
flat `host.ts`, `firewalls.ts`, `cloudInit.ts`, `addressPlan.ts` set that
makes up the whole published package. `index.ts` is a re-export barrel with
no logic of its own, excluded for the reason `@branchleft/vitest-config`'s
own default does not assume one: a barrel counted at 0% is misleading
coverage, not missing coverage.
```
