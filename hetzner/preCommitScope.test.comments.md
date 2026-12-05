# Comments moved from `preCommitScope.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const root = __dirname;`)

```text
The commit hook runs `pnpm run test` with PRE_COMMIT=1 (set by the pre-commit
framework), and CI runs the same script without it. The script excludes the
Docker-backed suites only on the hook path. This test pins both halves: a
suite that starts a container must stay out of the hook's collection, and
must stay in CI's. It asks vitest which files it would collect (`list
--filesOnly` imports nothing), so it does not start a container itself.
```
