# Comments moved from `test_pulumi_typescript5_hook.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `import pathlib`)

```text
Guard the TypeScript that @pulumi/pulumi compiles with, from the lockfiles.

hetzner/ and mail/ run on TypeScript 7, which ts-node (bundled in
@pulumi/pulumi) cannot drive. pulumi-typescript5.pnpmfile.ts gives
@pulumi/pulumi its own TypeScript 5.9.3, named by `pnpmfile:` in each project's
pnpm-workspace.yaml and recorded in its pnpm-lock.yaml. This test reads those
files, so it needs no node_modules and runs wherever the repository does.
See test_pulumi_typescript5_hook.md.
```
