# Comments moved from `pulumi-compile-probe.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `import { readFileSync, realpathSync } from 'node:fs';`)

```text
Compiles a Pulumi project's entry point the way `pulumi preview` does, with
no Pulumi CLI, no stack and no credentials. The reasoning is in
pulumi-compile-probe.md beside this file.

Usage: node scripts/pulumi-compile-probe.ts <project-dir>

Node strips the types of this file natively, so it stays within erasable
syntax and imports only node: modules.
```
