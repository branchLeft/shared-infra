# pulumi-compile-probe

Compiles a Pulumi project's entry point the way `pulumi preview` does, with no
Pulumi CLI, no stack and no credentials: `node scripts/pulumi-compile-probe.ts
<project-dir>`, run after `pnpm install` in that project. It prints one JSON
line (project, entry, the TypeScript version Pulumi picked, bytes emitted) and
exits non-zero if the compile throws.

It reads `tsutils.js` from the project's installed `@pulumi/pulumi` to choose
the `typescript` and `ts-node` exactly as `cmd/run/run.js` does, registers
ts-node with the same options, and compiles the `main` file of the project's
`package.json`. That depends on a Pulumi-internal file; if a `@pulumi/pulumi`
upgrade moves it, the probe fails loudly and is the thing to update.

Used by `hetzner/pulumiCompile.test.ts`. Tracked in workspace issue 4703.
