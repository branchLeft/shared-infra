# pulumiCompile.test

`pulumi preview` compiles the program with the ts-node 7.0.1 that
`@pulumi/pulumi` bundles. That ts-node drives the TypeScript compiler through
its JavaScript API, which TypeScript 7 (the native compiler) no longer exports,
so with `typescript` 7.0.2 beside it every preview and apply failed with
`Cannot read properties of undefined (reading 'readFile')` before any provider
call. Nothing else in the suite compiles through Pulumi: the vitest run
transpiles with its own tooling and `tsc --noEmit` uses TypeScript 7 directly.
The plan jobs that would have shown it were skipped on the change that moved
this project to TypeScript 7.

This test runs `scripts/pulumi-compile-probe.ts`, which loads ts-node and
TypeScript the way `@pulumi/pulumi`'s own `cmd/run/run.js` does, registers
ts-node with the same options, and compiles and type-checks `index.ts` in the
project's program without executing it. It needs no Pulumi CLI, no stack and
no credentials. It fails if the compile throws and if the compiler Pulumi picked
is TypeScript 7 or later.

The fix it guards is `pulumi-typescript5.pnpmfile.ts` at the repository root,
named by `pnpmfile:` in this directory's `pnpm-workspace.yaml`. The same probe
runs for `mail/` where that project's CI job installs it; the static half of
the guard, for both projects, is `scripts/test_pulumi_typescript5_hook.py`.

Tracked in workspace issue 4703.
