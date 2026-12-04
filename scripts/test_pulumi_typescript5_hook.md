# test_pulumi_typescript5_hook.py

Pins the fix for workspace issue 4703 from the repository's files alone. With
TypeScript 7 next to it, `@pulumi/pulumi`'s bundled ts-node crashes on every
`pulumi preview` and `pulumi apply` (it needs the JavaScript compiler API
TypeScript 7 dropped). `pulumi-typescript5.pnpmfile.ts` gives `@pulumi/pulumi`
its own TypeScript 5.9.3 and leaves the project's `typescript` at 7 for `tsc`.

For `hetzner/` and `mail/` the test requires: the hook file exists; the
project's `pnpm-workspace.yaml` names it; the lockfile records it; the
lockfile's `@pulumi/pulumi` snapshot depends on `typescript` 5.9.3 and has no
optional TypeScript; and the project's own `typescript` is still 7.

The runtime half, which compiles `index.ts` through Pulumi's own path, is
`hetzner/pulumiCompile.test.ts` and `scripts/pulumi-compile-probe.ts`.
