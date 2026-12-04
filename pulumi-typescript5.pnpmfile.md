# pulumi-typescript5.pnpmfile

`pulumi-typescript5.pnpmfile.ts` is a pnpm hook shared by the Pulumi projects
on TypeScript 7 (`hetzner/`, `mail/`). It gives `@pulumi/pulumi` its own
TypeScript 5.9.3.

## Why

`pulumi preview` compiles the program with the ts-node 7.0.1 that
`@pulumi/pulumi` bundles, and ts-node drives the TypeScript compiler through
its JavaScript API (`ts.sys`, `ts.createProgram`). TypeScript 7 is the native
compiler and no longer exports that API, so Pulumi's own compile step threw
`Cannot read properties of undefined (reading 'readFile')` before any provider
call. `@pulumi/pulumi` declares `typescript: >= 3.8.3 < 7` as an optional peer
and picks up whatever `typescript` sits next to it, so without this hook pnpm
hands it the project's 7.0.2.

## What it does

Pulumi's `typescript` becomes an ordinary dependency pinned to the same 5.9.3
the scanner in `hetzner/` already uses (`typescript-5`), living in the virtual
store beside `@pulumi/pulumi` only. The project's own `typescript` (7.0.2:
`tsc`, the editor, the typecheck gate) is untouched.

## Drop condition

Drop it when `@pulumi/pulumi` supports TypeScript 7 (its peer range is still
`< 7` at 3.279.0). The guards are `scripts/test_pulumi_typescript5_hook.py`
and `hetzner/pulumiCompile.test.ts`.

## Checksum

Editing the hook changes `pnpmfileChecksum` in `hetzner/pnpm-lock.yaml` and
`mail/pnpm-lock.yaml`; both must be refreshed in the same change.
