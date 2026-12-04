// pnpm hook shared by every Pulumi project that is on TypeScript 7 (hetzner/,
// mail/): gives @pulumi/pulumi its own TypeScript 5.9.3 instead of the
// project's TypeScript 7.
//
// Why. `pulumi preview` compiles the program with the ts-node 7.0.1 that
// @pulumi/pulumi bundles, and ts-node drives the TypeScript compiler through
// its JavaScript API (`ts.sys`, `ts.createProgram`). TypeScript 7 is the native
// compiler and no longer exports that API, so Pulumi's own compile step threw
// `Cannot read properties of undefined (reading 'readFile')` before any
// provider call. @pulumi/pulumi declares `typescript: >= 3.8.3 < 7` as an
// optional peer and picks up whatever `typescript` sits next to it, so
// without this hook pnpm hands it the project's 7.0.2 (workspace
// branchLeft/workspace#4703).
//
// What it does. Pulumi's `typescript` becomes an ordinary dependency pinned to
// the same 5.9.3 the scanner in hetzner/ already uses (`typescript-5`), living
// in the virtual store beside @pulumi/pulumi only. The project's own
// `typescript` (7.0.2: `tsc`, the editor, the typecheck gate) is untouched.
//
// Drop it when @pulumi/pulumi supports TypeScript 7 (its peer range is still
// `< 7` at 3.279.0); the guards are scripts/test_pulumi_typescript5_hook.py and
// hetzner/pulumiCompile.test.ts.
//
// Loaded by `pnpmfile:` in each project's pnpm-workspace.yaml. Node strips the
// types natively, so keep this file to erasable syntax (no enums, no
// parameter properties).

interface Manifest {
  name: string;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
}

export const hooks = {
  readPackage(pkg: Manifest): Manifest {
    if (pkg.name === '@pulumi/pulumi') {
      delete pkg.peerDependencies?.['typescript'];
      delete pkg.peerDependenciesMeta?.['typescript'];
      pkg.dependencies = { ...pkg.dependencies, typescript: 'npm:typescript@5.9.3' };
    }
    return pkg;
  },
};
