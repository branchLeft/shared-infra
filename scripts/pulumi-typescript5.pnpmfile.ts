// pnpm hook shared by every Pulumi project on TypeScript 7 (hetzner/, mail/):
// gives @pulumi/pulumi its own TypeScript 5.9.3. The reasons and the drop
// condition are in pulumi-typescript5.pnpmfile.md, beside this file.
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
