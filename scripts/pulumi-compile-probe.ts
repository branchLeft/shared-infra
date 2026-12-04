// Compiles a Pulumi project's entry point the way `pulumi preview` does, with
// no Pulumi CLI, no stack and no credentials. The reasoning is in
// pulumi-compile-probe.md beside this file.
//
// Usage: node scripts/pulumi-compile-probe.ts <project-dir>
//
// Node strips the types of this file natively, so it stays within erasable
// syntax and imports only node: modules.
import { readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';

interface TypeScriptApi {
  readonly version: string;
}

interface TsNodeService {
  compile(code: string, fileName: string): string;
}

interface TsNode {
  register(options: Record<string, unknown>): TsNodeService;
}

interface PulumiTsUtils {
  typeScriptRequireStrings(): { tsnodeRequire: string; typescriptRequire: string };
  loadTypeScriptCompilerOptions(tsConfigPath: string): Record<string, unknown>;
}

const projectDir = resolve(process.argv[2] ?? '.');
process.chdir(projectDir);

// The same package copy the language host runs: the project's own install, with
// symlinks resolved, because Node resolves `typescript` from the real path.
const pulumiDir = realpathSync(join(projectDir, 'node_modules', '@pulumi', 'pulumi'));
const fromPulumi = createRequire(join(pulumiDir, 'cmd', 'run', 'run.js'));

// Both are what cmd/run/run.js calls before it registers ts-node.
const tsutils = fromPulumi('../../tsutils.js') as PulumiTsUtils;
const { tsnodeRequire, typescriptRequire } = tsutils.typeScriptRequireStrings();
const typescript = fromPulumi(typescriptRequire) as TypeScriptApi;
const tsnode = fromPulumi(tsnodeRequire) as TsNode;

// run.js's non-ESM branch, for a project whose package.json has no
// `"type": "module"`. `compilerOptions` is the project's own tsconfig block,
// spread over Pulumi's defaults, exactly as run.js does.
const service = tsnode.register({
  compiler: typescriptRequire,
  transpileOnly: undefined,
  project: 'tsconfig.json',
  skipProject: false,
  compilerOptions: {
    target: 'ES2020',
    module: 'nodenext',
    moduleResolution: 'nodenext',
    sourceMap: 'true',
    ...tsutils.loadTypeScriptCompilerOptions('tsconfig.json'),
  },
});

// The entry point named by package.json `main`, compiled and type-checked in
// the project's own program, never executed: running it would construct
// resources and needs a Pulumi engine.
const manifest = JSON.parse(readFileSync('package.json', 'utf8')) as { main?: string };
const entry = resolve(manifest.main ?? 'index.ts');
const output = service.compile(readFileSync(entry, 'utf8'), entry);

process.stdout.write(
  `${JSON.stringify({ project: projectDir, entry, compiler: typescript.version, emittedBytes: output.length })}\n`
);
