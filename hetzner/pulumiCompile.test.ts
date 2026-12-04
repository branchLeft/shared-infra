import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * Compiles this project's `index.ts` the way `pulumi preview` does, through the
 * ts-node and TypeScript that @pulumi/pulumi picks. A TypeScript the bundled
 * ts-node cannot drive makes every preview and apply fail before a provider is
 * called; the reasoning is in pulumiCompile.test.md beside this file.
 */

const projectDir = resolve(__dirname);
const probe = join(projectDir, '..', 'scripts', 'pulumi-compile-probe.ts');

interface ProbeResult {
  compiler: string;
  entry: string;
  emittedBytes: number;
}

describe('the Pulumi compile path', () => {
  it('compiles index.ts with a TypeScript that ts-node can drive', () => {
    let stdout: string;
    try {
      stdout = execFileSync(
        process.execPath,
        ['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON', probe, projectDir],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
      );
    } catch (error) {
      const stderr = (error as { stderr?: string }).stderr ?? String(error);
      throw new Error(`Pulumi's compile path failed for ${projectDir}:\n${stderr}`);
    }

    const result = JSON.parse(stdout) as ProbeResult;
    expect(result.entry).toBe(join(projectDir, 'index.ts'));
    expect(result.emittedBytes).toBeGreaterThan(0);
    // TypeScript 7 has no JavaScript compiler API; 5.x does.
    expect(Number(result.compiler.split('.')[0])).toBeLessThan(7);
  }, 120_000);
});
