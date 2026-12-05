import { defineStandardTest } from '@branchleft/vitest-config';
import { defineConfig } from 'vitest/config';

/** See vitest.config.comments.md, block 1. */
export default defineConfig(
  defineStandardTest({
    environment: 'node',
    coverageInclude: ['*.ts'],
    coverageExclude: [
      '**/*.test.ts',
      '**/*.fixtures.ts',
      '**/*.d.ts',
      'vitest.config.ts',
      'index.ts',
    ],
  })
);
