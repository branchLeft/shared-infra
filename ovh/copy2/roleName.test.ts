import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { OBJECT_STORE_ROLE } from './stack';

/**
 * The provider rejects a role name it does not list: the ovh provider's User resource
 * resolves roleNames against the project's roles and fails the create when one is unknown.
 * The lock probe's run of 22 Nov failed on exactly that. Read the valid names from the
 * provider's own documentation, the copy in the installed package, so a typo cannot pass.
 */
const PROVIDER_DOC = join(
  __dirname,
  'node_modules',
  '@ovhcloud',
  'pulumi-ovh',
  'cloudproject',
  'user.d.ts'
);

describe('OBJECT_STORE_ROLE', () => {
  it('is one of the role names the provider lists for a user', () => {
    const doc = readFileSync(PROVIDER_DOC, 'utf8');
    const listed = doc
      .split('\n')
      .map((line) => line.match(/^\s*\*\s+-\s+(\S+)\s*$/)?.[1])
      .filter((name): name is string => name !== undefined);
    expect(listed.length).toBeGreaterThan(5);
    expect(listed).toContain(OBJECT_STORE_ROLE);
  });
});
