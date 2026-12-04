import { beforeAll, describe, expect, it } from 'vitest';

import { type Created, installTenantsMocks, ofType, settle, TYPES } from './tenants.fixtures';

/**
 * The spool volume's size is the owner's choice: a stack-file number, read once at import.
 */

let created: Created[] = [];

beforeAll(async () => {
  created = installTenantsMocks({
    config: {
      'branchleft-hetzner-tenants:gwt1Enabled': 'true',
      'branchleft-hetzner-tenants:gwt1SpoolGb': '120',
    },
  });
  await import('./tenants.js');
  await settle();
});

describe('gw-t1 spool size', () => {
  it('takes the size from the stack file', () => {
    const volumes = ofType(created, TYPES.volume);
    expect(volumes).toHaveLength(1);
    expect(volumes[0]?.inputs.size).toBe(120);
  });
});
