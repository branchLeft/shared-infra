import { describe, expect, it } from 'vitest';

import { OBJECT_STORE_ROLE } from './stack';

/**
 * Role names copied from the provider's own docs, `role_names` in
 * https://github.com/ovh/terraform-provider-ovh/blob/v2.22.0/docs/resources/cloud_project_user.md
 * The generated Pulumi `user.d.ts` is not the source: it camel-cases these names, and the
 * provider refuses the camel-cased form.
 */
const PROVIDER_ROLES: readonly string[] = [
  'administrator',
  'ai_training_operator',
  'ai_training_read',
  'authentication',
  'backup_operator',
  'compute_operator',
  'image_operator',
  'infrastructure_supervisor',
  'key-manager_operator',
  'key-manager_read',
  'load-balancer_operator',
  'network_operator',
  'network_security_operator',
  'objectstore_operator',
  'volume_operator',
];

describe('OBJECT_STORE_ROLE', () => {
  it('is one of the role names the provider lists', () => {
    expect(PROVIDER_ROLES).toContain(OBJECT_STORE_ROLE);
  });

  it('is written as the provider writes it: lower-case with underscores', () => {
    expect(OBJECT_STORE_ROLE).toMatch(/^[a-z]+(_[a-z]+)+$/);
  });
});
