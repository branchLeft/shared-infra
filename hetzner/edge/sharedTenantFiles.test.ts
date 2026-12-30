import { describe, expect, it } from 'vitest';

import { SHARED_TENANT_ABUSE_CONTACT, SHARED_TENANT_FILES } from './sharedTenantFiles';

describe('the abuse contact on the shared tenant domain', () => {
  it('is the abuse role mailbox, pinned so a change to it is a deliberate one', () => {
    expect(SHARED_TENANT_ABUSE_CONTACT).toBe('abuse@branchleft.co.uk');
  });

  it('is on branchleft.co.uk, a domain the estate controls', () => {
    expect(SHARED_TENANT_ABUSE_CONTACT).toMatch(/^[a-z][a-z0-9._-]*@branchleft\.co\.uk$/);
  });

  it('is the Contact line of the served security.txt, and is named once by the notice in each file', () => {
    const files = SHARED_TENANT_FILES['sites-tenant-signals'] ?? [];
    const security = files.find((file) => file.path === '/.well-known/security.txt');
    expect(security?.body).toContain(`Contact: mailto:${SHARED_TENANT_ABUSE_CONTACT}\n`);
    for (const file of files) {
      // The notice names it once in every file; security.txt names it again in its Contact line.
      const expected = file.path === '/.well-known/security.txt' ? 2 : 1;
      expect(file.body.split(SHARED_TENANT_ABUSE_CONTACT).length - 1).toBe(expected);
    }
  });
});

describe('the served text files on the shared tenant domain', () => {
  const files = SHARED_TENANT_FILES['sites-tenant-signals'] ?? [];
  const robots = files.find((file) => file.path === '/robots.txt');
  const security = files.find((file) => file.path === '/.well-known/security.txt');

  it('end each body with a newline', () => {
    for (const file of files) {
      expect(file.body.endsWith('\n')).toBe(true);
    }
  });

  it('carry the notice comment lines unchanged, in the same order, at the top of both', () => {
    const notice = (robots?.body ?? '').split('\n').filter((line) => line.startsWith('#'));
    expect(notice.length).toBeGreaterThan(0);
    for (const file of files) {
      expect(file.body.split('\n').slice(0, notice.length)).toEqual(notice);
    }
    expect(security?.body.split('\n').slice(0, notice.length)).toEqual(notice);
  });
});
