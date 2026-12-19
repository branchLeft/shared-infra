import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

/** See blackbox.test.comments.md, block 1. */
const CONFIG = readFileSync(join(__dirname, 'stack', 'blackbox', 'blackbox.yml'), 'utf8');

/** The module's own block, so an assertion cannot pass on a sibling's line. */
function moduleBlock(name: string): string {
  const start = CONFIG.indexOf(`  ${name}:`);
  expect(start, `module ${name} is absent`).toBeGreaterThan(-1);
  const rest = CONFIG.slice(start + 1);
  const next = rest.search(/\n {2}\w[\w-]*:\n/);
  return next === -1 ? rest : rest.slice(0, next);
}

const smtpBanner = moduleBlock('smtp_banner');
const tlsConnect = moduleBlock('tls_connect');

function expectPatterns(block: string): string[] {
  return [...block.matchAll(/- expect: '([^']*)'/g)].map((m) => m[1]);
}

describe('the mail probe modules', () => {
  /** See blackbox.test.comments.md, block 2. */
  it('rejects the incident signature: a connection that yields no banner', () => {
    const greeting = new RegExp(expectPatterns(smtpBanner)[0]);
    expect(greeting.test('')).toBe(false);
  });

  it('accepts a real ESMTP greeting', () => {
    const greeting = new RegExp(expectPatterns(smtpBanner)[0]);
    expect(greeting.test('220 mx1.branchleft.co.uk Stalwart ESMTP at your service')).toBe(true);
  });

  it('rejects a greeting that is not a 220', () => {
    const greeting = new RegExp(expectPatterns(smtpBanner)[0]);
    expect(greeting.test('421 Service not available')).toBe(false);
    expect(greeting.test('554 Transaction failed')).toBe(false);
    // A greeting is 220 specifically, so a pattern loose enough to take any
    // 2xx is wrong even though it still rejects the empty line above -- that
    // weaker form passed an earlier version of these assertions.
    expect(greeting.test('250 OK')).toBe(false);
    expect(greeting.test('221 Bye')).toBe(false);
  });

  /** See blackbox.test.comments.md, block 3. */
  it('reads the goodbye reply so the session closes without a reset', () => {
    const patterns = expectPatterns(smtpBanner);
    // Double quotes matter: YAML keeps a backslash literal inside single
    // quotes, so the single-quoted form sends six characters instead of a
    // CRLF-terminated command. Against a real server that is a malformed
    // command, and it reports success unless the reply is read.
    expect(smtpBanner).toContain('send: "QUIT\\r\\n"');
    expect(smtpBanner).not.toContain("send: 'QUIT");
    expect(new RegExp(patterns[patterns.length - 1]).test('221 Bye')).toBe(true);
  });

  /** See blackbox.test.comments.md, block 4. */
  it.each([
    ['smtp_banner', smtpBanner],
    ['tls_connect', tlsConnect],
  ])('%s pins the IP family rather than taking the ip6 default', (_n, block) => {
    expect(block).toMatch(/preferred_ip_protocol:\s*ip4/);
  });

  it('verifies the certificate on the implicit-TLS ports', () => {
    expect(tlsConnect).toMatch(/tls:\s*true/);
    expect(tlsConnect).toMatch(/insecure_skip_verify:\s*false/);
  });
});
