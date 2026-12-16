import * as pulumi from '@pulumi/pulumi';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { DEMO_DNS_TOKEN_VARIABLE } from './dnsZone';

/** See dns.guard.test.comments.md, block 1. */

interface Registered {
  type: string;
  name: string;
}

/** See dns.guard.test.comments.md, block 2. */
function promiseOf<T>(value: pulumi.Output<T>): Promise<T> {
  return (value as unknown as { promise(): Promise<T> }).promise();
}

/** See dns.guard.test.comments.md, block 3. */
async function drainRrsets(program: typeof import('./dns.js')): Promise<void> {
  await Promise.allSettled(
    program.zones.flatMap((built) => built.rrsets.map((rrset) => promiseOf(rrset.urn)))
  );
}

/** See dns.guard.test.comments.md, block 4. */
const GUARD_REJECTION =
  /addresses the .+ project, not the (demo-)?dns project|cannot see the firewall project-marker-(demo-)?dns/;
let unexpectedRejections: unknown[] = [];

function onUnhandledRejection(reason: unknown): void {
  const message = reason instanceof Error ? reason.message : String(reason);
  if (!GUARD_REJECTION.test(message)) {
    unexpectedRejections.push(reason);
  }
}

beforeEach(() => {
  unexpectedRejections = [];
  process.env[DEMO_DNS_TOKEN_VARIABLE] = 'test-demo-dns-token';
  process.on('unhandledRejection', onUnhandledRejection);
});

afterEach(() => {
  process.off('unhandledRejection', onUnhandledRejection);
  expect(unexpectedRejections).toEqual([]);
});

let scenario = 0;

const DNS_MARKER = { name: 'project-marker-dns' };
const DEMO_MARKER = { name: 'project-marker-demo-dns' };

/** Each project's token sees its own firewalls: the demo provider is told apart by its reference. */
async function loadWithFirewalls(
  firewalls: { name: string }[],
  demoFirewalls: { name: string }[] = [DEMO_MARKER]
) {
  const registered: Registered[] = [];
  pulumi.runtime.setMocks(
    {
      newResource(args: pulumi.runtime.MockResourceArgs) {
        registered.push({ type: args.type, name: args.name });
        return { id: `${args.name}-id`, state: args.inputs };
      },
      call(args: pulumi.runtime.MockCallArgs) {
        if (args.token === 'hcloud:index/getServers:getServers') return { servers: [] };
        if (args.token === 'hcloud:index/getFirewalls:getFirewalls') {
          return { firewalls: args.provider?.includes('demo-dns') ? demoFirewalls : firewalls };
        }
        return {};
      },
    },
    'branchleft-hetzner-dns',
    'test',
    false
  );
  scenario += 1;
  // @vite-ignore -- deliberately dynamic: each scenario needs its own copy of
  // the module, evaluated fresh against that scenario's mocks, not the
  // memoised export from a previous scenario in this same file.
  const program = (await import(
    /* @vite-ignore */ `./dns.js?guard-scenario=${scenario}`
  )) as typeof import('./dns.js');
  return { program, registered };
}

const zonesIn = (program: typeof import('./dns.js'), project: 'dns' | 'demo-dns') =>
  program.zones.filter((built) => built.project === project);

describe('dns.ts, wired to the project-marker guard', () => {
  it("refuses to build when the token shows another project's marker, not its own", async () => {
    const { program, registered } = await loadWithFirewalls([{ name: 'project-marker-demo-dns' }]);

    await expect(promiseOf(program.dnsOnlyProjectVerified)).rejects.toThrow(
      /addresses the demo-dns project, not the dns project/
    );
    // The zone's own name is derived from the guard's output (dns.ts), so a
    // rejected guard must make the zone resource itself unregisterable --
    // not just leave a sibling output unread.
    // Every zone in the project goes through the one guard, the second as much as the first.
    expect(zonesIn(program, 'dns')).toHaveLength(2);
    for (const built of zonesIn(program, 'dns')) {
      await expect(promiseOf(built.zone.urn)).rejects.toThrow(
        /addresses the demo-dns project, not the dns project/
      );
    }
    await drainRrsets(program);
    // The demo project's own token still sees only its own marker, so only
    // its zone is built.
    expect(
      registered.filter((r) => r.type.startsWith('hcloud:index/') && r.name.startsWith('try'))
        .length
    ).toBeGreaterThan(0);
    expect(
      registered.filter((r) => r.type.startsWith('hcloud:index/') && !r.name.startsWith('try'))
    ).toEqual([]);
  });

  it('refuses to build when no project marker is visible at all', async () => {
    const { program, registered } = await loadWithFirewalls([]);

    await expect(promiseOf(program.dnsOnlyProjectVerified)).rejects.toThrow(
      /cannot see the firewall project-marker-dns/
    );
    expect(zonesIn(program, 'dns')).toHaveLength(2);
    for (const built of zonesIn(program, 'dns')) {
      await expect(promiseOf(built.zone.urn)).rejects.toThrow(
        /cannot see the firewall project-marker-dns/
      );
    }
    await drainRrsets(program);
    expect(
      registered.filter((r) => r.type.startsWith('hcloud:index/') && !r.name.startsWith('try'))
    ).toEqual([]);
  });

  it("builds normally when the token shows the dns project's own marker", async () => {
    const { program, registered } = await loadWithFirewalls([DNS_MARKER]);

    await expect(promiseOf(program.dnsOnlyProjectVerified)).resolves.toBe(true);
    await expect(promiseOf(program.zones[0].zone.urn)).resolves.toMatch(/branchleft-co-uk/);
    await expect(promiseOf(program.zones[1].zone.urn)).resolves.toMatch(/publicpress-co-uk/);
    await expect(promiseOf(program.zones[2].zone.urn)).resolves.toMatch(/trypublicpress-co-uk/);
    expect(registered.filter((r) => r.type === 'hcloud:index/zone:Zone')).toHaveLength(3);
  });
});

describe('dns.ts, wired to the demo-dns project guard', () => {
  it("refuses the demo zone when its token shows the dns project's marker, not its own", async () => {
    const { program, registered } = await loadWithFirewalls([DNS_MARKER], [DNS_MARKER]);

    await expect(promiseOf(program.demoDnsProjectVerified!)).rejects.toThrow(
      /addresses the dns project, not the demo-dns project/
    );
    expect(zonesIn(program, 'demo-dns')).toHaveLength(1);
    await expect(promiseOf(zonesIn(program, 'demo-dns')[0].zone.urn)).rejects.toThrow(
      /addresses the dns project, not the demo-dns project/
    );
    await drainRrsets(program);
    // Nothing of the demo zone is registered, while the company zones are.
    expect(registered.filter((r) => r.name.startsWith('trypublicpress-co-uk'))).toEqual([]);
    expect(registered.filter((r) => r.type === 'hcloud:index/zone:Zone')).toHaveLength(2);
  });

  it('refuses the demo zone when its marker is not visible at all', async () => {
    const { program, registered } = await loadWithFirewalls([DNS_MARKER], []);

    await expect(promiseOf(program.demoDnsProjectVerified!)).rejects.toThrow(
      /cannot see the firewall project-marker-demo-dns/
    );
    await expect(promiseOf(zonesIn(program, 'demo-dns')[0].zone.urn)).rejects.toThrow(
      /cannot see the firewall project-marker-demo-dns/
    );
    await drainRrsets(program);
    expect(registered.filter((r) => r.name.startsWith('trypublicpress-co-uk'))).toEqual([]);
  });

  it("builds the demo zone when its token shows the demo-dns project's own marker", async () => {
    const { program, registered } = await loadWithFirewalls([DNS_MARKER]);

    await expect(promiseOf(program.demoDnsProjectVerified!)).resolves.toBe(true);
    await expect(promiseOf(zonesIn(program, 'demo-dns')[0].zone.urn)).resolves.toMatch(
      /trypublicpress-co-uk/
    );
    expect(
      registered.filter((r) => r.name.startsWith('trypublicpress-co-uk')).length
    ).toBeGreaterThan(0);
  });

  it('refuses to start at all without the demo token, rather than using the stack default', async () => {
    delete process.env[DEMO_DNS_TOKEN_VARIABLE];
    await expect(loadWithFirewalls([DNS_MARKER])).rejects.toThrow(
      /HCLOUD_TOKEN_DEMO_DNS is empty or unset/
    );
  });
});
