import * as pulumi from '@pulumi/pulumi';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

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
  /addresses the .+ project, not the dns project|cannot see the firewall project-marker-dns/;
let unexpectedRejections: unknown[] = [];

function onUnhandledRejection(reason: unknown): void {
  const message = reason instanceof Error ? reason.message : String(reason);
  if (!GUARD_REJECTION.test(message)) {
    unexpectedRejections.push(reason);
  }
}

beforeEach(() => {
  unexpectedRejections = [];
  process.on('unhandledRejection', onUnhandledRejection);
});

afterEach(() => {
  process.off('unhandledRejection', onUnhandledRejection);
  expect(unexpectedRejections).toEqual([]);
});

let scenario = 0;

async function loadWithFirewalls(firewalls: { name: string }[]) {
  const registered: Registered[] = [];
  pulumi.runtime.setMocks(
    {
      newResource(args: pulumi.runtime.MockResourceArgs) {
        registered.push({ type: args.type, name: args.name });
        return { id: `${args.name}-id`, state: args.inputs };
      },
      call(args: pulumi.runtime.MockCallArgs) {
        if (args.token === 'hcloud:index/getServers:getServers') return { servers: [] };
        if (args.token === 'hcloud:index/getFirewalls:getFirewalls') return { firewalls };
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

describe('dns.ts, wired to the project-marker guard', () => {
  it("refuses to build when the token shows another project's marker, not its own", async () => {
    const { program, registered } = await loadWithFirewalls([{ name: 'project-marker-demo-dns' }]);

    await expect(promiseOf(program.dnsOnlyProjectVerified)).rejects.toThrow(
      /addresses the demo-dns project, not the dns project/
    );
    // The zone's own name is derived from the guard's output (dns.ts), so a
    // rejected guard must make the zone resource itself unregisterable --
    // not just leave a sibling output unread.
    // Every zone goes through the one guard, the second as much as the first.
    expect(program.zones).toHaveLength(2);
    for (const built of program.zones) {
      await expect(promiseOf(built.zone.urn)).rejects.toThrow(
        /addresses the demo-dns project, not the dns project/
      );
    }
    await drainRrsets(program);
    expect(registered.filter((r) => r.type.startsWith('hcloud:index/'))).toEqual([]);
  });

  it('refuses to build when no project marker is visible at all', async () => {
    const { program, registered } = await loadWithFirewalls([]);

    await expect(promiseOf(program.dnsOnlyProjectVerified)).rejects.toThrow(
      /cannot see the firewall project-marker-dns/
    );
    expect(program.zones).toHaveLength(2);
    for (const built of program.zones) {
      await expect(promiseOf(built.zone.urn)).rejects.toThrow(
        /cannot see the firewall project-marker-dns/
      );
    }
    await drainRrsets(program);
    expect(registered.filter((r) => r.type.startsWith('hcloud:index/'))).toEqual([]);
  });

  it("builds normally when the token shows the dns project's own marker", async () => {
    const { program, registered } = await loadWithFirewalls([{ name: 'project-marker-dns' }]);

    await expect(promiseOf(program.dnsOnlyProjectVerified)).resolves.toBe(true);
    await expect(promiseOf(program.zones[0].zone.urn)).resolves.toMatch(/branchleft-co-uk/);
    await expect(promiseOf(program.zones[1].zone.urn)).resolves.toMatch(/publicpress-co-uk/);
    expect(registered.filter((r) => r.type === 'hcloud:index/zone:Zone')).toHaveLength(2);
  });
});
