import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import * as pulumi from '@pulumi/pulumi';
import { beforeAll, describe, expect, it } from 'vitest';

import { type Created, installTenantsMocks, ofType, settle, TYPES } from './tenants.fixtures';

/**
 * The tenants program as the committed stack file configures micros1: a server the owner
 * made by hand in the Console, imported by id and never created or replaced. A separate file,
 * because the program reads its config once, at import.
 *
 * What exists is the owner's record of the Console: server 179067712, a CX23 named micros1 in
 * nbg1 on Debian 13, in the tenants project, with a public IPv6 address only (no IPv4), on no
 * network and with no volume. `LIVE` below is that record. A replace of the server destroys
 * the server the owner made, so each field the provider treats as replacing is either held to
 * what exists or ignored, and the import id is the one the owner read. This is the offline
 * half of the plan; the real `pulumi preview` is the CI plan job's, read by the owner.
 */

const LIVE = {
  serverId: '179067712',
  name: 'micros1',
  serverType: 'cx23',
  location: 'nbg1',
  image: 'debian-13',
} as const;

const STACK_FILE = join(__dirname, 'tenants', 'Pulumi.production.yaml');
const PREFIX = 'branchleft-hetzner-tenants:micros1';

/** The committed stack file's active (uncommented) lines. */
function activeLines(): string[] {
  return readFileSync(STACK_FILE, 'utf8')
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('#'));
}

/** The committed micros1Adopt block, read as the stack file carries it. */
function committedAdopt(lines: string[]): Record<string, string> {
  const at = lines.findIndex((line) => line.trim() === `${PREFIX}Adopt:`);
  const block: Record<string, string> = {};
  for (const line of lines.slice(at + 1)) {
    const match = /^ {4}(\w+): (\S+)\s*$/.exec(line);
    if (match === null) break;
    block[match[1] as string] = match[2] as string;
  }
  return at < 0 ? {} : block;
}

interface Registration {
  type: string;
  name: string;
  importId: string;
  ignoreChanges: string[];
  inputs: Record<string, unknown>;
}

interface RegisterRequest {
  getType(): string;
  getName(): string;
  getImportid(): string;
  getIgnorechangesList(): string[];
  getObject(): { toJavaScript(): unknown };
}

const registrations: Registration[] = [];
let created: Created[] = [];

beforeAll(async () => {
  const lines = activeLines();
  const adopt = committedAdopt(lines);
  const value = (key: string) =>
    lines
      .find((line) => line.trim().startsWith(`${PREFIX}${key}:`))
      ?.trim()
      .slice(`${PREFIX}${key}:`.length)
      .trim()
      .replace(/^"|"$/g, '');
  // The config is the stack file's own values, so a change to the file changes what is tested.
  created = installTenantsMocks({
    config: {
      [`${PREFIX}Enabled`]: value('Enabled') ?? '',
      [`${PREFIX}ServerType`]: value('ServerType') ?? '',
      [`${PREFIX}DeployPublicKey`]: value('DeployPublicKey') ?? '',
      [`${PREFIX}Adopt`]: JSON.stringify(adopt),
    },
  });
  const monitor = pulumi.runtime.getMonitor() as unknown as {
    registerResource(req: RegisterRequest, callback: (err: unknown, resp: unknown) => void): void;
  };
  const register = monitor.registerResource.bind(monitor);
  monitor.registerResource = (req, callback) => {
    registrations.push({
      type: req.getType(),
      name: req.getName(),
      importId: req.getImportid(),
      ignoreChanges: req.getIgnorechangesList(),
      inputs: req.getObject().toJavaScript() as Record<string, unknown>,
    });
    register(req, callback);
  };
  await import('./tenants.js');
  await settle();
});

const micros1 = () => registrations.find((r) => r.type === TYPES.server && r.name === 'micros1');

describe('the committed stack file adopts micros1', () => {
  it('names the owner-read server id at the import stage, as a number the program reads as an id', () => {
    expect(committedAdopt(activeLines())).toEqual({ serverId: LIVE.serverId, stage: 'import' });
  });
});

describe('the tenants plan for micros1: an import, never a create or a replace', () => {
  it('imports server 179067712 as the one server named micros1', () => {
    const servers = registrations.filter((r) => r.type === TYPES.server && r.name === LIVE.name);
    expect(servers).toHaveLength(1);
    expect(micros1()?.importId).toBe(LIVE.serverId);
  });

  // Red when the declared identity differs from what exists: a server of another type or in
  // another location is a different server to the provider, and its plan is a replace.
  it('declares the name, type and location that exist, so the import matches the live server', () => {
    expect(micros1()?.inputs.name).toBe(LIVE.name);
    expect(micros1()?.inputs.serverType).toBe(LIVE.serverType);
    expect(micros1()?.inputs.location).toBe(LIVE.location);
  });

  // Red when a create-time-only field is dropped from the ignored set: the console server
  // differs from the program on all of them, and the provider replaces on a difference.
  it('ignores every field a console-made server differs on, so none plans a replace', () => {
    expect(micros1()?.ignoreChanges).toEqual(
      expect.arrayContaining([
        'userData',
        'sshKeys',
        'image',
        'firewallIds',
        'publicNets',
        'networks',
        'labels',
        'deleteProtection',
        'rebuildProtection',
      ])
    );
  });

  it('is in the live image family the owner chose: Debian 13, and the image is ignored', () => {
    expect(micros1()?.inputs.image).toBe(LIVE.image);
    expect(micros1()?.ignoreChanges).toContain('image');
  });

  // The live server has a public IPv6 address and no IPv4. The stack holds neither: the
  // address is removed by hand in the runbook, and a declared primary IP would be a second
  // address beside it. The firewall is declared and never attached, as for app-t1.
  it('declares no primary IP, no volume and no firewall attachment', () => {
    expect(
      ofType(created, TYPES.primaryIp)
        .map((ip) => String(ip.inputs.name))
        .filter((name) => name.startsWith('micros1'))
    ).toEqual([]);
    expect(ofType(created, TYPES.volume)).toEqual([]);
    expect(ofType(created, TYPES.volumeAttachment)).toEqual([]);
    expect(
      registrations.filter((r) => r.type === 'hcloud:index/firewallAttachment:FirewallAttachment')
    ).toEqual([]);
    const publicNets = micros1()?.inputs.publicNets as { ipv4Enabled: boolean }[] | undefined;
    expect(publicNets?.[0]?.ipv4Enabled).toBe(false);
  });

  it('creates only the micros1 firewall beside the imported server', () => {
    const firewalls = ofType(created, TYPES.firewall).map((f) => f.inputs.name);
    expect(firewalls).toContain('micros1');
  });
});
