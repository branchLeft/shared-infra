import * as hcloud from '@pulumi/hcloud';
import * as pulumi from '@pulumi/pulumi';

import type { EuCentralLocation } from './addressPlan';
import { renderCloudInit } from './cloudInit';
import type { Enrolment } from './cloudInit';
import { EDGE_RULES, INTERNAL_RULES, sshRestrictedRules } from './firewalls';

/** See host.comments.md, block 1. */

export type HostRole = 'edge' | 'app' | 'db' | 'mon' | 'gateway';

/** See host.comments.md, block 2. */
export interface AdoptArgs {
  /** The live Hetzner server's numeric id, as a string: Pulumi's `import` takes a literal, never an output. */
  serverId: string;
  /** The live primary IPv4's id. Required with public networking, refused without it. */
  ipv4Id?: string;
  /** The live primary IPv6's id. Required with public networking, refused without it. */
  ipv6Id?: string;
  /** Defaults to `import`. */
  stage?: 'import' | 'converge';
}

const HETZNER_ID = /^[1-9][0-9]{0,15}$/;

/** See host.comments.md, block 3. */
const IMPORT_STAGE_IGNORED_SERVER = ['deleteProtection', 'rebuildProtection', 'labels'] as const;
/** A private-only host's network is left to the owner's console steps until `converge`. */
const IMPORT_STAGE_IGNORED_PRIVATE_SERVER = ['networks'] as const;
const IMPORT_STAGE_IGNORED_PRIMARY_IP = [
  'name',
  'autoDelete',
  'deleteProtection',
  'labels',
] as const;

function adoptionId(host: string, field: string, value: unknown): string {
  const id = typeof value === 'number' ? String(value) : value;
  if (typeof id !== 'string' || !HETZNER_ID.test(id)) {
    throw new Error(
      `${host}: adopt.${field} must be the numeric Hetzner id (digits only, no leading zero); got ${JSON.stringify(value)}.`
    );
  }
  return id;
}

/** Checks the adoption input before any resource exists, and returns it with plain-string ids. */
export function assertAdoption(
  host: string,
  adopt: AdoptArgs,
  publicNetworking: boolean
): AdoptArgs {
  const stage = adopt.stage ?? 'import';
  if (stage !== 'import' && stage !== 'converge') {
    throw new Error(
      `${host}: adopt.stage must be "import" or "converge"; got ${JSON.stringify(stage)}.`
    );
  }
  const serverId = adoptionId(host, 'serverId', adopt.serverId);
  if (!publicNetworking) {
    if (adopt.ipv4Id !== undefined || adopt.ipv6Id !== undefined) {
      throw new Error(
        `${host} has no public networking, so it declares no primary IP for adopt.ipv4Id or adopt.ipv6Id to import. ` +
          'A public address left on the live server is removed by hand and deleted, not adopted.'
      );
    }
    return { serverId, stage };
  }
  if (adopt.ipv4Id === undefined || adopt.ipv6Id === undefined) {
    throw new Error(
      `${host} has public networking, so adopting it needs adopt.ipv4Id and adopt.ipv6Id: ` +
        'without them the component would create a second pair of addresses beside the live ones.'
    );
  }
  return {
    serverId,
    ipv4Id: adoptionId(host, 'ipv4Id', adopt.ipv4Id),
    ipv6Id: adoptionId(host, 'ipv6Id', adopt.ipv6Id),
    stage,
  };
}

export interface HostArgs {
  /** Hetzner server name, the hostname, and the prefix of every resource
   * name this component creates. */
  name: string;
  role: HostRole;
  /** Hetzner server type. Not defaulted per role: the type is a cost and
   * capacity decision that belongs in the consuming stack's config where a
   * change to it is visible in that stack's diff. */
  serverType: pulumi.Input<string>;
  /** See host.comments.md, block 4. */
  location: pulumi.Input<EuCentralLocation>;
  image: pulumi.Input<string>;
  /** Names of SSH keys already registered in the hcloud project. These land
   * on `root` and are the platform owner's provisioning access; the CI
   * deploy key is a separate, non-root identity injected through cloud-init
   * and must never appear in this list. */
  ownerSshKeyNames: pulumi.Input<pulumi.Input<string>[]>;
  /** See host.comments.md, block 5. */
  deployPublicKey?: pulumi.Input<string>;
  /** See host.comments.md, block 6. */
  enrolment?: Enrolment;
  /** See host.comments.md, block 7. */
  sshSourceIp?: pulumi.Input<string>;
  networkId: pulumi.Input<string>;
  /** Fixed private address from the estate's address plan. */
  privateIp: pulumi.Input<string>;
  /** See host.comments.md, block 8. */
  publicNetworking?: boolean;
  /** See host.comments.md, block 9. */
  environment?: 'production' | 'lab';
  /** See host.comments.md, block 10. */
  protection?: boolean;
  /** Hetzner's own daily snapshots. Off by default because they cost 20% of
   * the server price and are not the backup story for anything holding
   * state. Decide the backup story for a stateful host before reaching for
   * this. */
  backups?: pulumi.Input<boolean>;
  /** See host.comments.md, block 11. */
  adopt?: AdoptArgs;
}

export class Host extends pulumi.ComponentResource {
  public readonly server: hcloud.Server;
  public readonly firewall: hcloud.Firewall;
  /** See host.comments.md, block 12. */
  public readonly networkAttachment?: hcloud.ServerNetwork;
  public readonly primaryIpv4?: hcloud.PrimaryIp;
  public readonly primaryIpv6?: hcloud.PrimaryIp;
  /** See host.comments.md, block 13. */
  public readonly publicIpv4?: pulumi.Output<string>;

  constructor(args: HostArgs, opts?: pulumi.ComponentResourceOptions) {
    super('branchleft:hetzner:Host', args.name, {}, opts);

    const roleRules = args.role === 'edge' ? EDGE_RULES : INTERNAL_RULES;
    const wantsPublicNetworking = args.publicNetworking ?? true;
    if (args.sshSourceIp !== undefined && !wantsPublicNetworking) {
      throw new Error(
        `${args.name} has no public networking, so it has no public SSH rule for sshSourceIp to narrow.`
      );
    }
    const adopt =
      args.adopt === undefined
        ? undefined
        : assertAdoption(args.name, args.adopt, wantsPublicNetworking);
    const importing = adopt !== undefined && adopt.stage === 'import';
    let rules: pulumi.Input<hcloud.types.input.FirewallRule[]> = roleRules;
    if (typeof args.sshSourceIp === 'string') {
      rules = sshRestrictedRules(roleRules, args.sshSourceIp);
    } else if (args.sshSourceIp !== undefined) {
      rules = pulumi.output(args.sshSourceIp).apply((ip) => sshRestrictedRules(roleRules, ip));
    }
    const protection = args.protection ?? true;
    const labels = {
      role: args.role,
      env: args.environment ?? 'production',
      'managed-by': 'pulumi',
    };

    // Rendered before any resource is declared. A refused key, a refused
    // enrolment or a role that cannot be enrolled stops the program here, with
    // nothing created: `userData` is create-time-only, so a document accepted
    // by mistake is permanent.
    if (args.enrolment !== undefined && args.role !== 'edge') {
      throw new Error(
        `Only an edge host can be enrolled in the pull; ${args.name} is a ${args.role} host. ` +
          "The pull's playbook is edge1's, and no other role has one."
      );
    }
    const userData = renderCloudInit({
      hostname: args.name,
      deployPublicKey: args.deployPublicKey,
      privateOnly: !wantsPublicNetworking,
      enrolment: args.enrolment,
    });

    this.firewall = new hcloud.Firewall(
      `${args.name}-firewall`,
      {
        name: `${args.name}`,
        rules,
        labels,
      },
      { parent: this }
    );

    /** See host.comments.md, block 14. */
    if (wantsPublicNetworking) {
      this.primaryIpv4 = new hcloud.PrimaryIp(
        `${args.name}-ipv4`,
        {
          name: `${args.name}-ipv4`,
          type: 'ipv4',
          location: args.location,
          autoDelete: false,
          deleteProtection: protection,
          labels,
        },
        {
          parent: this,
          import: adopt?.ipv4Id,
          ignoreChanges: importing ? [...IMPORT_STAGE_IGNORED_PRIMARY_IP] : undefined,
        }
      );

      this.primaryIpv6 = new hcloud.PrimaryIp(
        `${args.name}-ipv6`,
        {
          name: `${args.name}-ipv6`,
          type: 'ipv6',
          location: args.location,
          autoDelete: false,
          deleteProtection: protection,
          labels,
        },
        {
          parent: this,
          import: adopt?.ipv6Id,
          ignoreChanges: importing ? [...IMPORT_STAGE_IGNORED_PRIMARY_IP] : undefined,
        }
      );
    }

    this.server = new hcloud.Server(
      args.name,
      {
        name: args.name,
        serverType: args.serverType,
        location: args.location,
        image: args.image,
        backups: args.backups ?? false,
        sshKeys: args.ownerSshKeyNames,
        userData,
        // See host.comments.md, block 15.
        firewallIds: adopt === undefined ? [this.firewall.id.apply((id) => Number(id))] : undefined,
        publicNets: [
          wantsPublicNetworking
            ? {
                ipv4Enabled: true,
                ipv4: this.primaryIpv4?.id.apply((id) => Number(id)),
                ipv6Enabled: true,
                ipv6: this.primaryIpv6?.id.apply((id) => Number(id)),
              }
            : { ipv4Enabled: false, ipv6Enabled: false },
        ],
        // A private-only host attaches its network inline: Hetzner refuses to start a server
        // with no interface, and the separate attachment comes too late. `aliasIps: []` is
        // required, or the provider reattaches the network on every apply.
        networks: wantsPublicNetworking
          ? undefined
          : [
              {
                networkId: pulumi.output(args.networkId).apply((id) => Number(id)),
                ip: args.privateIp,
                aliasIps: [],
              },
            ],
        deleteProtection: protection,
        rebuildProtection: protection,
        labels,
      },
      {
        parent: this,
        import: adopt?.serverId,
        // See host.comments.md, block 16.
        ignoreChanges: [
          // Changing user-data after creation cannot affect a running host —
          // cloud-init has already run — but the provider treats the field as
          // replacing. Without this, an edit to the cloud-init template
          // proposes rebuilding every host in the estate for no effect.
          'userData',
          // Hetzner reuses an image name across point releases, so the value
          // the API reports drifts on a server that was never rebuilt.
          'image',
          // See host.comments.md, block 17.
          'sshKeys',
          // An adopted server keeps whatever firewalls the console attached to it, and the
          // owner detaches the holding one by hand. Not declared above, so there is nothing
          // for this to ignore until a refresh reads the live set; the entry is what keeps
          // the stack from ever planning to rewrite it.
          ...(adopt === undefined ? [] : ['firewallIds']),
          // See host.comments.md, block 18.
          ...(adopt === undefined ? [] : ['publicNets']),
          ...(importing ? IMPORT_STAGE_IGNORED_SERVER : []),
          ...(importing && !wantsPublicNetworking ? IMPORT_STAGE_IGNORED_PRIVATE_SERVER : []),
        ],
      }
    );

    // See host.comments.md, block 19.
    if (adopt !== undefined && wantsPublicNetworking) {
      new hcloud.FirewallAttachment(
        `${args.name}-firewall-attachment`,
        {
          firewallId: this.firewall.id.apply((id) => Number(id)),
          serverIds: [this.server.id.apply((id) => Number(id))],
        },
        { parent: this }
      );
    }

    if (wantsPublicNetworking) {
      this.networkAttachment = new hcloud.ServerNetwork(
        `${args.name}-network`,
        {
          serverId: this.server.id.apply((id) => Number(id)),
          networkId: pulumi.output(args.networkId).apply((id) => Number(id)),
          ip: args.privateIp,
        },
        { parent: this }
      );
    }

    // The primary IP's own value where one is declared: it outlives the
    // server, so a consumer that reads it from the server would see it
    // change across a rebuild that does not in fact change the address.
    this.publicIpv4 = this.primaryIpv4?.ipAddress;

    this.registerOutputs({
      serverId: this.server.id,
      firewallId: this.firewall.id,
      privateIp: args.privateIp,
      publicIpv4: this.publicIpv4,
    });
  }
}
