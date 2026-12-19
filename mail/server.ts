import * as hcloud from '@pulumi/hcloud';

/** See server.comments.md, block 1. */
export const mx1 = new hcloud.Server(
  'mx1',
  {
    name: 'mx1',
    serverType: 'cx23',
    location: 'nbg1',
    image: 'debian-13',
    backups: true,
    // Hetzner-side protection, and a different layer from `protect: true`
    // below: that stops this program deleting or replacing mx1, this stops
    // anything else holding the project token doing so out of band. The
    // provider requires both flags to carry the same value.
    deleteProtection: true,
    rebuildProtection: true,
    labels: {
      role: 'mail',
      env: 'production',
      'managed-by': 'pulumi',
    },
  },
  {
    // Pulumi-level protection: this program can never delete or replace
    // mx1, independent of whatever `deleteProtection`/`rebuildProtection`
    // say at the Hetzner API level. Removing this resource from the
    // program with `protect: true` still set is a no-op destroy that
    // Pulumi refuses outright.
    protect: true,
    ignoreChanges: [
      // Create-time only: the provider cannot update this list in
      // place and would otherwise propose a destroy/recreate the
      // first time it saw a value here, including the empty list an
      // import produces for a server whose keys were never tracked as
      // Pulumi inputs.
      'sshKeys',
      // The two primary IP objects (IPv4 and IPv6) were allocated by
      // Hetzner at server-creation time; this program never declares
      // or manages them as their own resources, so the IDs the API
      // reports back for them are not something a diff here should
      // ever act on.
      'publicNets',
      // Hetzner's own image field can drift after the fact (e.g. a
      // later distro point release reusing the same name) without the
      // running server having been rebuilt. Ignoring it avoids a
      // spurious replace proposal for a property this program has no
      // way to act on without actually rebuilding the box.
      'image',
      // Firewall attachment is declared once, on the Firewall side
      // (`applyTos` in firewall.ts). This field is a plain
      // optional input here too, so left unset it would read live
      // state's populated list as drift and propose clearing it --
      // detaching the host's only firewall. See firewall.ts.
      'firewallIds',
    ],
  }
);

export const mx1Ipv4Address = mx1.ipv4Address;
export const mx1Ipv6Address = mx1.ipv6Address;

/**
 * Reverse DNS (PTR) for mx1's public IPv4 address. Hetzner exposes rDNS as its
 * own resource (`hcloud.Rdns`), keyed by the server and the address, not as an
 * argument on the server or its primary IP. Receiving servers check that the
 * PTR name matches the sending host, so this is set by a merged change and an
 * approved apply rather than by hand at the provider.
 */
export const MX1_PTR_NAME = 'mx1.branchleft.co.uk';

export const mx1Rdns = new hcloud.Rdns('mx1', {
  serverId: mx1.id.apply((id) => Number(id)),
  ipAddress: mx1Ipv4Address,
  dnsPtr: MX1_PTR_NAME,
});
