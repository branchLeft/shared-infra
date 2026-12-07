# Runbook — bring the trypublicpress.co.uk zone under IaC

The demo domain's zone was made by hand in the Hetzner Console, in the
`branchLeft demo dns` project (the `demo-dns` project of `../projects.ts`). That
project is separate from the company zones' `branchLeft dns` project so that the
demo host's DNS-01 token reaches this zone and nothing else. The `dns` stack
(`../dns.ts`) now declares the zone and its four record sets from
`trypublicpress.co.uk.json` and **imports** them: the first apply creates,
changes and deletes nothing at Hetzner. It only records the live zone in
Pulumi's state.

## The credential

The stack reaches the demo project through a second provider whose token is the
`HCLOUD_TOKEN_DEMO_DNS` environment variable. Hetzner offers no API to mint a
token, so the owner mints it once (the IAC-1 exception):

1. Hetzner Console → project `branchLeft demo dns` → **Security** → **API tokens**
   → **Generate API token**. Name `pulumi-demo-dns`, permission **Read & Write**.
   Hetzner shows the token once.
2. Save it in ProtonPass as `hcloud / demo-dns / pulumi-demo-dns` (the convention
   in `../RUNBOOK-seven-projects.md`), noting "CI secret `HCLOUD_TOKEN_DEMO_DNS`".
3. Set it as the GitHub Actions **environment** secret `HCLOUD_TOKEN_DEMO_DNS` in
   both `dns-plan` and `production-dns` of `branchLeft/shared-infra`, and nowhere
   else: not at repository level, where a job on a branch could read it.

The program also needs the project's marker firewall `project-marker-demo-dns`
to be visible to that token (`RUNBOOK-seven-projects.md` creates it). Without
it the guard refuses the demo zone before anything is registered, and says so.

## What the plan must show

On a merge to `main` that touches `hetzner/dns/`, CI plans the stack
(**Plan (hetzner dns, pulumi preview)**) and the apply waits in `production-dns`.
Read the plan before approving it. Expected, and nothing else:

- 1 `pulumi:providers:hcloud` named `demo-dns` created (it holds the token as a
  secret and is not a Hetzner resource);
- 5 imports (`import` in the JSON steps): `hcloud:index/zone:Zone`
  `trypublicpress-co-uk` and 4 `hcloud:index/zoneRrset:ZoneRrset`
  (`trypublicpress-co-uk-apex-mx`, `-apex-txt`, `-_dmarc-txt`,
  `-bl._domainkey-txt`);
- every `branchleft-co-uk` and `publicpress-co-uk` resource `same`.

**Any `create`, `update`, `delete` or `replace` of a Hetzner resource is a STOP**:
reject the approval. An import whose declared values differ from the live zone
does not plan at all; Pulumi stops with the properties that differ. Fix the
zone file to what the zone serves (the file is the record of the live zone, not
an intention) and merge again.

## After the apply

Check that nothing served changed (it must match the zone file):

```bash
dig +norec +noall +answer @hydrogen.ns.hetzner.com trypublicpress.co.uk MX TXT
```

The Console's delete protection on the zone is off, as it was made. Turning it
on is a second, ordinary change, once the apply above has landed: in the entry
in `ZONE_FILES` (`../dnsZone.ts`) remove `deleteProtection: false` and `adopt`
together. Its plan is one `update` of that zone, nothing else.

Records are edited in `trypublicpress.co.uk.json` from here on, not in the
Console. A record added in the Console is not in the file and Pulumi leaves it
alone; add it to the file to bring it under the stack.
