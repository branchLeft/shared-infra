# Comment narrative for `projects.ts`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-23)

```text
The estate's Hetzner projects, as data.

A project is the only credential boundary Hetzner offers: a Cloud API token
reaches everything in the project that minted it and nothing outside it, and
no finer scope exists below "Read" or "Read & Write". So this table is the
security model, not a naming convenience. The project guard, the isolation
probe (`scripts/probe-project-isolation.py`, which carries its own copy of
this table and a test that keeps the two equal) and
`RUNBOOK-seven-projects.md` all follow it.

The API cannot say which project a token belongs to, so every project is
identified by what is visible inside it:

- `marker` is a firewall with no rules and nothing attached, created by hand
  once per project. Firewalls cost nothing, and an unattached one changes no
  traffic. It is the only way to tell two *empty* projects apart, which is
  the state tenants, demos, dns, backup and demo-dns are in before their
  first apply (backup and demo-dns never hold servers at all — the marker
  is their only identity, permanently, not only until a first apply).
- `servers` are the hosts that live there. They are sentinels for the
  *other* projects: seeing one proves the token is in the wrong place.
```
