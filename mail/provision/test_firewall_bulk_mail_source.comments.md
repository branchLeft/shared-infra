# Comment narrative for `test_firewall_bulk_mail_source.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-18)

```text
Pins who may reach the mailgun-shim's bulk-mail port in mail/firewall.ts.

Port 8443 is the shim's TLS endpoint. Exactly two sources may reach it, each
read from the stack that names it and never typed into this repository:

- app1's own public IPv4, from the application hosts stack's `app1PublicIpv4`.
  The blog's Ghost on app1 is the caller; app1 has its own public interface, so
  it reaches mx1 from its own address, not through edge1's NAT.
- edge1's public IPv4, from the estate stack's `edge1PublicIpv4`. edge1 runs
  the blackbox probe of this port and certificate, and is the NAT of the
  estate's private-only hosts (the ops1 collector).

Anything else, a wildcard, an IPv6 source, a third address, or either binding
read from the other host's stack, is refused. IPv6 is not allowed at all.
Stdlib only, like the port parity test beside this file, whose rule parsing
this one does not reuse so that neither test depends on the other's parser.
```

## Block 2 (source lines 57-61)

```text
The `sourceIps` entries of every rule object whose port is `port`.

Raises:
    AssertionError: a rule for the port has no `sourceIps: [...]` list,
        which would be a rule this parser cannot judge.
```

## Block 3 (source lines 75-80)

```text
The (stack, output) a `const <binding> = <ref>.requireOutput('<out>')...;`
reads, following the reference variable to the stack it names.

Raises:
    AssertionError: the binding, its reference variable or its stack
        reference is absent, so the origin cannot be judged.
```
