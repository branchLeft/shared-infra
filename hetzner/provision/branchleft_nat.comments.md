# Comment narrative for the NAT host script

The source keeps a pointer to each block here.

## Block 1 (source lines 2-12)

```text
Makes this host forward and source-NAT the estate's private subnet out of
its own public interface, so that hosts created without public networking
have an outbound internet path at all.

Installed as /usr/local/sbin/branchleft-nat by the gateway step and re-run at
every boot by branchleft-nat.service. Idempotent: every rule is checked
before it is added, and re-running it is the correct response to "is that
host still the gateway".

This is only the host half. The network half is the default route declared
in the network stack; without it nothing is ever sent here to forward.
```
