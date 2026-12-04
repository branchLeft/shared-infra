# Comment narrative for `test_branchleft_host_egress.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-16)

```text
The script is the host half of the estate's egress path: without it, a
private-only host has no default route and no resolver, and every apt
mirror is unreachable for the host's whole life. Its two highest-risk
behaviours are asserted directly rather than smoke-tested by a real run:
that it derives the gateway from the host's own routing table instead of a
hardcoded address, and that it is a clean no-op on any host that already has
a public interface.

The script talks to the live routing table and `resolvconf`, neither of
which a test process may do. Both are replaced by fakes earlier on `PATH`,
and the resolver head path is redirected with the environment variable the
script reads as an override.
```
