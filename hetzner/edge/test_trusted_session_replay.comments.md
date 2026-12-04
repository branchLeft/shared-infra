# Comment narrative for `test_trusted_session_replay.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-21)

```text
A verified Ghost staff session is never refused by a CrowdSec ban or AppSec.

Run against the edge's real Caddy (the image CI builds from `Dockerfile`) and
real CrowdSec (the `crowdsec` service of `stack/compose.yml`). It proves that:

- an address CrowdSec has banned still reaches Ghost with a valid staff session;
- the same address is refused with a forged, expired or wrong-origin cookie, and
  with every other answer from Ghost that is not a 2xx JSON one;
- traffic that would ban an address bans nobody when its session is verified,
  because its access-log lines never reach a bucket, and a forged
  `edge_trusted` header or query parameter changes nothing.

Caddy loads `validation/Caddyfile.trusted-session`, which `render.test.ts`
renders with two Ghost tenants that set `trustedSession`. Only the certificate
source (`local_certs`) and the upstream address are changed here. Ghost is
`fixtures/ghost_session_stub.py`; each case's requests come from
`fixtures/edge_client.py` at its own public test address.

Why: `render.md`, "Verified sessions". It needs a Docker engine, so like
`test_crowdsec_replay.py` it is skipped unless `BRANCHLEFT_CROWDSEC_REPLAY=1`.
```
