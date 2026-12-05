# Comments moved from `blockedPage.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const CADDY_IMAGE =`)

```text
A real Caddy, built from the public pinned image, loading the renderer's own
error block with the errors the bouncer and AppSec raise. The full edge image
needs two modules this check has no use for: the module's refusal, with
`enable_caddy_error` set, is `caddyhttp.Error(403, ...)`, which the `error`
directive raises the same way. CI loads every rendered file through the real
image (`edge-config-validate`) and replays a real ban against it
(`test_trusted_session_replay.py`).
```

## Block 2 (above `function liveCaddyfile(): string {`)

```text
One site per kind of error block, each answering what the renderer's own block
does, behind a route that raises the errors the bouncer, AppSec and the proxy
raise. The `vars` are the ones the bouncer sets on a refusal: the page must not
show them.
```
