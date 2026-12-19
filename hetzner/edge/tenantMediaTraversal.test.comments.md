# Comments moved from `tenantMediaTraversal.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const MEDIA = { host: 'objects.example.test', bucket: 'branchleft-med...`)

```text
Why: see render.md section "Tenant media". The renderer's own media lines run
under a real Caddy in front of an upstream that echoes the request line it
receives, so what is asserted is what the bucket host would be sent, not what
the Caddyfile text contains. The paths below are the oracle; none is derived
from a constant in render.ts.
```

## Block 2 (above `const CLEANED_OFF: [string, string][] = [`)

```text
Targets Caddy's own path matcher cleans back out of the upload paths before
any route sees them, so they fall to the site's Ghost proxy (the stand-in
answers 418) and are never read from the bucket.
```
