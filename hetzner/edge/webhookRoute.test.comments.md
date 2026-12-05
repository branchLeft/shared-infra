# Comments moved from `webhookRoute.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const named = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({`)

```text
The registry entry with the two values the owner has not named filled in by
a stand-in. The stand-in upstream is `ops1`, not the real `edge1`, because
the renderer refuses `edge1` on every port but the pager's; that refusal is
asserted below rather than worked around.
```
