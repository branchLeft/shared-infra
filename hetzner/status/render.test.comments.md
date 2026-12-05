# Comments moved from `render.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const site = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({`)

```text
`stack/` is what the `status_page` role copies onto ops1, so the committed
files are the deployment. `npm run render` rewrites them; `npm test` fails
if they drift, and if Prettier would rewrite them.
```
