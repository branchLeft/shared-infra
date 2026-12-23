# Comments moved from `sharedTenantFiles.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface StaticTextFile {`)

```text
Fixed text files the edge answers on the shared tenant domain, keyed by the
`name` of their `StaticSite` in `sites.ts`. Why these files, and what each is
read by: `sites.md` section "Shared tenant domain files".

The files carry the hosting notice, the same at the top of each. Its wording is the owner's to change.
The contact is not prose: it is the abuse role mailbox the mail setup provisions,
defined here as a plain constant because this file is its only user, so it has one
home. `sharedTenantFiles.test.ts` pins its value and its domain.
```
