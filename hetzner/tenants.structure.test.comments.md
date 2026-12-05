# Comments moved from `tenants.structure.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const source = readFileSync(join(__dirname, 'tenants.ts'), 'utf8');`)

```text
The gate covers the resources the program declares. A provider resource
added outside the Host, and not wired to the verified value, would register
under a wrong-project token. This test reads the source and fails on any
provider resource declared directly, so the gap is a red test, not a review
finding. The three declared directly (network, subnet, route) are gated in
their own inputs.
```
