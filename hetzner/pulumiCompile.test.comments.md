# Comments moved from `pulumiCompile.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const projectDir = resolve(__dirname);`)

```text
Compiles this project's `index.ts` the way `pulumi preview` does, through the
ts-node and TypeScript that @pulumi/pulumi picks. A TypeScript the bundled
ts-node cannot drive makes every preview and apply fail before a provider is
called; the reasoning is in pulumiCompile.test.md beside this file.
```
