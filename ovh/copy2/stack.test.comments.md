# Comments moved from `stack.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const PROJECT = '0123456789abcdef0123456789abcdef';`)

```text
`buildStack` under Pulumi's mock runtime. The guard tests prove each rule's
decision; this file proves the decision reaches the engine: a refused
configuration must register no resource at all, and an accepted one must
carry the project id and the protection the guards promised on every
resource that was registered.
```
