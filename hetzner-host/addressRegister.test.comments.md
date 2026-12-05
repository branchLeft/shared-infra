# Comments moved from `addressRegister.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const subnetPrefix = SUBNET_CIDR.replace(/\.0\/24$/, '.');`)

```text
The tenants project reuses the estate's address range (the owner, 2 Nov 2026,
ruling 5a), so a register that every private address passes through is the
only thing that stops two hosts in two projects claiming one address.
```
