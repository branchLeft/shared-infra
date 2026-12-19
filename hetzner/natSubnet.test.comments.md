# Comments moved from `natSubnet.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const script = readFileSync(`)

```text
The NAT reconciler takes no subnet parameter from the `egress_nat` role: it
forwards and masquerades the subnet written in its own default, and the
tenants network's subnet is the same `SUBNET_CIDR` (the owner, 2 Nov 2026, ruling
5a keeps the range). The script runs on a host with no checkout to import
the plan from, so the equality is pinned here. If the two drift, the gateway
masquerades a subnet nothing is in and every private host loses its path out
while every check of the script itself stays green.
```
