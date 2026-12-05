# Comments moved from `firewalls.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const EDGE1_PUBLIC = '203.0.113.10';`)

```text
The control: SSH to a host that serves the web is accepted from one address
only. `sshFromOneAddressViolations` is the checking function, and the
"teeth" cases feed it a widened rule set and require a violation, so the red
is visible in CI without anyone editing the mechanism by hand.
```

## Block 2 (above `describe('privateOnlyViolations', () => {`)

```text
The control for a host that must publish nothing: no public interface, no primary IP of
its own, and inbound SSH and ICMP only. `privateOnlyViolations` is the checking
function; each "teeth" case widens one input and requires a named violation, and each
is followed by the restored input passing, so red then green is in CI.
```
