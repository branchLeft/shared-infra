# Comments moved from `probeStack.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const NS = 'branchleft-ovh-copy2';`)

```text
The committed probe stack file, read as the engine would read it. It carries
the owner's project id. The first tests pin that the committed file names a
well-formed id, that the program refuses the UNSET marker and any other value
the environment may carry, accepts a well-formed id only when the config and
the environment agree, and refuses a mismatch, a missing variable and a
malformed id.
```
