# Comments moved from `render.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const GENERATED_BANNER = [`)

```text
Renders the Gatus config of the status page on ops1 from the hostname
registry in `sites.ts` and the probe-to-incident rule in
`../monitoring/statusIncidents.ts`. Pure string building, kept in step with
the committed output by `render.test.ts`. See render.md for the rest.
```

## Block 2 (above `export const CONNECTED_CONDITION = '[CONNECTED] == true';`)

```text
A probe that cannot connect (DNS failure, refused connection, timeout) has the
status 0 in Gatus, which `[STATUS] < 300` alone would read as a pass. So the
connection is a condition of its own: for HTTP, `[CONNECTED]` is true only
when a status code above 0 came back.
```
