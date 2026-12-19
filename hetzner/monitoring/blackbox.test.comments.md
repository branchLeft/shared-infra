# Comments moved from `blackbox.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const CONFIG = readFileSync(join(__dirname, 'stack', 'blackbox', 'bla...`)

```text
`blackbox.yml` is hand-written, so nothing here compares it to a renderer.
These assert what the mail modules must *do*, because every other gate is
blind to it: `blackbox_exporter --config.check` validates syntax only,
promtool feeds synthetic `probe_success` values, and the render tests
assert a module's name rather than its behaviour. Loosening the banner
regex to `.*` passed all of them.
```

## Block 2 (above `it('rejects the incident signature: a connection that yields no banne...`)

```text
The outage this job exists to catch presented as a completed TCP
handshake followed by EOF with no banner -- a bare connect check reports
success in that state. The greeting pattern is the whole difference, so
it is asserted by behaviour rather than by string equality: a pattern
changed to something permissive fails here even though the module name,
the YAML syntax and every rendered file stay identical.
```

## Block 3 (above `it('reads the goodbye reply so the session closes without a reset', (...`)

```text
Closing while the server's reply is still inbound makes the kernel answer
it with an RST. Twice a minute on two mail ports, that is a steady stream
of abnormally terminated sessions -- the shape a scan heuristic keys on.
```

## Block 4 (above `it.each([`)

```text
The prober defaults to ip6. mx1 publishes an AAAA record the monitoring
network cannot route to, so omitting this makes every probe fail on dial
and the alert page permanently -- green in CI, broken in production.
```
