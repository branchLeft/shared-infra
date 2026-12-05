# Comments moved from `tenants.structure.scan.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const ALLOWED_MEMBERS: ReadonlyMap<string, ReadonlySet<string>> = new...`)

```text
The only members `new` may construct, by module. Host is counted and gate-checked
separately, and so is NetworkRoute. StackReference reads another stack's outputs
and registers no provider resource.
```

## Block 2 (above `function isGatedRoute(route: ts.NewExpression, index: DeclarationInde...`)

```text
A route is gated when its props are an object literal whose single `networkId`
is a call of the file's own `verified` (possibly followed by `.apply(...)`),
with no spread after it that could replace it. An ungated route is created
even when the project check refuses.
```

## Block 3 (above `export function scanTenantsSource(text: string): string[] {`)

```text
Reads TypeScript source text and returns one message per violation: a `new`
of anything but Network, NetworkSubnet, NetworkRoute, Config, StackReference
or Host; a route whose network id is not gated by `verified`; or a Host count
that is not exactly EXPECTED_HOST_COUNT, or a Host without the gate. Parses only.
```
