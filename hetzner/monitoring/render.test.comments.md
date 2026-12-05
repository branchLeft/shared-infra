# Comments moved from `render.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const site = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({`)

```text
The file-snapshot assertions at the bottom are not snapshots in the usual
sense: `stack/` is what gets copied onto `edge1`, so those files *are* the
deployment, same discipline as `../edge/render.test.ts`. `pnpm run render`
updates them; `pnpm run test` fails if they drift.
```

## Block 2 (above `function jobsMissingExpectedUp(rendered: string, exempt: readonly str...`)

```text
Extracted so the exemption mechanism is testable on its own -- proving a
job missing the label gets caught is not the same as proving a named
exemption actually suppresses that catch for the job it names, and only
that job. See the test below.
```

## Block 3 (above `const JOBS_WITHOUT_EXPECTED_UP: readonly string[] = ['release_watcher'];`)

```text
Jobs deliberately rendered without an expected_up label, named here
rather than skipped inline inside the assertion loop below. An inline
skip reads as "this job doesn't need checking" and survives unnoticed
when a new job is added; a named list is something a reviewer has to
look at and defend. Every other scrape job this estate runs carries the
label, so a job missing it is exactly the defect this test exists to
catch.

release_watcher is the one entry: it reads a file on GitHub's raw-content
host, not a host of ours. `true` would page the owner critical for five
minutes of someone else's outage, and `false` would raise
ExpectedDownTargetAnswering the moment it answered. Unmarked, the generic
TargetDownUnmarked warning reads it at 24 hours, and ReleaseWatcherStale
is the signal that matters.
```

## Block 4 (above `const section = stalwartSection(renderPrometheusConfig(sites));`)

```text
Not a preference for addresses over names -- blackbox_mail right
above deliberately goes by name. Stalwart's access-control rule
admits edge1's public IPv4 only, so a scrape that resolves
mx1.branchleft.co.uk and reaches for its AAAA record first gets a
421 from a server that is otherwise answering correctly. That is not
hypothetical: it is what happened to curl during the live
verification that built this endpoint.
```

## Block 5 (above `expect(opsHost!.expectedUp).toBe(true);`)

```text
ops1 is expected up, so its target must carry exactly the label the
rule selects on, written where nodeTarget() writes it. A selector key
typo ('exp3cted_up') or a targetLabels() key typo ('expected__up')
each break this differently, and either way this assertion, not a
live host, is what catches it.
```

## Block 6 (above `const routeSection = rendered.split('receivers:')[0];`)

```text
Alertmanager's route tree falls back to the root's own receiver only
when no child route matches at all -- a single matching child with
continue: true does not also reach it. Proving that requires two
sibling routes on the same matcher, not just the matcher's presence,
which is why this checks for both rather than one string.
```
