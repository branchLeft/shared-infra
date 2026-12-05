# Comments moved from `pageRegister.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const EDGE_BAN_PAGING: readonly PageRegisterEntry[] = PAGE_REGISTER.m...`)

```text
The owner ruled on 26 Nov that a ban never pages, so the register holds the
edge-ban entry dormant and no owned-ban route is rendered. The tests of the
owned-ban route below still run against this register with that one entry
live, so a page a later ruling restores starts from a route already proven.
```

## Block 2 (above `describe('the stopped-demo-reaper entry', () => {`)

```text
The stopped demo reaper is registered before the reaper exists, so its
entry must be dormant: a live entry would put its alertname in the page
route while no rule can ever raise it. These tests prove a dormant entry
does not page, and that dormancy alone is what keeps it off the route.
```

## Block 3 (above `describe('the secret-scanning-alert entry', () => {`)

```text
The secret-scanning page is posted to ntfy by a scheduled workflow, not by
Alertmanager. Its entry must therefore leave every Alertmanager check and
route exactly as it found them: these tests prove it, and that the checks
still bite on an Alertmanager entry with the same shape.
```

## Block 4 (above `describe('findUnregisteredPageSeverityAlerts', () => {`)

```text
The control sabotage the issue names: a page-severity alert with no
register entry must be a build failure. `findUnregisteredPageSeverityAlerts`
is the mechanism; these tests prove it catches the gap and, separately,
that it says nothing about the estate as the register stands today.
```

## Block 5 (above `describe('findLiveEntriesWithoutPageRule', () => {`)

```text
The opposite direction to the block above: a live Alertmanager entry whose
alertname no `severity: page` rule raises would register a route for a page
that never fires. Each live entry must carry such a rule in the rendered
rules, or a named exemption saying who raises it instead.
```

## Block 6 (above `function walkRoutes(template: string, labels: Readonly<Record<string,...`)

```text
Alertmanager's route walk for `labels` over the rendered template: every
child in order, the first match wins unless it says `continue`, and the
root receiver applies only when no child matched. Settings a child leaves
out come from the root. Ported from the Python walker that tests the
committed template.
```
