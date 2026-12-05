# Comments moved from `pageRegister.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export type PageRegisterDeliveryPath =`)

```text
The page register: the single, committed list of what may page a phone.
Adding an entry is a decision, not a configuration change. The reasoning,
and why alerts group on the cause, is in `pageRegister.md`.
```

## Block 2 (above `/**`)

```text
The Prometheus alertname a producer raises, with `severity: "page"`, to
reach this entry's route. `null` when the entry's page never becomes an
Alertmanager alert at all -- see `deliveryPath`.
```

## Block 3 (above `readonly deliveryPath: PageRegisterDeliveryPath;`)

```text
How this entry's page actually reaches a phone. Every entry but one routes
through this stack's own Alertmanager; the drain worker's dead-man's
switch pages through its own Healthchecks.io check directly, so this
entry renders no Alertmanager route at all. The mail host's abuse-report
page (`ntfy_direct`) is posted by mx1 itself to the pager with a
publish-only grant on a topic of its own, and the secret-scanning page
(`github-workflow`) is posted to ntfy by a scheduled workflow. Neither
renders an Alertmanager route -- they are listed here only so the register
still names every path that can reach the phone.
```

## Block 4 (above `readonly dormant: boolean;`)

```text
True while this entry must render no route -- appeal latency, until a
target exists; the stopped demo reaper, until the reaper and its alert rule
exist; an edge ban, since the owner ruled on 26 Nov that a ban never pages. Flipped by a reviewed change,
the same discipline `render.ts`'s `MonitoredHost.expectedUp` uses for
the same reason: a hand edit here is a claim about the present, not a
permanent property.
```

## Block 5 (above `readonly tenantScoped: boolean;`)

```text
True when this entry's alerts carry a `tenant` label. The page route
groups on that label rather than on `alertname` for exactly this
reason -- see this file's own docstring.
```

## Block 6 (above `readonly ruleExemption?: string;`)

```text
Why this live Alertmanager entry has no `severity: page` rule in the
rendered rules: who raises it instead. Absent means the entry claims a
rule exists, and `findLiveEntriesWithoutPageRule` refuses it if none
does. Only a live Alertmanager entry is checked; a dormant or
Healthchecks-delivered one needs none.
```

## Block 7 (above `export const NTFY_PAGE_URL =`)

```text
Where Alertmanager reaches ntfy: the Compose service name on the stack's
own network, never the public hostname, so a page does not depend on the
edge or on DNS. `priority=5` is ntfy's maximum, the level that bypasses
do-not-disturb on the phone. `template=alertmanager` is ntfy's built-in
reader of Alertmanager's webhook payload. `click` and `actions` are ntfy's
own publish parameters; the CI ntfy step publishes to the pinned server
with exactly this URL, so a value the server refuses fails there and not
as a page that never arrives.
```

## Block 8 (above `export const PAGE_GROUP_WAIT = '10s';`)

```text
How fast and how often a page is delivered, on every route that sends to
the page receiver (the critical route and the page route). The root route's
`group_interval: 1h` and `repeat_interval: 24h` are for email, whose
repeats spend the mail host's sending reputation; they must not reach a
page, which is the reverse case. Why each value:

- `group_wait` is how long the first alert of a group waits for company.
  Ten seconds is enough to put alerts that start together in one message.
- `group_interval` bounds the wait before a group that already notified is
  notified again about a new alert in it, or about a resolved one. At one
  hour a second ban in the hour and a recovery notice both sat for up to an
  hour; at one minute they arrive within about that.
- `repeat_interval` re-pages an alert that is still firing, so a page that
  went unseen is sent again inside the hour rather than the next day.
```

## Block 9 (above `export function pageAlertNames(register: readonly PageRegisterEntry[]...`)

```text
The alertnames the page route actually matches: every entry that (a)
routes through Alertmanager and (b) is not dormant, in register order.
Exported so a cross-check can compare this exact set against what the
rules actually declare, rather than recomputing its own copy of the
filter.
```

## Block 10 (above `export function renderPageRoute(register: readonly PageRegisterEntry[...`)

```text
The page route's `route.routes` entry, rendered from `register` and
nothing else. Empty alertname list renders no route at all -- Alertmanager
has no way to express "match nothing", and a regex that matched nothing
would still be a route entry sitting in the tree for no reason.
```

## Block 11 (above `export function renderOwnedEdgeBanRoute(register: readonly PageRegist...`)

```text
The child route that pages an owned edge ban, rendered from `register`.
It groups on the scenario, not `tenant` (which `EdgeBanIssued` lacks), so a
second scenario's ban is a new group that notifies after `group_wait`, not
after the root's one hour. Tenant-scoped pages never match it. It must sit
before the generic route and must not `continue`, or the alert pages twice.
Empty unless a live entry names the alert.
```

## Block 12 (above `export function holdEdgeBanOwnerStale(register: readonly PageRegister...`)

```text
`register` with the classifier's staleness entry held dormant, for the page
routes while the classifier is not installed. The committed register is
unchanged, so the two-way checks against the rules stay meaningful: the
rule exists in both modes, only its route differs.
```

## Block 13 (above `export function renderEdgeBanOwnerStaleDiscardRoute(`)

```text
The route that discards `EdgeBanOwnerStale`, for the page routes
`holdEdgeBanOwnerStale` leaves it out of: without it a page-severity alert
that matches no route falls through to the root's email receiver. Empty
unless a live entry names the alert. It must sit before the generic page
route.
```

## Block 14 (above `export function renderPageReceiverBlock(): string {`)

```text
The page receiver: a webhook to the stack's own ntfy, authenticated with
the publisher's bearer token. `send_resolved: true` -- ntfy's alertmanager
template renders a resolved alert as "Alert resolved", so the owner sees
that an outage cleared rather than reading a stale open page.
```

## Block 15 (above `export function findLiveEntriesWithoutPageRule(`)

```text
The other direction: every live Alertmanager entry must have a rule that
can raise it, or say why none exists. A live entry whose alertname no
`severity: page` rule raises, and which names no `ruleExemption`, would
register a route for a page that silently never fires -- the failure a
later `dormant: false` flip could otherwise cause with no test going red.
Returns the offending alertnames, in register order.
```
