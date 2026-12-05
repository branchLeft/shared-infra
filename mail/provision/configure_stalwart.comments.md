# Comment narrative for `configure_stalwart.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 77-82)

```text
The source addresses allowed to reach the JMAP path on the public
listener, from a comma-separated list of single IPv4 addresses. Empty
means the route is closed. Refuses anything else (a range, IPv6, an
unspecified or loopback address, more than MAX_DIAGNOSTIC_SOURCES) rather
than guess, because a malformed value would otherwise widen or silently
drop a live access-control rule.
```

## Block 2 (source lines 203-207)

```text
Field-by-field diff of only the fields `target` cares about --
ignores every field the listener has that isn't part of the managed
spec (socketBacklog, maxConnections, etc. are Stalwart's own defaults
and none of this script's business).
```

## Block 3 (source lines 212-216)

```text
Pure diff: given the live NetworkListener list, return the
x:NetworkListener/set arguments needed to reach the target state, or an
empty dict if nothing needs to change. No network I/O -- this is the
part covered by the unit tests.
```

## Block 4 (source lines 251-257)

```text
Pure diff: return the x:Http/set arguments needed so the Http
singleton carries this platform's endpoint policy, or an empty dict if
it already does. `allowedEndpoints` and `useXForwarded` are managed --
the second because the first matches on `remote_ip`, and a spoofable
client address makes the pin decorative. Rate limits and everything
else on the object are left as found.
```

## Block 5 (source lines 273-277)

```text
Whether the live `prometheus` value already means "enabled, with our
username, authenticated".

Reasoning: see configure_stalwart.md, "Prometheus reconciliation".
```

## Block 6 (source lines 292-296)

```text
Pure diff: return the x:Metrics/set arguments needed so the Metrics
singleton exports Prometheus with authentication, or an empty dict if it
already does. Only `prometheus` is managed -- `openTelemetry`,
`metrics` and `metricsPolicy` are left as found.
```

## Block 7 (source lines 307-311)

```text
Pure diff: return the x:AcmeProvider/set arguments needed so exactly
one provider matches ACME_PROVIDER_TARGET (matched by directory URL,
the closest thing this object type has to a natural key), plus the id
that provider will have (None if it still needs creating).
```

## Block 8 (source lines 325-331)

```text
Pure diff: return the x:Domain/set update needed so the domain's
certificate covers `required_sans` and uses `acme_provider_id`, or None
if it already does. `acme_provider_id` of None means the caller hasn't
resolved/created the managed provider yet (its own x:AcmeProvider/set
call hasn't run); the domain update is deferred to the next run rather
than pointed at a provider that doesn't exist.
```

## Block 9 (source lines 381-385)

```text
Pure diff: return the x:Security/set arguments needed so the ban-rate
singleton matches `target`, or an empty dict if it already does.

Reasoning: see configure_stalwart.md, "Security ban-rate diff".
```

## Block 10 (source lines 395-401)

```text
Pure diff: return the x:AllowedIp/set `create` arguments for every
(address, reason) pair in `target` not already present, matched on
address alone. Additive only -- an entry this script doesn't know
about (e.g. one an operator added by hand during an incident) is never
destroyed, so a second run against the same live state creates
nothing further.
```

## Block 11 (source lines 427-431)

```text
Pure diff: return the x:MtaDeliverySchedule/set arguments needed so a
schedule named "report" exists on `queue_id`, or an empty dict if one
does. Create-only: an existing schedule is never rewritten, so an
operator's tuning of it survives.
```

## Block 12 (source lines 491-499)

```text
Save the credentials at CREDENTIALS_PATH, never readable by anyone but the owner.

The text is written to a uniquely named sibling created with O_EXCL at mode 0600
and then moved over CREDENTIALS_PATH, so a re-run over an existing file replaces
it atomically and a leftover from an earlier crash can never block a later run.

Raises:
    OSError: the temporary file could not be created, written or moved into place.
```

## Block 13 (source lines 523-529)

```text
Finishes Stalwart's setup wizard with its own inferred defaults
(hostname/domain/storage -- all already correct from the
STALWART_HOSTNAME env var and the container's fresh volumes) and
returns the resulting permanent admin credential. Only runs once per
fresh deployment; a re-run against an already-bootstrapped server
never reaches this path.
```

## Block 14 (source lines 679-686)

```text
Polls the loopback admin API until it serves a real response, rather
than assuming a fixed delay is long enough. A restarting container can
accept a TCP connection and then reset or refuse it before the JMAP
stack itself is serving -- a socket accepting is not the same as the
service being ready, so only a parsed response to an authenticated call
counts; a connection error of any kind is treated as "not yet" and
retried, never as success.
```

## Block 15 (source lines 759-764)

```text
One line for a failure of main(), by what it says about the server:
an HTTP error status (it answered), no answer at all (a restart is the
likely cause), or anything else an OSError can be (a local file or
binary, never blamed on the server). Never includes the request headers
or the response body.
```
