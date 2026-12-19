# Comments moved from `posture.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const RATE_LIMIT_EVENTS = 200;`)

```text
The throttle the captured Cloud Armor policy recorded, back when the GCP
edge this one replaced still existed: 200 requests per IP per 60 seconds,
429 on exceed. A constant rather than stack config, same reasoning as the
TLS floor below: a value that can move without a code review is not a
threshold.
```

## Block 2 (above `export const MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_EVENTS = 10;`)

```text
A longer window on the same path, for the client that spreads its sends over
minutes: 5 a minute is 300 an hour, and a sign-up form that mails each sign-up
link to a made-up or a victim's address turns that into mail volume at mx1.
Counted only for requests the per-minute zone let through, since the chain
stops at the first refusal. Narrative in hetzner/edge/posture.md, "Members
magic-link send path".
```

## Block 3 (above `export const TLS_PROTOCOLS = ['tls1.2', 'tls1.3'] as const;`)

```text
TLS floor for every hostname. On the GCP edge this replaced, the
equivalent value lived on the target proxy's SSL policy rather than in the
Cloud Armor security policy; that program (`edge.ts`) was deleted once it
described infrastructure that no longer existed.
```
