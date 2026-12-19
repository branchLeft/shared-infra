# Comments moved from `media.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export function renderMediaSnippet(shards: readonly MediaShard[], pos...`)

```text
The snippet every media address imports. Nothing here names an address or a folder:
the address comes from a site block the host holds, and the folders from the register's
map. A folder the map does not hold, a query string, a method other than GET and HEAD,
a dot segment and an active content type are each refused before the cache is asked.
```

## Block 2 (above `export function renderMediaInternalBlocks(shards: readonly MediaShard...`)

```text
The internal listeners. The cache's: every request to the cache passes it, so its
counter is the cache's request count. The shards': one block per shard, and a
catch-all that refuses a host no shard owns (without it Caddy answers an unmatched
host with an empty 200 the cache would keep). Each shard block is the only thing that
talks to its bucket, so its request counter is that bucket's upstream request rate.
```
