# Comments moved from `restore_order.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `window = parse_window_days(window_days)`)

```text
Professional sites first, then the rest, each group by slug.

A site's dump is the newest one taken inside the window and not after `now`, a tie on the time
going to the greater key. A site with none
is listed as unrestorable, never dropped.
```
