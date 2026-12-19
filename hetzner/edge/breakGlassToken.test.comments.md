# Comments moved from `breakGlassToken.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/**`)

```text
---------------------------------------------------------------------------
The two log paths the site `log` block does not cover: Caddy's default logger.
A handler that fails (here a refused upstream, 502) writes an `http.log.error`
line, and a request whose Host matches no site writes its own line. Both go to
stderr, so to the container log. See render.md "defaultLogDirective".
```
