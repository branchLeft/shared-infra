# Comments moved from `dockerHarness.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const STOPPED_ENGINE_STDERR = {`)

```text
The classifier must not depend on docker's wording: Docker 27 printed "Cannot
connect to the Docker daemon at ...", Docker 29 prints "failed to connect to the
docker API at ...". Each shim stands in for a stopped engine with that client's
exact stderr (the Docker 29 line is what 29.8.2 printed for
DOCKER_HOST=unix:///nonexistent), and both must read as an unreachable engine.
```
