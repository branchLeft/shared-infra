# Comment narrative for `docker_standin.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
TEST STAND-IN, not docker. The test has no container engine (ANS-15 forbids
reaching one), so prepare.yml installs this as `docker` in the instance. It
records each call and answers the few the role and the compose module make,
in the shapes the module's source parses. It runs no containers.
Three files in the state directory switch its behaviour: config_fails makes
the compose file validator refuse, up_fails makes a real `up` fail, and
compose_version sets the version `compose version` reports.
```
