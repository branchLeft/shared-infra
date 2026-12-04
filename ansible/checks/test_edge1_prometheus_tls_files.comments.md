# Comment narrative for `test_edge1_prometheus_tls_files.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-20)

```text
Every TLS file edge1's Prometheus names is one a role on edge1 puts there.

Prometheus reads each file named in a `tls_config` when it loads its configuration, and a missing
file stops it, and with it every alert on edge1. The stack names the files by container path in
`hetzner/monitoring/stack/prometheus/` and mounts a host directory over them in `compose.yml`; the
files reach the host only through a role on edge1's list (`checks/host_roles/edge1.yml`).

This test joins them: it follows every `ca_file`, `cert_file` and `key_file` through the Prometheus
service's mounts to a host path and fails unless `host_tls_identity` writes it on edge1. Its pin
(`ca.crt`) is written only once `host_tls_identity_peer_cert` is set in `owner_vars/edge1.yml`.

Two renderings of the config exist. `prometheus.yml` names no file and is held to the rule as it
stands. `prometheus.demo1.yml` names all three and is delivered as `prometheus.yml` by
`monitoring_stack` only while that same value is set, so it is checked as if the value were set and
`gate_problems` then holds the delivery to that flag. A reference conditional on the flag the writer
is conditional on is met; one conditional on anything else, or nothing, is refused.

Not proven: that a file is on the host (the gated apply's second run), that a certificate is valid,
or that Prometheus accepts the files.
```

## Block 2 (source lines 126-134)

```text
The host paths the roles on a host write, each with a note on when it is written.

Only host_tls_identity writes TLS files for this host. Its pin is written only when the
owner's value is set, so an empty one leaves it out. `pin_set` answers that question in place
of the owner's file: a config delivered only while the value is set is read as if it were.

Raises:
    TypeError: the role's vars or the owner's file have a shape this test does not read.
```

## Block 3 (source lines 199-209)

```text
One line per way the demo1 config could reach the host without the pin being written.

The config that names the pin counts as written only if three things hold, each read from the
roles' own files: host_tls_identity writes the pin under `host_tls_identity_peer_cert | trim !=
''`; monitoring_stack's flag is that same test of that same variable; and its delivery takes the
demo1 config only under that flag, delivering it as `prometheus.yml` and not under a name of its
own that the container could mount.

Raises:
    TypeError: the delivery role's vars are not a mapping.
```
