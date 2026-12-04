# Comment narrative for `test_node_exporter_pin_agrees.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-8)

```text
The monitoring stack runs node_exporter as a container image whose tag is declared in
hetzner/monitoring/stack/compose.yml, the place a dependency bot reads and raises a pull
request against. The role installs the same release by URL from defaults/main.yml, which
no bot reads. This test keeps the two versions equal, and checks that the Dependabot
entry that watches the image is still there. A bump that changes the compose tag alone
fails here until the role's version moves with it.
```
