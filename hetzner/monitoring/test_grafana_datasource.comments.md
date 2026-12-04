# Comment narrative for `test_grafana_datasource.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-15)

```text
The provisioned Grafana datasource can be applied over a Grafana that has started before.

A Grafana whose data volume already holds the provisioned datasource `Prometheus` (created with
an uid Grafana made up) stops at start when the provisioning file names the same datasource with
another uid: "Datasource provisioning error: data source not found", exit 1, never healthy. The
stack's compose unit then fails and so does the delivery that restarted it. A fresh volume, which
is all a CI run has, never shows it.

Two checks. The first reads the provisioning file as text, because the job that runs these tests
has no YAML parser, and holds every datasource that pins an uid to a `deleteDatasources` entry of
the same name. It always runs. The second starts the pinned Grafana image twice on one data
directory, first with the file as it was before the uid was pinned and then with the file in the
repository, and needs Docker and the image, so it runs only when BRANCHLEFT_GRAFANA_PERSISTED=1.
```
