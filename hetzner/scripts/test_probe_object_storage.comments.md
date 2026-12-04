# Comment narrative for `test_probe_object_storage.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-24)

```text
Unit tests for probe-object-storage.

Three properties carry real consequence and get the most attention:

* **Teardown.** It is the only thing that removes the anonymous-read grant the
  script publishes. A teardown that aborts on the first transport error, or
  that ignores a failed delete and reports success, leaves a bucket published
  and says nothing. Every step is driven here through a fake transport,
  including the failure paths.

* **The signer.** A subtly wrong SigV4 implementation fails as HTTP 403, which
  against this endpoint is indistinguishable from a wrong key, a wrong region
  or a wrong-location endpoint. The HMAC chain is checked against AWS's
  published derivation, and `sigv4_headers` itself is driven end-to-end for
  every request shape the script actually issues -- not only the simplest one.

* **The public-read policy and the bucket guard.** The policy is the mechanism
  §6 requires for "public-read but NOT listable", so the tests assert what it
  does *not* grant. The guard is what keeps a writing script away from Pulumi
  state.

No network. No subprocess.
```
