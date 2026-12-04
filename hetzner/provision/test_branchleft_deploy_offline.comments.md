# Comment narrative for `test_branchleft_deploy_offline.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-19, module docstring body)

```text
A host with no outbound access cannot read an attestation from the registry. On such a host
the image's attestation bundle and manifest travel with the delivery, are staged under
OFFLINE_STAGING_DIR by digest, and are verified against a trusted root pinned on the host. These
tests show the three halves of that:

  * the offline path is chosen by the host's trusted root and never falls back to the registry;
  * a missing, tampered, mis-hashed or untrustworthy staged file is refused before any host change;
  * a real gh, with every network call made to fail, verifies a real attestation of a real image
    and refuses the same bundle once it is altered.

The real-gh tests need a gh with `attestation verify --bundle`. Without one they skip on a
developer's machine, and fail wherever CI is set, so a runner that loses gh cannot turn the
tampered-bundle, other-workflow and other-artifact refusals into silent skips.

gh reads private copies of the staged files, never the staged files themselves, so that a swap
after the check cannot change what is verified. PrivateCopyTests pin that.
```
