# Comment narrative for `probe-object-storage.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 477-486)

```text
GetObject on the probe prefix and nothing on the bucket resource.

Two deliberate narrowings. The resource is `<bucket>/_probe/*`, not
`<bucket>/*` -- the property under test is that `s3:GetObject` can be
granted anonymously while `s3:ListBucket` stays absent, and that is
provable over one prefix without publishing whatever else is in the
bucket. And the principal is the bare `"*"` rather than `{"AWS": ["*"]}`;
both are documented as anonymous access, but a platform that read the
second as authenticated-principals-only would make this probe report
"public read failed" and wrongly rule out anonymous-read as an option.
```

## Block 2 (source lines 538-547)

```text
Returns (failures, advisories). Every step is independent and every
step reports. A transport failure in one must not skip the rest -- the
first step removes the anonymous-read grant, and the ones after it would
otherwise be abandoned with the bucket still published.

The two lists are kept apart because they mean different things to the
exit code. "S3 has no way back to never-versioned" is a fact about S3 on a
run that went perfectly; reporting it as a teardown failure would make
exit 1 the outcome of every successful run, and an exit code that is
always 1 is one the operator stops reading.
```
