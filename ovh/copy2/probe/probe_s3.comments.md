# Comment narrative for `probe_s3.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
The S3 operations the probe uses, and the boto3 adapter that performs them.

`Ops` is the whole surface the checks see. The checks are tested against a fake
`Ops`; `BotoOps` is the only code that imports boto3, and it does so lazily so
the unit tests need no third-party package.

An answer from the server that is an error becomes an `S3Error`. Anything else
(a refused connection, a timeout) is left to propagate as it is: a check treats
that as "could not be carried out", never as a refusal.
```
