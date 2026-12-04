# Comment narrative for `test_trace_reads.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Pin tests for scripts/trace_reads.py: it must fail on a read outside the map, and only then.

Each case runs the tracer as a subprocess in a throwaway "repository" directory,
because an audit hook cannot be removed from a running interpreter. The fixture
scripts live outside that directory so that running them is not itself a read.
The control case (a clean fixture exits 0) sits beside every red one.
```
