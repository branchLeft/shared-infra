# Comment narrative for `trace_reads.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-14)

```text
Run a Python command and fail if it reads a repository path its CI job's map does not name.

    python3 scripts/trace_reads.py --unit monitoring-config-validate -- \
        -m unittest discover -s hetzner/monitoring -p 'test_*.py' -v

Everything after `--` is what `python3` would be given. The command runs under
an audit hook that watches `open`, `os.listdir`, `os.scandir` and any `git
ls-files` it starts. A path inside the repository (the working directory) but
outside `ci_skip.UNITS[unit]` is a violation: the command still runs to the
end, then this exits 1 and names each path once. The allowed set is imported
from ci_skip.py, never copied. Limits and the reason it runs inside the job are
in ci_skip.md.
```
