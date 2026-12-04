# Comment narrative for `test_checks.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
Unit tests for the checks that run before any secret is written.

problems.j2 is rendered with the variables the role passes it, and the source
file assertion in tasks/main.yml is evaluated against a stat result. The two
Ansible filters and the one test the checks use are supplied as ansible-core
defines them. Run with: python3 -m unittest discover -b -s tests/unit -p "test_*.py"
from the pattern directory.
```
