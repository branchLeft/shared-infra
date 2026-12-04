# Comment narrative for `test_broker_paths_agree.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
The broker's directory paths, owner and modes agree between demo1_build and broker_deploy.

broker_deploy creates the broker's directories and its unit declares the state directory;
demo1_build reads them and asserts they are what it expects. The two sides are written
separately, so a change to one alone would pass each role's own tests. Each fact below is
read from its file, and disagreements() names every pair that differs. The cross-role
references are not allowed (ANS-12), so the copies stay and this test keeps them in step.
```
