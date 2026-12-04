# Comment narrative for `test_branchleft_promote.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
The signature tests run the real ssh-keygen, because a stub that agrees with the
code proves nothing about the signature format the controller will produce. The
wrapper is never run here: its calls are recorded, and test_branchleft_promote_
wrapper_contract.py drives the real wrapper.
```
