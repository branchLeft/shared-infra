# Comment narrative for `test_branchleft_promote_wrapper_contract.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
The applier builds the wrapper's argv; here that argv drives the real
branchleft_deploy.main, with only the verifier and systemctl faked. A ledger
entry the verifier refuses must leave the pin file untouched and never reach
systemctl, and the same route with an accepted image must advance.
```
