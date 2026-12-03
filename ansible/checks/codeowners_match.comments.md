# Comment narrative for `codeowners_match.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-18)

```text
Read a CODEOWNERS file the way GitHub does, and say who owns a path.

This is the one home of the matcher that ansible/checks/test_codeowners.py and the command line
below share. The last line that matches a path wins, a line with no owner un-owns what it
matches (this repository's file has no such line), and there is no catch-all line. SAMPLES is a
fixed table of paths, each in the class of change it stands for, with the answer the repository's
CODEOWNERS must give: every class the owner keeps is owned, and every class that merges on the
reviewer App's approval is not.

    codeowners_match.py                    check SAMPLES against .github/CODEOWNERS
    codeowners_match.py --file PATH        the same against any CODEOWNERS file
    codeowners_match.py --tuple            print the patterns, in file order, as a Python tuple
    codeowners_match.py --tree             count the tracked files the file owns
    codeowners_match.py --path PATH ...    print who owns each path
    codeowners_match.py --against OLD      list tracked files that lost or gained an owner
                                           against the CODEOWNERS file OLD (exit 1 on a loss)

The samples run exits 1 when any sample's answer differs, and prints one line per sample.
```

## Block 2 (source lines 182-186)

```text
    Return the files that lose their owner and the files that gain one going from old to new.

    A file whose owners change from one owner list to another is in neither: only a file that
    had an owner and has none, and a file that had none and has one, are reported.
```
