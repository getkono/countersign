# History

```sh
countersign log [PATH]              # who audited what, when
countersign diff PATH [FROM [TO]]   # what changed between two audited versions
```

`log` draws the commits that changed `.countersign/` as a graph, with their forks and merges. `diff` starts
from the last audited content and compares it with what `check` looks at. Name a record from the `log`, or
the start of its name, to use that version instead. That works for a deleted or altered record too. When an
altered one still has the same name, `COMMIT:RECORD` is the one that this commit brought. It exits 0 when
both are the same, 1 when they differ and 2 when it cannot tell.

In the review, press `H` on a file or folder for the same graph, and `tab` for the history of everything.
`enter` compares a version with what is there now. Press `v` on one first to compare it with another.

## Repairing records

`log` always shows what was done to the records, whatever path you ask for: one that was altered or deleted,
that has no valid signature, or whose key was not on the list of signers. It exits 1 while any of that is not
repaired, 0 once all of it is, and 2 when it cannot tell, as in a shallow clone. What happened stays in the
graph. To repair:

- Bring back an altered or deleted record as it was, with `git checkout COMMIT -- .countersign/records`.
- Or audit every file it names again, also when `check` asks for nothing. After `H` has found the problem, `a`
  works on those files even though their content is audited. For a lost withdrawal only an audit of exactly
  what it withdrew will do, and for a lost removal only an audit of a removal, because otherwise the old
  content would pass again. The key must have been on the list before the damage and be on it now, so nobody
  can repair how they made themselves a signer.
- Delete a record that has no valid signature, or whose key was not on the list. That takes back what it says
  was there or gone, which can still end an approval (see [what counts](records.md#what-counts)), but never an
  approval. A withdrawal holds whoever signed it, so deleting one is a loss like any other.

This says nothing about whether you may release. `check` never looks at the history, and `log` cannot see
commits that were taken out of it, by a force push for example.
