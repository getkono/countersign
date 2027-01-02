# Records

Everything that was signed is in `.countersign/`, next to the config and the list of signers.

`lists/` has a copy of each list of signers that was signed, because every change is checked against the one before,
and a squash can take the commit away that had it. `records/` holds one signed file per review. Records are only ever
added, so parallel reviews do not conflict.

## What counts

- A file passes when a signed record covers its current path, mode and content. Commits are not
  consulted, so squashing and rebasing change nothing.
- A merge that combines two audited versions of a file needs a new audit, even without a conflict: nobody
  signed the result. A merge that leaves exactly what one side signed does not, whoever made it: signers and
  committers have nothing to do with each other.
- A record names content by its Git blob ID and by its SHA-256, and both must match. Most repositories
  use SHA-1 for blob IDs, and two files can be made to share one. A signature
  therefore rests on the SSH key and on SHA-256, in every repository, and not on SHA-1.
- A change of `signers.toml` names the list before it in the same way. Records made before there was a
  `base_sha256` in them name it by its blob ID alone, and still count.
- When a repository moves from SHA-1 to SHA-256 blob IDs, or back, every blob ID changes. Between two kinds of ID the
  SHA-256 alone decides, so what was audited stays audited. Move the history and `lists/` along: they have the
  lists of signers that every later one rests on, and the old content that a diff starts from.
- A submodule is covered by its commit ID alone, because its files are in another repository. It needs a new audit
  when that one moves to another kind of ID.
- A record names its repository, by the ID in `signers.toml`, so it counts in no other one, even where the same
  key signs for the same files. Forks share the ID. Records signed by 0.1.0-rc.4 and older name none, so they
  approve nothing, and `check` lists them. Look at `signers.toml`, then sign what is waiting.
- A new file in a locked folder needs review. So does a moved one.
- Removing a file needs a signature or a waiver too, and so does the old path of a moved one. It covers
  the path until a file is there again. That file then needs review, even with its old content.
- A file that a record names but the checked revision lacks counts as removed, even when it was audited
  on a branch that is not merged yet.
- A waiver covers one exact version. The next diff still starts from the last real audit.
- A withdrawal takes back every earlier audit and waiver of one exact version of a file, and says
  why. That version blocks whenever it is at that path, also after a revert, until a newer audit covers
  it. A waiver cannot. 0.1.0-rc.2 and older skip withdrawals, so check with a newer version.
- Records count in the order of their dates. A new one is dated after every record already in its clone,
  even when the signer's clock is behind. Reviews made apart in two clones go by their clocks.
- Files that are `generated` are never offered for review. That is for lock files: nobody
  reads one line by line, yet a change can swap a dependency. Review the dependency graph it pins
  instead, with a tool made for that, such as `cargo vet`, `cargo deny` or `osv-scanner`, and run that
  tool where your release is decided. `check` says how many files it left to you.
- `config.toml` and `signers.toml` are always locked.
- A change to `signers.toml` counts only when signed by a key that could change the list before it: not retired,
  and without `only`. The first signature is trusted by
  [whoever compared its number](signers.md#whose-signatures-these-are). A date proves nothing here: when two changes
  start from the same list and one of them, or a change that follows it, drops, limits or retires the key that
  signed the other, that one wins. Otherwise the earlier one does. When both sides drop a key that the other
  one rests on, `check` cannot tell, and exits 2 until you remove the one you did not make.
- Removing a key drops every audit it signed, removals included. A file that only a dropped key recorded
  still counts as removed once it is gone. What a key saw stays true after it is dropped: a file it
  recorded ends any earlier removal, and a removal it recorded ends any earlier audit. A different
  `config.toml` it recorded ends every earlier approval of that file, so going back to an older one still
  needs a signature. What it withdrew stays withdrawn.
- A record that cannot be read, or whose signature is missing or wrong, blocks until it is restored or
  deleted: there is no telling which files it named.

## Line ends

A signature covers exact bytes. Where git converts line ends at checkout, because of `core.autocrlf` or an `eol=crlf`
in `.gitattributes`, every record would have an invalid signature. So `init` writes `.countersign/.gitattributes`,
which turns that off for this folder.

If yours has none, commit what is waiting in `.countersign/`, then add the file and commit it alone:

```sh
echo '* -text' > .countersign/.gitattributes
git add .countersign/.gitattributes
git commit -m "chore: keep line ends in .countersign/" .countersign/.gitattributes
```

A clone that git already converted stays that way, and git may list the files in it as modified. Do not commit
those. Once the clone has the new file, check the folder out again. This drops changes to files there that are not
committed:

```sh
git rm -r -q --cached .countersign
git checkout HEAD -- .countersign
```

## How it differs from DCO

With the [Developer Certificate of Origin](https://developercertificate.org/) (DCO), contributors state that
they have the right to submit their work. With `countersign`, a reviewer states that they have read it.

| | DCO | `countersign` |
| --- | --- | --- |
| Says | I may contribute this under the project's license | I read exactly this content |
| Said by | Whoever contributes the change | Someone whose key is listed in `signers.toml` |
| Covers | A commit | The path, mode and content of a file |
| Kept as | A `Signed-off-by` line in the commit message, which is plain text | A record in `.countersign/`, signed with an SSH key |
| Usually checked | Before a merge | Before a release |

Neither replaces the other: a DCO sign-off does not say that anyone reviewed the code, and an audit says
nothing about its license or origin. A project can use both.
