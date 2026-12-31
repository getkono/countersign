# countersign

Agents merge all day. `countersign` makes sure a person has read the code you consider settled before
you **release** it, without slowing a single merge.

You list the folders you have audited. When you audit a file, you sign its exact content with your SSH
key. Any later change to it, by anyone, shows up as waiting for review, and a release check fails until
you sign or waive it. Deleting it is a change too. Undo the change and the old signature counts again,
unless you withdrew it.

> Release candidate. The record format may still change before 0.1.0.

## Install

```sh
mise use github:getkono/countersign@0.1.0-rc.4
```

Or download a Linux binary (x86_64 or arm64) from the
[releases](https://github.com/getkono/countersign/releases). On macOS, clone the repository and run
`cargo install --path . --locked` for now. It needs `git` and `ssh-keygen` (OpenSSH 8.2 or newer) on `PATH`.

Releases after 0.1.0-rc.2 are attested. To check that this repository built the archive you downloaded:

```sh
gh attestation verify countersign-x86_64-unknown-linux-musl.tgz --repo getkono/countersign
```

## Use

```sh
countersign init --key ~/.ssh/countersign --user octocat   # once per clone
countersign                                                # review and sign
countersign check                                          # the release gate
```

`init` writes a config that lists the lock files it finds under `generated` and the dependency manifests
under `warn`, for the common package managers. A manifest that is itself a program, like `Gemfile` or
`setup.py`, is left out. Look the lists over before you sign them: neither kind blocks a release. A config you
already have is left alone.

`countersign` opens the files of your checkout in a tree, with what changed since your last audit beside
it. Press `n` for the next file waiting, `enter` to open it, `a` once you have read it, `s` to
sign everything you marked, and `?` for the rest. The mouse works too. Then commit `.countersign/`.

What you sign is what `HEAD` has. A file with changes that are not committed is shown as it is on disk, and
cannot be signed until you commit it and press `r`. The header warns when `HEAD` is behind `base`, as far as
your last fetch can tell. `--rev` reviews another revision.

### Reading a file

A file you audited before is shown whole, with what did not change in grey. `c` goes to the next change, and
`f` turns the marking off and on. On the right is an outline: press `o` to choose from it.

| Key | In an open file |
| --- | --- |
| `z` | Fold every function body, so you can read the signatures first. `enter` opens one |
| `tab`, `shift-tab` | Choose the next or previous name, in code or in a comment |
| `enter` | Go to where that name is defined, or to the file it names |
| `u` | List where it is used, tests included |
| `ctrl-o` | Go back to before the jump |
| `m` | Write a note on this line |
| `e` | Open `$VISUAL` or `$EDITOR` at this line, then read the checkout again |

Names are found by their spelling, without a language server. Two things with the same name are both listed,
and a name from a dependency has no definition here.

Notes are for the small fixes you come across. They stay in your clone, under `.git/countersign/`, and are
never signed. `M` lists them, and `countersign notes` prints them for an agent to work through.

### Choosing what is reviewed

Every file is in one of four tiers: `locked`, `warn`, `generated` or `outside` every scope. In the tree, press
`t` on a file or folder and choose one, or say it on the command line:

```sh
countersign tier crates/core locked   # asks first; --yes does not
```

Either way you see the exact edit of `config.toml` and every file that changes tier before anything is
written, and nothing is signed for you: the new config needs an audit like any other change to it. The arrows
pass over files that nobody reviews. Press `.` to make them stop there too.

- The edit adds or takes out a pattern for exactly that file or folder. Your other patterns, comments and
  layout stay. When one of your patterns stands in the way, nothing is written and you are told which one it is.
- In a folder, files that a narrower pattern is about keep their tier, and are listed. Locking
  `crates/core` leaves its `Cargo.toml` under `**/Cargo.toml` in `warn`.
- A path that no scope lists goes into the scope named like its folder, which is made when there is none. A
  file at the top of the repository goes into the scope `root`. Renaming or removing scopes, and changing `base`, is done by hand.

### Looking back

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
  was there or gone, which can still end an approval (see below), but never an approval. A withdrawal holds
  whoever signed it, so deleting one is a loss like any other.

This says nothing about whether you may release. `check` never looks at the history, and `log` cannot see
commits that were taken out of it, by a force push for example.

### When you cannot sign

No time to audit something that must ship? Press `w` to **waive** it: you sign that this exact version may
go out unread, and why. It still counts as unread, so its next review starts from your last audit.

Found a flaw in something you audited? Press `x` on the file to withdraw its last audit and say why.
Do it before you sign the fix, or together with it: `x` always means the last audited version.

`check` looks at `HEAD`. Run it where your release is decided, with full history (`fetch-depth: 0`):

| Exit | Meaning |
| --- | --- |
| 0 | Every locked file is audited or waived |
| 1 | Something needs review |
| 2 | It could not tell |

`check --report` prints the same and always exits 0. For ordinary pull requests, use that.

`countersign notice` belongs in a `post-commit` hook. It tells whoever made the commit, person or agent,
that they changed audited code, and says nothing otherwise.

## `.countersign/`

```toml
# config.toml
base = "origin/master"        # where audits land; the review warns when you are behind
warn = ["**/Cargo.toml"]      # reported when changed, never blocks
generated = ["**/Cargo.lock"] # never signed here, see below

[scope.core]
paths = ["crates/core/**"]    # `*` stays within a folder, `**` does not
ignore = ["crates/core/CHANGELOG.md"]
```

```
# signers
SHA256:jYl7…  octocat
```

`records/` holds one signed file per review. Records are only ever added, so parallel reviews do not
conflict.

- A file passes when a signed record covers its current path, mode and content. Commits are not
  consulted, so squashing and rebasing change nothing.
- A merge that combines two audited versions of a file needs a new audit, even without a conflict: nobody
  signed the result. A merge that leaves exactly what one side signed does not.
- A record names content by its Git blob ID and by its SHA-256, and both must match. Most repositories
  use SHA-1 for blob IDs, and two files can be made to share one. A signature
  therefore rests on the SSH key and on SHA-256, in every repository, and not on SHA-1.
- A submodule is covered by its commit ID alone, because its files are in another repository.
- Records signed by 0.1.0-rc.2 and older have no SHA-256, so they no longer approve any file, and `check`
  lists those that name one. Look at `signers`, then sign what is waiting. Once `signers` is signed
  again, what they say about a submodule still counts: a new record would say the same.
- A new file in a scope needs review. So does a moved one.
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
- Files under `generated` are never offered for review, even inside a scope. That is for lock files: nobody
  reads one line by line, yet a change can swap a dependency. Review the dependency graph it pins
  instead, with a tool made for that, such as `cargo vet`, `cargo deny` or `osv-scanner`, and run that
  tool where your release is decided. `check` says how many files it left to you.
- `config.toml` and `signers` are always locked.
- A change to `signers` counts only when signed by a key that was on the list before it. The first
  signature is trusted as it is. A date proves nothing here: when two changes start from the same list and
  one of them, or a change that follows it, drops the key that signed the other, that one wins. Otherwise the
  earlier one does. When both sides drop a key that the other one rests on, `check` cannot tell, and exits 2
  until you remove the one you did not make.
- Removing a key drops every audit it signed, removals included. A file that only a dropped key recorded
  still counts as removed once it is gone. What a key saw stays true after it is dropped: a file it
  recorded ends any earlier removal, and a removal it recorded ends any earlier audit. A different
  `config.toml` it recorded ends every earlier approval of that file, so going back to an older one still
  needs a signature. What it withdrew stays withdrawn. To rotate a key you still trust, leave its line in place.
- A record that cannot be read, or whose signature is missing or wrong, blocks until it is restored or
  deleted: there is no telling which files it named.

## What it cannot do

- **It proves who approved which bytes, not that they were right.**
- **It cannot protect a key.** Whoever can use the key can sign. Give it a passphrase and keep it out of
  any SSH agent your coding agents can reach.
- **It is not tamper-proof.** Someone who can push can remove the check from CI. It stops accidents and
  makes approvals attributable.
- **It knows a removed file only by its records.** Delete a file together with every record of what
  it held and `check` has nothing left to miss it. `countersign log` does show that a record is gone.
- **It sees files, not behavior.** Code outside every scope can change what locked code does: a
  dependency, a feature flag, the compiler, or a new file that a locked one starts to include. In that
  last case the including line does need review, and its diff is where you would notice. Audit in
  dependency order, lock whole folders, put manifests under `warn`, and audit your dependencies.

## How it differs from DCO

With the [Developer Certificate of Origin](https://developercertificate.org/) (DCO), contributors state that
they have the right to submit their work. With `countersign`, a reviewer states that they have read it.

| | DCO | `countersign` |
| --- | --- | --- |
| Says | I may contribute this under the project's license | I read exactly this content |
| Said by | Whoever contributes the change | Someone whose key is listed in `signers` |
| Covers | A commit | The path, mode and content of a file |
| Kept as | A `Signed-off-by` line in the commit message, which is plain text | A record in `.countersign/`, signed with an SSH key |
| Usually checked | Before a merge | Before a release |

Neither replaces the other: a DCO sign-off does not say that anyone reviewed the code, and an audit says
nothing about its license or origin. A project can use both.

## Before the first stable release

0.1.0 follows the release candidates once these are done:

- [ ] macOS binaries (x86_64 and arm64), and macOS tests in CI. Both are off because GitHub's macOS
      runners were not picking up jobs in December 2026.
- [ ] The record format is final.

## License

MIT or Apache-2.0, at your option.
