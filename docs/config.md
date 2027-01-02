# The config

`.countersign/config.toml` says which files a person has to read. It is always locked itself.

`init` writes a config in which everything at the top of the repository is `open`, with the lock files it finds
as `generated` and the dependency manifests as `warn`, for the common package managers. A manifest that is
itself a program, like `Gemfile` or `setup.py`, is left out. Lock what a person must read, and look the rest over
before you sign it: nothing else blocks a release. A config you already have is left alone. It also writes a
`.gitattributes` into `.countersign/`, which a setup from before that [needs too](records.md#line-ends).

## Tiers

`[files]` gives every file one of four tiers:

| Tier | |
| --- | --- |
| `locked` | A person must audit it before a release |
| `warn` | Reported when it changes, never blocks |
| `generated` | Written by a tool, never signed. Review the dependencies it pins instead |
| `open` | Nobody has to read it |

```toml
version = 1

[files]
"core/"         = "locked"     # all of a folder
"core/gen/"     = "open"       # but not this one
"core/gen/a.rs" = "locked"     # but this file
"**/Cargo.toml" = "warn"       # this name, in any folder. "core/**/Cargo.toml" is only below core/
"**/*.snap"     = "generated"  # so is every name that ends like this
```

**The nearest entry decides, in whatever order they are:** the file itself, then a name, then the deepest
folder. Of two names the one from the deeper folder counts, then the longer one. `"/"` is the whole repository.
Anywhere but in a name after `**/`, a `*` is only a `*`.

**A file that no entry covers is undecided, and blocks a release** until you give it a tier, so nobody can add a
folder without you noticing. New files in an open folder do not block.

`[areas]` names parts of the repository, to limit [who may sign for what](signers.md#who-may-sign-for-what).

## Changing a tier

In the tree, press `t` on a file or folder, or `T` for the whole repository, or say it on the command line:

```sh
countersign tier crates/core locked   # asks first; --yes does not
countersign why crates/core/src/a.rs  # its tier, the entry that decides it, and who may sign
```

Either way you see the exact edit and every file that changes tier before anything is written, and nothing is
signed for you: the new config needs an audit like any other change to it. When you review a config, however it
was changed, the files that change tier are listed above it, those no longer locked first.

- The edit is about one entry, for exactly that file or folder. Your comments and layout stay.
- In a folder, files with a nearer entry keep their tier, and are listed. Locking `crates/core` leaves its
  `Cargo.toml` as `"**/Cargo.toml"` has it.
- An entry that locks something but covers no file blocks, because a typo there would lock nothing. Others are
  only listed.
- The arrows pass over files that nobody reviews. Press `.` to make them stop there too.

## From 0.1.0-rc.4 or older

Configs of 0.1.0-rc.4 and older are refused. `paths` of a scope become `locked` entries and `ignore` becomes
`open`, both without the `**` at the end. `warn` and `generated` become entries with that tier. Then decide
about the rest. `base` is gone: the review compares with the main branch of `origin`, or with the one in
`git config countersign.base`. The old `signers` file is not read any more either: each of its lines becomes a
table like `[signer.octocat]` in [`signers.toml`](signers.md).
