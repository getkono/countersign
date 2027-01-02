# countersign

Agents merge all day. `countersign` makes sure a person has read the code you consider settled before
you **release** it, without slowing a single merge.

You say which folders a person has to read. When you audit a file, you sign its exact content with your SSH
key. Any later change to it, by anyone, shows up as waiting for review, and a release check fails until
you sign or waive it. Deleting it is a change too. Undo the change and the old signature counts again,
unless you withdrew it. This is [not what a DCO sign-off says](docs/records.md#how-it-differs-from-dco).

> Release candidate. The record format may still change before 0.1.0. That release also waits for macOS binaries
> (x86_64 and arm64) and macOS tests in CI, which are off because GitHub's macOS runners were not picking up jobs
> in December 2026.

## Install

```sh
mise use github:getkono/countersign@0.1.0-rc.4
```

Or download a Linux binary (x86_64 or arm64) from the
[releases](https://github.com/getkono/countersign/releases). On macOS, clone the repository and run
`cargo install --path . --locked` for now. It needs `git` on `PATH`, and to sign also an SSH agent that holds your
key, or `ssh-keygen` (OpenSSH 8.2 or newer) for a key in a file.

Releases after 0.1.0-rc.2 are attested. To check that this repository built the archive you downloaded:

```sh
gh attestation verify countersign-x86_64-unknown-linux-musl.tgz --repo getkono/countersign
```

## Use

```sh
countersign init --key ~/.ssh/countersign --user octocat   # once per clone
countersign trust                                          # once per computer, when others signed before
countersign                                                # review and sign
countersign check                                          # the release gate
```

`init` writes a config in which nearly everything is `open`. Lock what a person must read, and look the rest over
before you sign it.

`countersign` opens the files of your checkout in a tree, with what changed since your last audit beside
it. Press `n` for the next file waiting, `enter` to open it, `a` once you have read it, `s` to
sign everything you marked, and `?` for the rest. The mouse works too. Then commit `.countersign/`.

- [The review](docs/review.md): reading a file, undo, notes, and what to do when you cannot sign
- [The config](docs/config.md): which files need review, and changing that
- [Signers and keys](docs/signers.md): who may sign for what, trusting the list, and rotating or retiring a key
- [Records](docs/records.md): what was signed, and when it counts
- [History](docs/history.md): who audited what and when, and repairing records

## The four tiers

`[files]` in `.countersign/config.toml` gives every file one of four tiers:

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
"**/Cargo.toml" = "warn"       # this name, in any folder
```

The nearest entry decides. A file that no entry covers blocks a release until you give it a tier. In the review,
press `t` on a file or folder, or run `countersign tier PATH TIER`.

## The release check

`check` looks at `HEAD`. Run it where your release is decided, with full history (`fetch-depth: 0`):

| Exit | Meaning |
| --- | --- |
| 0 | Every locked file is audited or waived |
| 1 | Something needs review |
| 2 | It could not tell |

CI remembers nothing between runs, so [tell it which signers to trust](docs/signers.md#whose-signatures-these-are).

`check --report` prints the same and always exits 0. For ordinary pull requests, use that.

Two things are reported and never block. `older` is a file with content that was audited, although another
version was audited later: a revert is fine, but anyone who can merge can also bring back a version with a flaw.
`open` lists what came to open folders since the config last changed, or since the commit in `--since`.

`countersign notice` belongs in a `post-commit` hook. It tells whoever made the commit, person or agent,
that they changed audited code or added files that nobody will read, and says nothing otherwise.

## What it cannot do

- **It proves who approved which bytes, not that they were right.**
- **It cannot protect a key.** Whoever can use the key can sign. Give it a passphrase and keep it out of
  any SSH agent your coding agents can reach.
- **It cannot make anybody run it.** Someone who can push can remove the check from CI. Protect the branch and
  its workflows, and check again on a computer of your own before you release.
- **It cannot protect your computer.** A program that runs as you can change what is remembered there, or replace
  `countersign` itself.
- **It knows a removed file only by its records.** Delete a file together with every record of what
  it held and `check` has nothing left to miss it. `countersign log` does show that a record is gone.
- **It sees files, not behavior.** Open code can change what locked code does: a
  dependency, a feature flag, the compiler, or a new file that a locked one starts to include. In that
  last case the including line does need review, and its diff is where you would notice. Audit in
  dependency order, lock whole folders, keep manifests on `warn`, and audit your dependencies.

## License

MIT or Apache-2.0, at your option.
