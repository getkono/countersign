# countersign

Agents merge all day. `countersign` makes sure a person has read the code you consider settled before
you **release** it, without slowing a single merge.

You say which folders a person has to read. When you audit a file, you sign its exact content with your SSH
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

`init` writes a config in which everything at the top of the repository is `open`, with the lock files it finds
as `generated` and the dependency manifests as `warn`, for the common package managers. A manifest that is
itself a program, like `Gemfile` or `setup.py`, is left out. Lock what a person must read, and look the rest over
before you sign it: nothing else blocks a release. A config you already have is left alone. It also writes a
`.gitattributes` into `.countersign/`, which a setup from before that [needs too](#line-ends).

`countersign` opens the files of your checkout in a tree, with what changed since your last audit beside
it. Press `n` for the next file waiting, `enter` to open it, `a` once you have read it, `s` to
sign everything you marked, and `?` for the rest. The mouse works too. Then commit `.countersign/`.

`a` goes on to the next file waiting below and, after the last one, from the top. For a second after that it does
nothing, so a double press never marks a file you have not read. On a file that is marked, `a` takes the mark
back and stays there.

What you sign is what `HEAD` has. A file with changes that are not committed is shown as it is on disk, and
cannot be signed until you commit it. The header warns when `HEAD` is behind the main
branch, as far as your last fetch can tell. `--rev` reviews another revision.

The review keeps itself up to date. It looks for changes about once a second, less often in a very large
repository, and reads the checkout again once they are complete. Your place, your notes and the marks that still
fit stay. A file that changed loses its mark, and the first `a` on one that changed while it was open only says
so, so you cannot vouch for something that came in as you pressed the key.

That goes on while you type a reason or a note, or look at an edit. What is open stays when the file it is about
is still the same. Otherwise it closes and says why, and nothing you typed or confirmed there takes effect.

Before it signs, it reads everything once more. When a file you marked is not what you read any more, the review
names it, drops its mark and signs nothing.

`ctrl-z` takes back what you did last and `ctrl-y` does it again: a mark, a waiver, a withdrawal, a note, or an
edit of a tier or a signer. The status line says what it was. When a file changes, what you did about it can no
longer be undone, and the review says which steps those are. An edit of `.countersign/` is only taken back while
the file is exactly what the review wrote. Signing cannot be undone, because a signature is a record: `x`
withdraws it. All of this ends with the review. On the command line, run `countersign tier` or
`countersign signer` again with what you want instead.

### Reading a file

A file you audited before is shown whole, with what did not change in grey, and opens at its first change. `c`
goes to the next change and `C` to the one before, beside the tree as well. `f` turns the marking off and on.
The scrollbar has every change in green where lines were added, red where they were taken out, and yellow for
both. The frame says which change you are at, and how many are above and below what you see. Click either to go
there. `a` warns when a change was never all on the screen, and marks the file all the same.

On the right is the outline of the file, beside the tree as well, with the name you are at marked. In an open
file, press `o` to go through it. The file scrolls along, `enter` stays there and `esc` goes back to where you were.
It gets narrower with the window, and goes when less than 40 columns would be left for the text. The frame names the
function that goes on above the first line you see.

Each name in it has what it is in the color that has in code. `■` marks what is public and `□` what only some
others can use, like `pub(crate)` or `protected`. No mark means private, or that the definition does not say, as in
the `impl` of a trait. Rust, Go, JavaScript and TypeScript have these marks. The number on the right is how many
lines have that name, the one that defines it included. `u` lists them.

`countersign outline PATH` prints the outline of a file as it is on disk, with the line of each name, the marks
and the numbers. With `--uses NAME` it lists the lines that have that name of the outline instead. It exits 2 when
it does not know the language.

Click a name with the right button to see what it is, without going there: where it is defined, the comment above
it, and its signature. `p` does that for the chosen name, in the outline too. The names in the box that are defined
in this repository can be clicked as well, or chosen with `tab` and `enter`, and so can the place. `backspace` goes
back to the name before. Functions have no body there. Types have all of their fields.

`countersign define NAME` prints the same of the files as they are on disk, and `OWNER::NAME` only what is in that
owner, if there is any. It exits 2 when nothing here defines the name, or when nothing here is called like the
owner. That may then be another name for this code, so ask for the name alone.

| Key | In an open file |
| --- | --- |
| `z` | Fold every function body, so you can read the signatures first. `enter` opens one |
| `tab`, `shift-tab` | Choose the next or previous name, in code or in a comment |
| `enter` | Go to where that name is defined, or to the file it names |
| `p` | See what that name is, without going there |
| `u` | List where it is used, tests included |
| `ctrl-o` | Go back to before the jump |
| `b` | Compare with any version that was ever signed, instead of the last audit |
| `d` | Old and new side by side, or in one column. It takes 120 columns |
| `/`, `ctrl-f` | Find text. In the tree, find a path |
| <code>&#124;</code> | A second file beside this one. `ctrl-w` goes to the other, and a jump opens there |
| `m` | Write a note on this line |
| `e` | Open your editor at this line |

Names are found by their spelling, without a language server. Two things with the same name are both listed,
and a name from the standard library or a dependency has no definition here. Only a line in the status says so.

`e` runs `$VISUAL` or `$EDITOR`. One with a window of its own, like VS Code or Zed, opens beside the review, and
what you save shows up there. One for the terminal takes the screen until you leave it. To have that beside the
review too, say how to open it. The file is `$1` and the line `$2`:

```sh
git config --global countersign.editor 'tmux split-window -h nvim "+$2" "$1"'
```

Notes are for the small fixes you come across. They stay in your clone, under `.git/countersign/`, and are
never signed. `M` lists them, and `countersign notes` prints them for an agent to work through.

### Choosing what is reviewed

`[files]` in `.countersign/config.toml` gives every file one of four tiers:

| Tier | |
| --- | --- |
| `locked` | A person must audit it before a release |
| `warn` | Reported when it changes, never blocks |
| `generated` | Written by a tool, never signed. Review the dependencies it pins instead |
| `open` | Nobody has to read it |

```toml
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

Two things are reported and never block. `older` is a file with content that was audited, although another
version was audited later: a revert is fine, but anyone who can merge can also bring back a version with a flaw.
`open` lists what came to open folders since the config last changed, or since the commit in `--since`.

`countersign notice` belongs in a `post-commit` hook. It tells whoever made the commit, person or agent,
that they changed audited code or added files that nobody will read, and says nothing otherwise.

## `.countersign/`

```toml
# config.toml
version = 1

[files]
"crates/core/"             = "locked"
"crates/core/CHANGELOG.md" = "open"
"crates/web/"              = "open"
"**/Cargo.toml"            = "warn"
"**/Cargo.lock"            = "generated"
```

Configs of 0.1.0-rc.4 and older are refused. `paths` of a scope become `locked` entries and `ignore` becomes
`open`, both without the `**` at the end. `warn` and `generated` become entries with that tier. Then decide
about the rest. `base` is gone: the review compares with the main branch of `origin`, or with the one in
`git config countersign.base`. The old `signers` file is not read any more either: each of its lines becomes a
table like `[signer.octocat]` in `signers.toml`.

```toml
# signers.toml
version = 2
repository = "9f2c…"                 # made by `init`, never changes

[signer.octocat]             # signs for everything, this list and the config included
keys    = ["ecdsa-sha2-nistp384 AAAA…"]  # from a `.pub` file, without the name at its end
retired = ["ssh-ed25519 AAAB…"]          # signs nothing new
until   = { "ecdsa-sha2-nistp384 AAAA…" = 2027-03-31 }   # the last day of a key, if it has one

[signer.hubot]
keys = ["ecdsa-sha2-nistp521 AAAA…"]
only = ["net"]               # an area of config.toml
```

### Who may sign for what

Everybody on the list may sign for every file, unless `only` limits them to areas. An area is a part of the
repository with a name, in `config.toml`:

```toml
[areas]
net = ["crates/net/", "web/net/"]
tls = ["crates/net/tls/"]
```

A file belongs to the area that lists the nearest folder, so whoever has `net` cannot sign for `crates/net/tls/`.
One signature is enough. `countersign why PATH` names everybody who may give it.

- `config.toml` and `signers.toml` always need somebody without `only`, because both decide what has to be read
  and by whom. The list is refused when nobody is left who could change it.
- What a limited signer says about any other file approves nothing, and `check` lists it as refused.
- Limits hold for what was signed before too. Take a folder out of an area, or an area from a signer, and what
  they signed there needs review again.

### Whose signatures these are

Whoever can push can change everything in a repository, the list of signers and every signature included. Two
things keep them from making themselves a signer:

- **Adding a key to the list does nothing.** A change of `signers.toml` counts only when a key signed it that could
  change the list before.
- **Starting over is noticed.** Somebody could delete every record, write a list of their own and sign that first.
  So your computer remembers the first signature, and every later change of the list it has seen, in
  `~/.local/state/countersign/trust/`. Each of them must still count.

| What `check`, `notice` and the review say | `check` exits |
| --- | --- |
| The signers were replaced: the first signature is another one | 1 |
| A change is missing: somebody took back that a key was dropped, or this branch is older than the change | 1 |
| Nobody on this computer has trusted the signers yet | 2 |
| Who may sign has changed, with what each key gained or lost. Said once, as the signers approved it | |

The first time, the review shows the number of the first signature, and who may sign. Ask a maintainer for that
number by another way than the repository, and press `y` when it is the same. Nothing can be signed before. On the
command line that is `countersign trust`, which also shows a maintainer the number. Whoever signs a list first
trusts it with that, and another clone on the same computer needs nothing. Signers that were replaced cannot be
trusted with a single key: that takes the number.

CI remembers nothing between runs, so tell it. `countersign trust` prints the value. Keep it in the settings of the
host, because a file in the repository could be changed along with the rest:

```yaml
- run: countersign check
  env:
    COUNTERSIGN_TRUST: ${{ vars.COUNTERSIGN_TRUST }}
```

It stays valid when the list changes. Set it again after you drop or retire a key, so that CI notices when somebody
takes that back.

### Keys

| Kind of key | | Deprecated from | Signs until |
| --- | --- | --- | --- |
| `ecdsa-sha2-nistp384` | | 2029-01-01 | 2032-12-31 |
| `ecdsa-sha2-nistp521` | | 2029-01-01 | 2032-12-31 |
| `ssh-rsa` | From 2048 to 4096 bits, and never signed with SHA-1 | 2029-01-01 | 2032-12-31 |
| `ssh-ed25519` | | 2026-12-30 | 2027-12-31 |
| `sk-ssh-ed25519@openssh.com` | Held by a security key | 2026-12-30 | 2027-12-31 |
| `ecdsa-sha2-nistp256` | What most TPMs hold | 2026-12-30 | 2027-12-31 |
| `sk-ecdsa-sha2-nistp256@openssh.com` | Held by a security key | 2026-12-30 | 2027-12-31 |

`countersign` verifies these signatures itself, so they count the same on every computer, whichever OpenSSH it has.
What makes them [only signs](#what-signs). No other kind can get on the list: `init` and `signer add` refuse it, and so does everything
that reads a list somebody edited by hand. `init` also has your key sign something and verifies that, before it
writes anything.

#### What signs

Any SSH agent will do: that of OpenSSH, a desktop, a password manager, a TPM or a security key. `countersign` asks the
one in `$SSH_AUTH_SOCK`, and only the public half has to be in a file. When the agent does not hold the key, the
program in `git config gpg.ssh.program` signs, if you chose one for git, and otherwise `ssh-keygen` with the private
half beside it. When none of them can, nothing is written and you are told why. In a terminal, the review included,
you can add the key to your agent then and go on:

- An agent often reads its keys when it starts, so one you made since has to be added, with `ssh-add` or the tool that
  came with the agent, like `ssh-tpm-add`. `ssh-add -L` lists what it holds.
- An agent that only `IdentityAgent` in `~/.ssh/config` names is not found. Put it in `$SSH_AUTH_SOCK`.

#### How long a kind lasts

The days are those of [NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines), in UTC, and built in, so
each comes by the clock without an update:

- **Deprecated:** the key still signs. `check`, `signer` and the review say how long, and which kind to change to.
- **After the last day:** it is as if every key of that kind had that day as its `until`, below. `init` and
  `signer add` refuse such a key, `check` exits 1 until the ones in use are retired, and no record dated later
  counts. What they signed before still counts, and every later version can verify it.

Add a key of another kind before that, and retire the old one.

A new kind does not change the `version` of `signers.toml`: an older `countersign` exits 2 over a kind that it does
not know and says to update, and never calls a good signature wrong. Post-quantum keys wait until
[their format is final](https://github.com/getkono/countersign/issues/48).

The list has whole public keys. One of `version = 1` has fingerprints, which hide the kind: it counts where it was
signed first, and the next change has to write whole keys. What follows the key in a `.pub` file is often the name of a computer, so it is never
written, and a list that has it is refused. A security key made with `-O application=ssh:NAME` has that name in the key
itself, and `signer add` says so.

Nothing in an ECDSA signature tells whether a TPM or a file holds the key. Whoever signs the list of signers
vouches for that. A security key that wants a touch for each signature is the best
protection from programs that run as you, but `countersign` does not check that it asked for one.

To rotate the key you sign with, which takes one signature and no new audit, first merge every branch with audits by
the old key. Then:

1. `countersign signer rotate ~/.ssh/new`, or `R` in the `S` view of the review. The new key signs something first, so
   you find out when it does not work. It goes on the list, and the old one is retired.
2. Sign the list in the review, with the old key. That sets `git config countersign.key` to the new one in this clone.
   Commit `.countersign/`.

If somebody else has to sign the list, because of `only`, the key changes when you open the review after that. In
another clone, set `countersign.key` yourself.

A retired key signs nothing new, and what it signed before still counts. A date could be made up, so the record that
approves this change names each of those records, and the review lists them before you sign. A record that comes in
later, from a branch for example, does not count: audit those files again.

`until` gives a key its last day, in UTC, for keys that are changed regularly. It cannot be later than that of its
kind. `check` says so 14 days ahead. After that day it exits 1 until somebody retires the key or gives it a later day, so nobody can forget to. The key signs
nothing more then, except a change of this list or a withdrawal. A record dated after the last day does not count, and
before you sign the retirement you see all the others, so look for any you do not know: whoever has the key can write
an earlier date. This also means that an old release can fail when you check it again later.

An end date does not stop a thief. A key without `only` may change this list, its own last day included.

`countersign signer` prints the list, `signer vouch` what can be [vouched for](#when-a-kind-is-phased-out), and `signer add`, `until`, `limit`, `retire`, `rotate` and `drop` change it after showing the
edit. `signer keep` chooses what still counts of a retired key, below. In the review, `S` does the same. Commit a
signed list before you change it again: each change is checked against the one before.

When somebody else may have used a key, choose which of its records stay:

1. `countersign signer retire bob`, or `r` in the `S` view. Until somebody signs the list, all of its records are
   to stay.
2. `countersign signer keep bob --in v1.2` keeps only those that were in that commit, exactly as they are there. In the
   `S` view, `c` lists them: `space` keeps one or not, `c` asks for a commit, and `enter` chooses. On the command line,
   name records to keep them, and use `--without RECORD` to leave one out. With nothing but the key, it lists them.
3. Sign the list. The signature names the records that stay. What only the others approve needs review again.

The choice is in this checkout only, so whoever signs the list in another clone has to choose there. The review
shows both kinds before you sign. A record that comes in after you chose does not count. After the signature nothing
changes the choice, except to drop the key, which ends every audit it signed. Two things stay whatever you choose: what
the key withdrew, and changes of `signers.toml` that it signed, so look at who is on the list too.

#### When a kind is phased out

Until when a kind signs and whether what it signed still counts are two things. Every kind above counts by itself,
also after its last day. Should somebody become able to forge the signatures of a kind, a later version can phase it
out. Then a record by such a key counts only when a signature by a kind that still counts has named it, by its
SHA-256. That goes for the changes of `signers.toml` too.

So let somebody whose kind lasts longer vouch for what the others signed, while that kind still counts. `check` says
when there is something to vouch for:

1. `countersign signer vouch` lists those records. The review shows the same list above `signers.toml`. Look for any
   you do not know.
2. Press `a` on `signers.toml`, also when it is audited already, and sign. It takes a key of the longer lasting kind
   that may change the list. Every signature of `signers.toml` by such a key vouches for all of them.
3. Do it again after somebody signed with the old kind. What nobody else vouched for stops counting once the old
   kind is phased out.

Before that day, vouching changes nothing about what counts. From then on:

- A record that nobody vouched for approves nothing, and `check` lists it as refused. What it withdrew stays withdrawn.
- When nobody vouched for the first signature of the list, `check` exits 1 until somebody on the list does. That is
  worth less than before, because whoever can forge the old kind could have put themselves on the list. What your
  computer [remembers](#whose-signatures-these-are) still shows whether the signers were replaced.
- A second first signature beside that one still exits 2, whatever kind of key signed either. Remove the one you did
  not make.
- After somebody has vouched, a later change of the list by the old kind needs a key that could change the list before
  that change. One with an earlier date does not count either, or exits 2, unless the first signature that vouches
  names it. So nobody can forge a way onto the list and vouch for themselves, also not by leaving the list as it was.

A record that vouches has `version = 3`, and so has every change of `signers.toml` after the first signature. An older
`countersign` says that it is too old to read it, and exits 2. All other records stay at `version = 2`.

### Records

`lists/` has a copy of each list of signers that was signed, because every change is checked against the one before,
and a squash can take the commit away that had it. `records/` holds one signed file per review. Records are only ever added, so parallel reviews do not
conflict.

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
  [whoever compared its number](#whose-signatures-these-are). A date proves nothing here: when two changes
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

### Line ends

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

## Before the first stable release

0.1.0 follows the release candidates once these are done:

- [ ] macOS binaries (x86_64 and arm64), and macOS tests in CI. Both are off because GitHub's macOS
      runners were not picking up jobs in December 2026.
- [ ] The record format is final.

## License

MIT or Apache-2.0, at your option.
