# Signers and keys

`.countersign/signers.toml` lists who may sign, and with which keys. `init` writes the first one.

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

## Who may sign for what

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

## Whose signatures these are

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

## Keys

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
What makes them [only signs](#what-signs). No other kind can get on the list: `init` and `signer add` refuse it, and
so does everything that reads a list somebody edited by hand. `init` also has your key sign something and verifies
that, before it writes anything.

### What signs

Any SSH agent will do: that of OpenSSH, a desktop, a password manager, a TPM or a security key. `countersign` asks the
one in `$SSH_AUTH_SOCK`, and only the public half has to be in a file. When the agent does not hold the key, the
program in `git config gpg.ssh.program` signs, if you chose one for git, and otherwise `ssh-keygen` with the private
half beside it. When none of them can, nothing is written and you are told why. In a terminal, the review included,
you can add the key to your agent then and go on:

- An agent often reads its keys when it starts, so one you made since has to be added, with `ssh-add` or the tool that
  came with the agent, like `ssh-tpm-add`. `ssh-add -L` lists what it holds.
- An agent that only `IdentityAgent` in `~/.ssh/config` names is not found. Put it in `$SSH_AUTH_SOCK`.

### How long a kind lasts

The days are those of [NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines), in UTC, and built in, so
each comes by the clock without an update:

- **Deprecated:** the key still signs. `check`, `signer` and the review say how long, and which kind to change to.
- **After the last day:** it is as if every key of that kind had that day as its [`until`](#a-last-day-for-a-key).
  `init` and `signer add` refuse such a key, `check` exits 1 until the ones in use are retired, and no record dated
  later counts. What they signed before still counts, and every later version can verify it.

Add a key of another kind before that, and retire the old one.

A new kind does not change the `version` of `signers.toml`: an older `countersign` exits 2 over a kind that it does
not know and says to update, and never calls a good signature wrong. Post-quantum keys wait until
[their format is final](https://github.com/getkono/countersign/issues/48).

### What the list has of a key

The list has whole public keys. One of `version = 1` has fingerprints, which hide the kind: it counts where it was
signed first, and the next change has to write whole keys. What follows the key in a `.pub` file is often the name of a
computer, so it is never written, and a list that has it is refused. A security key made with
`-O application=ssh:NAME` has that name in the key itself, and `signer add` says so.

Nothing in an ECDSA signature tells whether a TPM or a file holds the key. Whoever signs the list of signers
vouches for that. A security key that wants a touch for each signature is the best
protection from programs that run as you, but `countersign` does not check that it asked for one.

### Rotating a key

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

### A last day for a key

`until` gives a key its last day, in UTC, for keys that are changed regularly. It cannot be later than that of its
kind. `check` says so 14 days ahead. After that day it exits 1 until somebody retires the key or gives it a later day,
so nobody can forget to. The key signs nothing more then, except a change of this list or a withdrawal. A record dated
after the last day does not count, and before you sign the retirement you see all the others, so look for any you do
not know: whoever has the key can write an earlier date. This also means that an old release can fail when you check
it again later.

An end date does not stop a thief. A key without `only` may change this list, its own last day included.

### Changing the list

`countersign signer` prints the list, `signer vouch` what can be [vouched for](#when-a-kind-is-phased-out), and
`signer add`, `until`, `limit`, `retire`, `rotate` and `drop` change it after showing the edit. `signer keep` chooses
[what still counts](#when-a-key-may-have-been-stolen) of a retired key. In the review, `S` does the same. Commit a
signed list before you change it again: each change is checked against the one before.

### When a key may have been stolen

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

### When a kind is phased out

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
