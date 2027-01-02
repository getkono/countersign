# The review

## Going through the files

`countersign` opens the files of your checkout in a tree, with what changed since your last audit beside
it. Press `n` for the next file waiting, `enter` to open it, `a` once you have read it, `s` to
sign everything you marked, and `?` for the rest. The mouse works too. Then commit `.countersign/`.

`a` goes on to the next file waiting below and, after the last one, from the top. For a second after that it does
nothing, so a double press never marks a file you have not read. On a file that is marked, `a` takes the mark
back and stays there.

What you sign is what `HEAD` has. A file with changes that are not committed is shown as it is on disk, and
cannot be signed until you commit it. The header warns when `HEAD` is behind the main
branch, as far as your last fetch can tell. `--rev` reviews another revision.

## When something changes underneath

The review keeps itself up to date. It looks for changes about once a second, less often in a very large
repository, and reads the checkout again once they are complete. Your place, your notes and the marks that still
fit stay. A file that changed loses its mark, and the first `a` on one that changed while it was open only says
so, so you cannot vouch for something that came in as you pressed the key.

That goes on while you type a reason or a note, or look at an edit. What is open stays when the file it is about
is still the same. Otherwise it closes and says why, and nothing you typed or confirmed there takes effect.

Before it signs, it reads everything once more. When a file you marked is not what you read any more, the review
names it, drops its mark and signs nothing.

## Undo

`ctrl-z` takes back what you did last and `ctrl-y` does it again: a mark, a waiver, a withdrawal, a note, or an
edit of a tier or a signer. The status line says what it was. When a file changes, what you did about it can no
longer be undone, and the review says which steps those are. An edit of `.countersign/` is only taken back while
the file is exactly what the review wrote. Signing cannot be undone, because a signature is a record: `x`
withdraws it. All of this ends with the review. On the command line, run `countersign tier` or
`countersign signer` again with what you want instead.

## Reading a file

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

### Keys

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

### Your editor

`e` runs `$VISUAL` or `$EDITOR`. One with a window of its own, like VS Code or Zed, opens beside the review, and
what you save shows up there. One for the terminal takes the screen until you leave it. To have that beside the
review too, say how to open it. The file is `$1` and the line `$2`:

```sh
git config --global countersign.editor 'tmux split-window -h nvim "+$2" "$1"'
```

### Notes

Notes are for the small fixes you come across. They stay in your clone, under `.git/countersign/`, and are
never signed. `M` lists them, and `countersign notes` prints them for an agent to work through.

## When you cannot sign

No time to audit something that must ship? Press `w` to **waive** it: you sign that this exact version may
go out unread, and why. It still counts as unread, so its next review starts from your last audit.

Found a flaw in something you audited? Press `x` on the file to withdraw its last audit and say why.
Do it before you sign the fix, or together with it: `x` always means the last audited version.
