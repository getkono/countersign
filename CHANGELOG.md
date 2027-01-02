# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-rc.4](https://github.com/getkono/countersign/compare/v0.0.0...v0.1.0-rc.4) - 2027-01-02

### Added

- keep audits when a repository moves to SHA-256 ([#76](https://github.com/getkono/countersign/pull/76))
- phase out a kind of key without losing what it approved ([#75](https://github.com/getkono/countersign/pull/75))
- choose which records of a retired key stay ([#74](https://github.com/getkono/countersign/pull/74))
- rotate a key in one step ([#73](https://github.com/getkono/countersign/pull/73))
- show what defines a name on a right-click ([#70](https://github.com/getkono/countersign/pull/70))
- show colours, visibility and uses in the outline ([#69](https://github.com/getkono/countersign/pull/69))
- show the outline beside every file, to skim with ([#68](https://github.com/getkono/countersign/pull/68))
- show where the changes of a file are, and jump to them ([#66](https://github.com/getkono/countersign/pull/66))
- open the search with ctrl-f as well ([#65](https://github.com/getkono/countersign/pull/65))
- go on to the next file to review after marking one ([#64](https://github.com/getkono/countersign/pull/64))
- undo and redo what was done in the review ([#63](https://github.com/getkono/countersign/pull/63))
- route all input of the review through one state machine ([#62](https://github.com/getkono/countersign/pull/62))
- let somebody add a key to the agent and go on
- sign with the program that git signs with
- [**breaking**] phase out kinds of key on the days that NIST set
- accept RSA keys
- accept ECDSA P-384 and P-521 keys
- notice when the signers were replaced or rolled back
- [**breaking**] verify signatures here, for a fixed list of kinds of key
- accept every kind of key except RSA and DSA
- give a key a last day
- [**breaking**] tie every record to its repository
- [**breaking**] give signers.toml a version and a table for people
- read two versions or two files side by side, and search
- compare the open file with any version that was signed
- edit beside the review instead of in place of it
- keep the review up to date by itself
- change who may sign from the command line and the review
- [**breaking**] limit who may sign for what, and retire keys
- report older versions and what came to open folders
- [**breaking**] let the nearest entry decide a file's tier, and block what none covers
- show the audit history and compare audited versions ([#33](https://github.com/getkono/countersign/pull/33))
- change the tier of a file or folder in the review and the CLI ([#32](https://github.com/getkono/countersign/pull/32))
- fill in the manifests and lock files that init finds ([#31](https://github.com/getkono/countersign/pull/31))
- say what the binary was built from in `--version` ([#30](https://github.com/getkono/countersign/pull/30))
- open an editor from the review
- write notes on lines for an agent to work through
- list where a name is used
- jump from a name to its definition and back
- show an outline beside an open file
- fold function bodies in an open file
- show changes in the whole file and give the reader a line
- review the checkout instead of the main branch
- open files, use the mouse and keep your place in the review
- leave generated files to other tools
- highlight CSS, HTML and containerfiles
- highlight Go and SQL
- spell out letters that pass for ASCII ones
- [**breaking**] pin the SHA-256 of what a signature covers
- withdraw the last audit from the review
- [**breaking**] let a signed withdrawal take an audit back
- [**breaking**] block a release until a removed file is signed off
- review and sign in a terminal UI
- add check, notice and init
- sign and verify records with an SSH key
- read scopes, signers and tracked files

### Faster

- verify records in parallel, and once in notice ([#28](https://github.com/getkono/countersign/pull/28))

### Fixed

- keep git from converting line ends in .countersign/ ([#72](https://github.com/getkono/countersign/pull/72))
- find the public half of a TPM key
- sign with a key that only an SSH agent holds
- go on reading a list of signers that was signed with fingerprints
- refuse a mistyped fingerprint and warn before a lockout
- keep every signed list of signers through a squash
- count what is signed along with the retirement of its key
- report a file under `warn` that nobody ever audited
- keep the review's file list inside its pane
- mark a status line of the review that is cut
- spell out hidden characters in the box that asks for a reason
- spell out hidden characters in the review's status line
- spell out hidden characters in every value `check` prints
- mark the cells a wrapped row leaves empty
- show whole files the way diffs are shown
- spell out hidden characters in a record's name
- spell out hidden characters in reported paths
- show the whole path of a file in the preview
- spell out hidden characters in a path
- keep characters wider than the wrapped rows of a diff
- indent the wrapped rows of a diff
- keep an older config blocked after its successor's key is dropped
- highlight a file by its own text
- spell out more Cyrillic letters that pass for ASCII
- spell out format controls that have no shape
- spell out spaces at the end of a line
- spell out every blank or shapeless character
- compare bytes to say that only the mode changed
- show content that differs as different
- date a new record after those already signed
- read a record's format before the rest of it
- keep an old removal from hiding a later one
- keep a removal waiting when its auditor's key is dropped
- block on a record that cannot be read or believed

### Docs

- [**breaking**] say that older records still cover a submodule
