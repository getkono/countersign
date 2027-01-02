# countersign

Signed human audits of source files. Agents keep merging; a release waits until a person has read
every change to code the repository calls settled. The README has the model and its limits, and
`docs/` the rest.

- Atomic, semantic commits, straight to `master`. Run tasks through `mise run`; `mise run check` is
  what CI runs.
- Keep it thin. Nothing here may know about Cargo, release-plz or any one audited repository.
- Never enable `karet-fileview`'s `images` feature: it pulls in gamut, which countersign audits.
- Anything a file contains must be visible in the preview: wrap it, or spell it out.
- Everything built here has a path on the command line and an equally rich one in the TUI.
- Commits are never evidence. State comes from path, mode, blob and signature alone.
- "Could not tell" exits 2. It is never a pass.
- Releases stay `0.1.0-rc.N` until the maintainer says otherwise.
