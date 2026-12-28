//! Reads through the `git` CLI, so SHA-1 and SHA-256 repositories work alike.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::preview::visible_line;

/// The mode of a submodule, whose `blob` is a commit in another repository.
pub const SUBMODULE: &str = "160000";

/// One tracked file: what an audit pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub mode: String,
    pub blob: String,
    /// Of the content, once it has been read. A submodule never has one.
    pub sha256: Option<String>,
}

pub struct Repo {
    pub root: PathBuf,
}

impl Repo {
    pub fn discover(from: &Path) -> Result<Self> {
        let root = run(from, &["rev-parse", "--show-toplevel"])?;
        Ok(Self {
            root: PathBuf::from(text(root)?.trim_end_matches('\n')),
        })
    }

    pub fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        run(&self.root, args)
    }

    pub fn line(&self, args: &[&str]) -> Result<String> {
        Ok(text(self.run(args)?)?.trim().to_owned())
    }

    pub fn commit(&self, rev: &str) -> Result<String> {
        self.line(&[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ])
    }

    /// Every file in `rev`, submodules included.
    pub fn entries(&self, rev: &str) -> Result<Vec<Entry>> {
        let out = text(self.run(&["ls-tree", "-r", "-z", "--full-tree", rev])?)?;
        out.split_terminator('\0')
            .map(|line| {
                let (meta, path) = line.split_once('\t').context("unexpected ls-tree output")?;
                let mut meta = meta.split(' ');
                let (Some(mode), Some(_), Some(blob)) = (meta.next(), meta.next(), meta.next())
                else {
                    bail!("unexpected ls-tree output: {}", visible_line(line));
                };
                Ok(Entry {
                    path: path.to_owned(),
                    mode: mode.to_owned(),
                    blob: blob.to_owned(),
                    sha256: None,
                })
            })
            .collect()
    }

    /// The working-tree copy of `path`, or `None` when there is none.
    pub fn worktree_entry(&self, path: &str) -> Result<Option<Entry>> {
        let file = self.root.join(path);
        if !file.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(file).with_context(|| format!("could not read {path}"))?;
        Ok(Some(Entry {
            path: path.to_owned(),
            mode: "100644".to_owned(),
            blob: self.line(&["hash-object", "--", path])?,
            sha256: Some(sha256(&bytes)),
        }))
    }

    /// The SHA-256 of each blob's content, read in one process. Blobs this clone lacks are left out.
    pub fn digests(&self, ids: BTreeSet<String>) -> Result<BTreeMap<String, String>> {
        // Git reads one ID per line.
        let ids: Vec<String> = ids.into_iter().filter(|id| is_id(id)).collect();
        let asked: String = ids.iter().flat_map(|id| [id, "\n"]).collect();
        let mut child = Command::new("git")
            .current_dir(&self.root)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("could not run git")?;
        let mut stdin = child.stdin.take().context("no stdin")?;
        let stdout = child.stdout.take().context("no stdout")?;
        let found = std::thread::scope(|scope| {
            // Git answers while it is still being asked, so both must happen at once. If it stops
            // early, reading its answers fails.
            scope.spawn(move || stdin.write_all(asked.as_bytes()));
            read_batch(stdout, ids)
        });
        let status = child.wait()?;
        let found = found?;
        if !status.success() {
            bail!("git cat-file failed");
        }
        Ok(found)
    }

    pub fn blob(&self, id: &str) -> Result<Vec<u8>> {
        let missing = || {
            let id = visible_line(id);
            format!("blob {id} is not in this clone (is it shallow?)")
        };
        // Git would repeat anything else in its error, line breaks included.
        if !is_id(id) {
            bail!(missing());
        }
        self.run(&["cat-file", "blob", id]).with_context(missing)
    }
}

/// Whether `id` can be a blob ID. A record may hold anything there.
fn is_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The answers of `git cat-file --batch`, one for each of `ids` in turn.
fn read_batch(out: ChildStdout, ids: Vec<String>) -> Result<BTreeMap<String, String>> {
    let mut out = BufReader::new(out);
    let mut found = BTreeMap::new();
    for id in ids {
        let mut head = String::new();
        out.read_line(&mut head)?;
        let Some(head) = head.strip_suffix('\n') else {
            bail!("git cat-file stopped before blob {id}");
        };
        let fields: Vec<&str> = head.split(' ').collect();
        let (kind, size) = match fields[..] {
            [_, kind, size] => (kind, size.parse::<u64>()),
            [_, "missing" | "ambiguous"] => continue,
            _ => bail!("unexpected cat-file output: {head}"),
        };
        let size = size.with_context(|| format!("unexpected cat-file output: {head}"))?;
        let mut hash = Sha256::new();
        let read = std::io::copy(&mut out.by_ref().take(size), &mut hash)?;
        let mut end = [0];
        out.read_exact(&mut end)?;
        if read != size || end != *b"\n" {
            bail!("unexpected cat-file output for blob {id}");
        }
        if kind == "blob" {
            found.insert(id, format!("{:x}", hash.finalize()));
        }
    }
    Ok(found)
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn text(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes).context("git printed a path that is not UTF-8")
}

fn run(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .context("could not run git")?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        // Git's own line breaks stay. `check` gives it nothing from a file that could add one.
        let said: Vec<String> = said.trim().lines().map(visible_line).collect();
        bail!("git {}: {}", args.first().unwrap_or(&""), said.join("\n"));
    }
    Ok(out.stdout)
}
