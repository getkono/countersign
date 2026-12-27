//! Reads through the `git` CLI, so SHA-1 and SHA-256 repositories work alike.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

/// One tracked file: what an audit pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub mode: String,
    pub blob: String,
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
                    bail!("unexpected ls-tree output: {line}");
                };
                Ok(Entry {
                    path: path.to_owned(),
                    mode: mode.to_owned(),
                    blob: blob.to_owned(),
                })
            })
            .collect()
    }

    /// The working-tree copy of `path`, or `None` when there is none.
    pub fn worktree_entry(&self, path: &str) -> Result<Option<Entry>> {
        if !self.root.join(path).is_file() {
            return Ok(None);
        }
        Ok(Some(Entry {
            path: path.to_owned(),
            mode: "100644".to_owned(),
            blob: self.line(&["hash-object", "--", path])?,
        }))
    }

    pub fn blob(&self, id: &str) -> Result<Vec<u8>> {
        self.run(&["cat-file", "blob", id])
            .with_context(|| format!("blob {id} is not in this clone (is it shallow?)"))
    }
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
        bail!(
            "git {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}
