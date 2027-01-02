//! Reads through the `git` CLI, so SHA-1 and SHA-256 repositories work alike.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::visible::visible_line;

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

/// How the working tree differs from `HEAD`.
#[derive(Debug, Default)]
pub struct Checkout {
    /// Every path with changes that are not committed, untracked ones included.
    pub uncommitted: BTreeSet<String>,
    pub behind: Behind,
}

/// Whether `HEAD` lacks commits of the main branch.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum Behind {
    /// It has all of them, or there is no other repository to have more.
    #[default]
    No,
    /// So many of this branch.
    By(usize, String),
    /// This says why that is unknown.
    Unknown(String),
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

    /// The path of every file git tracks or would add. Ignored files are left out.
    pub fn files(&self) -> Result<Vec<String>> {
        let args = [
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ];
        let out = self.run(&args)?;
        // A path that is not UTF-8 must not stop `init`, which only looks for names it knows.
        let out = String::from_utf8_lossy(&out);
        Ok(out.split_terminator('\0').map(str::to_owned).collect())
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

    /// What the working tree has at `path`, or `None` when no file is there.
    pub fn on_disk(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let file = self.root.join(path);
        let read = match std::fs::symlink_metadata(&file) {
            Ok(found) if found.is_symlink() => {
                std::fs::read_link(&file).map(|to| to.into_os_string().into_encoded_bytes())
            }
            Ok(found) if found.is_file() => std::fs::read(&file),
            Ok(_) => return Ok(None),
            Err(err) => Err(err),
        };
        match read {
            Ok(bytes) => Ok(Some(bytes)),
            // The latter when a folder above it is a file now.
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Ok(None)
            }
            Err(err) => Err(err).with_context(|| format!("could not read {}", visible_line(path))),
        }
    }

    /// The branch audits are meant to land on: `git config countersign.base`, or what the clone took for
    /// the main one. `None` when neither says.
    pub fn base(&self) -> Option<String> {
        let set = self.line(&["config", "--get", "countersign.base"]);
        let main = || {
            self.line(&[
                "symbolic-ref",
                "--quiet",
                "--short",
                "refs/remotes/origin/HEAD",
            ])
        };
        set.or_else(|_| main()).ok().filter(|base| !base.is_empty())
    }

    /// Compare the working tree with `HEAD`, and `HEAD` with the main branch.
    ///
    /// The control files are left out: they are always read from the working tree.
    pub fn checkout(&self) -> Result<Checkout> {
        let files = uncommitted(&self.status()?);
        let is_control = |path: &String| path.starts_with(".countersign/");
        Ok(Checkout {
            uncommitted: files.into_iter().filter(|path| !is_control(path)).collect(),
            behind: self.behind(),
        })
    }

    /// What git says about each path that is not as in `HEAD`.
    pub fn status(&self) -> Result<Vec<u8>> {
        self.run(&[
            // Refreshing the index would lock it, and an agent may be committing.
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
            "--ignore-submodules=dirty",
        ])
    }

    fn behind(&self) -> Behind {
        let Some(base) = self.base() else {
            let alone = self
                .line(&["remote"])
                .is_ok_and(|remotes| remotes.is_empty());
            let help = "main branch unknown, set `git config countersign.base`";
            return if alone {
                Behind::No
            } else {
                Behind::Unknown(help.to_owned())
            };
        };
        let missing = |base: String| self.line(&["rev-list", "--count", &format!("HEAD..{base}")]);
        let count = self.commit(&base).and_then(missing);
        match count.ok().and_then(|count| count.parse().ok()) {
            Some(0) => Behind::No,
            Some(count) => Behind::By(count, base),
            None => Behind::Unknown(format!("cannot compare with {base}")),
        }
    }

    /// The SHA-256 of each blob's content, read in one process. Blobs this clone lacks are left out.
    pub fn digests(&self, ids: BTreeSet<String>) -> Result<BTreeMap<String, String>> {
        let mut found = BTreeMap::new();
        self.blobs(ids, |id, _, content| {
            let mut hash = Sha256::new();
            std::io::copy(content, &mut hash)?;
            found.insert(id.to_owned(), format!("{:x}", hash.finalize()));
            Ok(())
        })?;
        Ok(found)
    }

    /// The same as `run`, but no object is replaced by another one that this clone has for it.
    pub fn run_as_committed(&self, args: &[&str]) -> Result<Vec<u8>> {
        self.run(&[&["--no-replace-objects"], args].concat())
    }

    /// The content of each blob as it was committed, read in one process. It is an error to lack one.
    pub fn committed(&self, ids: BTreeSet<String>) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut found = BTreeMap::new();
        let args = ["--no-replace-objects", "cat-file", "--batch"];
        self.batch(&args, ids.clone(), |id, _, content| {
            let mut bytes = Vec::new();
            content.read_to_end(&mut bytes)?;
            found.insert(id.to_owned(), bytes);
            Ok(())
        })?;
        if let Some(id) = ids.iter().find(|id| !found.contains_key(*id)) {
            bail!("blob {id} is not in this clone");
        }
        Ok(found)
    }

    /// The ID of the folder `path` in each of `commits`, or `None` for one without it.
    pub fn folders(&self, commits: &[&str], path: &str) -> Result<Vec<Option<String>>> {
        let asked: String = commits
            .iter()
            .flat_map(|id| [id, ":", path, "\n"])
            .collect();
        let mut child = Command::new("git")
            .current_dir(&self.root)
            .args(["--no-replace-objects", "cat-file", "--batch-check"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("could not run git")?;
        let mut stdin = child.stdin.take().context("no stdin")?;
        let mut stdout = child.stdout.take().context("no stdout")?;
        let mut said = String::new();
        std::thread::scope(|scope| {
            // As in `batch`, both must happen at once.
            scope.spawn(move || stdin.write_all(asked.as_bytes()));
            stdout.read_to_string(&mut said)
        })?;
        if !child.wait()?.success() || said.lines().count() != commits.len() {
            bail!("git cat-file failed");
        }
        let folder = |line: &str| {
            let (id, rest) = line.split_once(' ')?;
            rest.starts_with("tree ").then(|| id.to_owned())
        };
        Ok(said.lines().map(folder).collect())
    }

    /// Give `each` the ID, size and content of each blob, read in one process. Blobs this clone lacks
    /// are left out.
    pub fn blobs(
        &self,
        ids: BTreeSet<String>,
        each: impl FnMut(&str, u64, &mut dyn Read) -> std::io::Result<()>,
    ) -> Result<()> {
        self.batch(&["cat-file", "--batch"], ids, each)
    }

    fn batch(
        &self,
        args: &[&str],
        ids: BTreeSet<String>,
        each: impl FnMut(&str, u64, &mut dyn Read) -> std::io::Result<()>,
    ) -> Result<()> {
        // Git reads one ID per line.
        let ids: Vec<String> = ids.into_iter().filter(|id| is_id(id)).collect();
        let asked: String = ids.iter().flat_map(|id| [id, "\n"]).collect();
        let mut child = Command::new("git")
            .current_dir(&self.root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("could not run git")?;
        let mut stdin = child.stdin.take().context("no stdin")?;
        let stdout = child.stdout.take().context("no stdout")?;
        let read = std::thread::scope(|scope| {
            // Git answers while it is still being asked, so both must happen at once. If it stops
            // early, reading its answers fails.
            scope.spawn(move || stdin.write_all(asked.as_bytes()));
            read_batch(stdout, ids, each)
        });
        let status = child.wait()?;
        read?;
        if !status.success() {
            bail!("git cat-file failed");
        }
        Ok(())
    }

    /// The content of `path` that was recorded under the blob ID `id` and with this SHA-256.
    ///
    /// It is an error to lack it. Whoever needs to know that it is what was recorded must still check.
    pub fn content(&self, path: &str, id: &str, sha256: Option<&str>) -> Result<Vec<u8>> {
        let err = match self.blob(id) {
            Ok(bytes) => return Ok(bytes),
            Err(err) => err,
        };
        // Under an ID of the same kind, this clone would have had it.
        let ours = self.line(&["rev-parse", "--show-object-format"])?;
        let Some(sha256) = sha256.filter(|_| kind(id).is_some_and(|kind| kind != ours)) else {
            return Err(err);
        };
        match self.find(&BTreeSet::from([path]))?.get(sha256) {
            Some(id) => self.blob(id),
            None => Err(err),
        }
    }

    /// The blob ID of everything that any commit in this clone has at `paths` or below, by its SHA-256.
    ///
    /// For a repository that moved to another kind of blob ID, where a record names one that nothing has any more.
    pub fn find(&self, paths: &BTreeSet<&str>) -> Result<BTreeMap<String, String>> {
        // Git reads one path per line, and they may be too many for a command line.
        let paths = paths.iter().filter(|path| !path.contains('\n'));
        let asked: String = paths.flat_map(|path| [*path, "\n"]).collect();
        // Without any, it would be all there is.
        if asked.is_empty() {
            return Ok(BTreeMap::new());
        }
        // `rev-list --objects` would do, but it looks into equal folders only once, and so misses files below
        // the second. The rest is here because the settings of `git log` could change what it prints.
        let args = [
            "--literal-pathspecs",
            "log",
            "--all",
            "--full-history",
            "--format=",
            "--raw",
            "-r",
            "--root",
            "--diff-merges=separate",
            "--no-abbrev",
            "--no-renames",
            "--no-follow",
            "--no-show-signature",
            "--no-color",
            "--stdin",
        ];
        let mut child = Command::new("git")
            .current_dir(&self.root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("could not run git")?;
        let mut stdin = child.stdin.take().context("no stdin")?;
        // Git reads all of this before it answers.
        let written = stdin.write_all(format!("HEAD\n--\n{asked}").as_bytes());
        drop(stdin);
        let out = child.wait_with_output()?;
        written?;
        if !out.status.success() {
            bail!("git log failed");
        }
        // `:old-mode new-mode old-id new-id status`, a tab and the path, which need not be UTF-8. An ID of only
        // zeros, for no file, and the commit of a submodule are no blobs, and `digests` leaves those out.
        let out = String::from_utf8_lossy(&out.stdout);
        let changes = out.lines().filter_map(|line| line.strip_prefix(':'));
        let ids = changes.flat_map(|line| line.split(' ').skip(2).take(2));
        let ids = ids.map(str::to_owned).collect();
        let found = self.digests(ids)?.into_iter();
        Ok(found.map(|(id, sha256)| (sha256, id)).collect())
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

/// The paths in what `Repo::status` gives.
pub fn uncommitted(status: &[u8]) -> BTreeSet<String> {
    // A path that is not UTF-8 cannot be one of the reviewed files. It still counts.
    let status = String::from_utf8_lossy(status);
    let lines = status.split_terminator('\0');
    lines
        .filter_map(|line| line.get(3..))
        .map(str::to_owned)
        .collect()
}

/// Whether `id` can be a blob ID. A record may hold anything there.
fn is_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|c| c.is_ascii_hexdigit())
}

/// What git calls the kind of repository that has such IDs, or `None` when this is no whole ID.
fn kind(id: &str) -> Option<&'static str> {
    match id.len() {
        40 if is_id(id) => Some("sha1"),
        64 if is_id(id) => Some("sha256"),
        _ => None,
    }
}

/// Whether two blob IDs are of different kinds, so that they cannot tell whether the content is the same.
pub(crate) fn differ_in_kind(one: &str, other: &str) -> bool {
    let (one, other) = (kind(one), kind(other));
    one.is_some() && other.is_some() && one != other
}

/// The answers of `git cat-file --batch`, one for each of `ids` in turn.
fn read_batch(
    out: ChildStdout,
    ids: Vec<String>,
    mut each: impl FnMut(&str, u64, &mut dyn Read) -> std::io::Result<()>,
) -> Result<()> {
    let mut out = BufReader::new(out);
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
        let mut content = out.by_ref().take(size);
        if kind == "blob" {
            each(&id, size, &mut content)?;
        } else {
            std::io::copy(&mut content, &mut std::io::sink())?;
        }
        let left = content.limit();
        let mut end = [0];
        out.read_exact(&mut end)?;
        if left != 0 || end != *b"\n" {
            bail!("unexpected cat-file output for blob {id}");
        }
    }
    Ok(())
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
