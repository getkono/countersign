//! What this computer remembers of who may sign, outside the repository.
//!
//! Everything in a repository can be replaced by whoever can push to it: the list of signers along with every
//! signature. So the first signature of the list is trusted once, by a person who compared it with what a
//! maintainer says, and from then on each change that counted is remembered too. All of them must still count.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::audit::{ListChange, Report};
use crate::config::Row;
use crate::git::Repo;
use crate::signers::{Signers, effects};
use crate::visible::{visible_line, visible_path};

/// Has the same as a file here, for a computer that remembers nothing, as in CI.
pub const VARIABLE: &str = "COUNTERSIGN_TRUST";

/// Which repository a clone is of. It is in the config of the clone, which nobody can push to.
const CLONE: &str = "countersign.repository";

/// Where to look for what was seen before.
#[derive(Clone)]
pub struct Memory {
    /// Has a file for each repository, with the SHA-256 of a record in each line.
    folder: Option<PathBuf>,
    /// What `VARIABLE` says.
    told: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Nobody signed the list yet, and nothing else is known here.
    Unsigned,
    /// Everything that was seen before still counts, and so do this many later changes.
    Trusted(usize),
    /// Nobody here has trusted the first signature yet.
    Unknown,
    /// The first signature is another one than before.
    Replaced,
    /// This many changes that were seen do not count any more.
    Behind(usize),
}

/// How what the repository says compares with what is remembered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trust {
    pub standing: Standing,
    /// The first signature that is remembered.
    known: Option<String>,
    /// Whether that is in a file here.
    stored: bool,
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn digests(text: &str) -> Result<Vec<String>> {
    let words: Vec<String> = text.split_ascii_whitespace().map(str::to_owned).collect();
    if let Some(wrong) = words.iter().find(|word| !is_digest(word)) {
        bail!("`{}` is not a SHA-256", visible_line(wrong));
    }
    Ok(words)
}

impl Memory {
    /// What this computer and its environment know.
    pub fn here() -> Result<Self> {
        let told = std::env::var(VARIABLE).unwrap_or_default();
        let folder = |name| std::env::var_os(name).filter(|path| !path.is_empty());
        let state = folder("XDG_STATE_HOME").map(PathBuf::from);
        let state = state.filter(|path| path.is_absolute());
        let state = state.or_else(|| Some(PathBuf::from(folder("HOME")?).join(".local/state")));
        Ok(Self {
            folder: state.map(|state| state.join("countersign/trust")),
            told: digests(&told).with_context(|| format!("invalid {VARIABLE}"))?,
        })
    }

    /// One that keeps its files in `folder`.
    pub fn at(folder: PathBuf) -> Self {
        Self {
            folder: Some(folder),
            told: Vec::new(),
        }
    }

    /// The ID of the repository that this clone was of when it was trusted.
    fn clone_of(repo: &Repo) -> Option<String> {
        let id = repo.line(&["config", "--local", "--get", CLONE]).ok()?;
        (!id.is_empty()).then_some(id)
    }

    fn file(&self, repository: &str) -> Result<Option<PathBuf>> {
        // It becomes the name of a file.
        if !repository.bytes().all(|c| c.is_ascii_alphanumeric()) {
            bail!(
                "`{}` is not the ID of a repository",
                visible_line(repository)
            );
        }
        Ok(self.folder.as_ref().map(|folder| folder.join(repository)))
    }

    fn stored(&self, repository: &str) -> Result<Vec<String>> {
        let Some(file) = self.file(repository)? else {
            return Ok(Vec::new());
        };
        let shown = || format!("could not read {}", file.display());
        match fs::read_to_string(&file) {
            Ok(text) => digests(&text).with_context(shown),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(err).with_context(shown),
        }
    }

    /// Compare what `report` says about who may sign with what is known.
    pub fn look(&self, repo: &Repo, report: &Report) -> Result<Trust> {
        // By what the clone was before, so that another ID in the list is no way to seem new.
        let id = Self::clone_of(repo);
        let id = id.unwrap_or_else(|| report.signers.repository().to_owned());
        let stored = self.stored(&id)?;
        let known: Vec<&String> = self.told.iter().chain(&stored).collect();
        let here: BTreeSet<&String> = report.changes.iter().map(|change| &change.digest).collect();
        let missing: BTreeSet<&&String> =
            known.iter().filter(|one| !here.contains(**one)).collect();
        let first = report.changes.first().map(|change| &change.digest);
        let standing = match first {
            None if known.is_empty() => Standing::Unsigned,
            Some(_) if known.is_empty() => Standing::Unknown,
            Some(first) if !known.contains(&first) => Standing::Replaced,
            _ if !missing.is_empty() => Standing::Behind(missing.len()),
            // What is only told does not grow, so there every change would be news forever.
            _ if stored.is_empty() => Standing::Trusted(0),
            _ => {
                let new = report.changes.iter();
                let new = new.filter(|change| !known.contains(&&change.digest));
                Standing::Trusted(new.count())
            }
        };
        Ok(Trust {
            standing,
            known: known.first().map(|first| (*first).clone()),
            stored: !stored.is_empty(),
        })
    }

    /// Trust the signers as they are in `report`, whatever was known before.
    pub fn accept(&self, repo: &Repo, report: &Report) -> Result<()> {
        let changes = report.changes.iter();
        let changes: Vec<&str> = changes.map(|change| &*change.digest).collect();
        if changes.is_empty() {
            bail!("nobody has signed the list of signers yet, so there is nothing to trust");
        }
        self.write(repo, report.signers.repository(), &changes)
    }

    /// Remember the changes that came since. Only where `trust` says that they follow from what is known.
    pub fn keep_up(&self, repo: &Repo, report: &Report, trust: &Trust) -> Result<()> {
        let is_kept = trust.stored && Self::clone_of(repo).is_some();
        match trust.standing {
            Standing::Trusted(new) if trust.stored && !(new == 0 && is_kept) => {
                self.accept(repo, report)
            }
            _ => Ok(()),
        }
    }

    /// Remember a change of the list that was just signed here, as the first one or after `report`.
    pub fn add(&self, repo: &Repo, report: &Report, trust: &Trust, signed: &str) -> Result<()> {
        let is_first = trust.standing == Standing::Unsigned;
        let follows = matches!(trust.standing, Standing::Trusted(_)) && trust.stored;
        if !is_first && !follows {
            return Ok(());
        }
        let changes = report.changes.iter().map(|change| &*change.digest);
        let changes: Vec<&str> = changes.chain([signed]).collect();
        self.write(repo, report.signers.repository(), &changes)
    }

    fn write(&self, repo: &Repo, repository: &str, changes: &[&str]) -> Result<()> {
        let file = self.file(repository)?;
        let file = file.context("there is no HOME folder to remember who may sign in")?;
        let write = || -> Result<()> {
            fs::create_dir_all(file.parent().context("no parent folder")?)?;
            // All of it or nothing, should this be interrupted.
            let whole = file.with_extension(std::process::id().to_string());
            fs::write(&whole, changes.join("\n") + "\n")?;
            Ok(fs::rename(&whole, &file)?)
        };
        write().with_context(|| format!("could not write {}", file.display()))?;
        repo.run(&["config", "--local", CLONE, repository])?;
        Ok(())
    }
}

impl Trust {
    /// Whether what is signed here can be believed. When nothing is yet, there is nothing to believe.
    pub fn holds(&self) -> bool {
        matches!(self.standing, Standing::Unsigned | Standing::Trusted(_))
    }

    /// In a few words, when something is wrong.
    pub fn alarm(&self) -> Option<&'static str> {
        match self.standing {
            Standing::Unsigned | Standing::Trusted(_) => None,
            Standing::Unknown => Some("SIGNERS NOT TRUSTED YET"),
            Standing::Replaced => Some("SIGNERS REPLACED"),
            Standing::Behind(_) => Some("SIGNERS ROLLED BACK"),
        }
    }

    /// What there is to say, for the screen.
    pub fn rows(&self, report: &Report) -> Vec<(Row, String)> {
        let mut rows = Vec::new();
        let mut say = |row, text: &str| rows.push((row, text.to_owned()));
        let first = report.changes.first();
        match self.standing {
            Standing::Unsigned => say(
                Row::Text,
                "Nobody has signed the list of signers yet. Whoever signs it first trusts it with that.",
            ),
            Standing::Trusted(0) => say(Row::Heading, "You trust the signers of this repository."),
            Standing::Trusted(new) => {
                say(
                    Row::Heading,
                    "WHO MAY SIGN HAS CHANGED SINCE YOU LAST LOOKED.",
                );
                say(
                    Row::Text,
                    "Somebody who could decide that signed it. If you did not expect it, ask them.",
                );
                let from = report.changes.len() - new;
                rows.extend(changed(&report.changes, from));
                return rows;
            }
            Standing::Unknown => {
                say(
                    Row::Removed,
                    "NOBODY ON THIS COMPUTER HAS TRUSTED THE SIGNERS OF THIS REPOSITORY YET.",
                );
                say(
                    Row::Text,
                    "Whoever can push could have replaced them all, and nothing in the repository would show \
                     it. Ask a maintainer for the number of the first signature, by another way than this \
                     repository. `countersign trust` shows it to them.",
                );
            }
            Standing::Replaced => {
                say(
                    Row::Removed,
                    "THE SIGNERS OF THIS REPOSITORY WERE REPLACED.",
                );
                say(
                    Row::Text,
                    "The first signature is not the one you trusted, so nothing signed here can be \
                     believed, whatever names it has. Do not sign, release or run this before a maintainer \
                     has told you why, by another way than this repository.",
                );
            }
            Standing::Behind(missing) => {
                let text = match missing {
                    1 => "A CHANGE OF WHO MAY SIGN IS MISSING.".to_owned(),
                    many => format!("{many} CHANGES OF WHO MAY SIGN ARE MISSING."),
                };
                say(Row::Removed, &text);
                say(
                    Row::Text,
                    "This computer has seen what is missing. Is this an older branch? Then merge the main \
                     branch. If not, somebody took it back, and a key that was dropped or retired may sign \
                     again. Do not sign or release before you know why.",
                );
            }
        }
        if let (Standing::Replaced | Standing::Behind(_), Some(known)) =
            (&self.standing, &self.known)
        {
            rows.push((Row::Text, String::new()));
            rows.push((Row::Heading, "The first signature you trusted:".to_owned()));
            rows.push((Row::Text, format!("  {known}")));
        }
        if let Some(first) = first {
            let (by, on) = (visible_line(&first.by), &first.on);
            rows.push((Row::Text, String::new()));
            rows.push((Row::Heading, "The first signature here:".to_owned()));
            rows.push((Row::Text, format!("  {}", first.digest)));
            let text = format!("  It says that it is by {by}, on {on}.");
            rows.push((Row::Text, text));
        }
        rows.push((Row::Text, String::new()));
        rows.push((Row::Heading, "Who may sign here:".to_owned()));
        let who = report.signers.lines().into_iter();
        rows.extend(who.map(|line| (Row::Text, format!("  {line}"))));
        if matches!(self.standing, Standing::Trusted(_))
            && let (Some(first), Some(last)) = (first, report.changes.last())
        {
            let value = if report.changes.len() == 1 {
                first.digest.clone()
            } else {
                format!("{} {}", first.digest, last.digest)
            };
            let about = format!(
                "For CI, set {VARIABLE} to this, in the settings of its host and not in a file here:"
            );
            rows.extend([
                (Row::Text, String::new()),
                (Row::Heading, about),
                (Row::Text, format!("  {value}")),
            ]);
        }
        rows
    }
}

/// What the changes after the first `from` did.
fn changed(changes: &[ListChange], from: usize) -> Vec<(Row, String)> {
    let mut rows = Vec::new();
    for at in from..changes.len() {
        let change = &changes[at];
        let (by, id) = (visible_line(&change.by), visible_path(&change.id));
        rows.push((Row::Text, String::new()));
        let text = format!("By {by} on {}, record {id}:", change.on);
        rows.push((Row::Heading, text));
        let nobody = Signers::default();
        let before = at.checked_sub(1).map_or(&nobody, |at| &changes[at].signers);
        let found = effects(before, &change.signers);
        if change.vouched > 0 {
            let records = if change.vouched == 1 {
                "record"
            } else {
                "records"
            };
            let text = format!("  it vouches for {} earlier {records}", change.vouched);
            rows.push((Row::Text, text));
        }
        if found.is_empty() {
            rows.push((Row::Text, "  nobody gained or lost anything".to_owned()));
        }
        rows.extend(found);
    }
    rows
}
