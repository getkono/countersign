//! Which records of a key still count once it is retired, while somebody chooses.
//!
//! The choice stays in this checkout and proves nothing. It only decides which records the signature of the list
//! of signers will name, and from then on that signature alone counts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::config::{RECORDS, Row};
use crate::git::{Repo, sha256};
use crate::notes::write_whole;
use crate::record::{Frozen, Kind, Record};
use crate::visible::{visible_line, visible_path};

/// By key, the SHA-256 of each record that was chosen.
pub(crate) type Choices = BTreeMap<String, BTreeSet<String>>;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    #[serde(default)]
    keep: Vec<Frozen>,
}

/// A key that the list of signers as written retires, before somebody signed that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retiring {
    pub key: String,
    /// Whose it is.
    pub name: String,
    /// Its last day, if it has one.
    pub last: Option<Date>,
    /// All of its records that count until then, oldest first.
    pub records: Vec<Kept>,
}

/// A record of such a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub id: String,
    /// The SHA-256 of what was signed.
    pub digest: String,
    /// What it says, in words for the screen.
    pub about: String,
    /// Whether it still counts once the list is signed.
    pub counts: bool,
    /// What of it holds even when it does not count, in words for the screen.
    pub holds: Option<&'static str>,
}

impl Kept {
    /// `is_change` is whether it made a change of the list of signers that counts.
    pub(crate) fn new(record: &Record, counts: bool, is_change: bool) -> Self {
        let body = &record.body;
        let files = body.files.iter().map(|pin| &pin.path);
        let mut paths = files.chain(body.removed.iter().map(|removal| &removal.path));
        let first = paths
            .next()
            .map_or(String::new(), |path| visible_path(path));
        let more = match paths.count() {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        Self {
            id: record.id.clone(),
            digest: record.digest.clone(),
            about: format!("{} {first}{more}", body.kind),
            counts,
            holds: match body.kind {
                Kind::Withdraw => Some("it holds"),
                _ => is_change.then_some("its change of the signers holds"),
            },
        }
    }

    /// What holds of it although it was left out.
    fn holds_anyway(&self) -> Option<&'static str> {
        self.holds.filter(|_| !self.counts)
    }

    /// What it is, for the screen.
    pub fn label(&self) -> String {
        let holds = self.holds_anyway();
        let holds = holds.map_or(String::new(), |holds| format!("({holds})  "));
        format!("{}  {holds}{}", visible_path(&self.id), self.about)
    }
}

impl Retiring {
    /// What the signature of the list says about it.
    pub(crate) fn frozen(&self) -> Frozen {
        Frozen {
            key: self.key.clone(),
            records: self.chosen(),
        }
    }

    /// The SHA-256 of each record that still counts.
    pub fn chosen(&self) -> Vec<String> {
        let kept = self.records.iter().filter(|record| record.counts);
        kept.map(|record| record.digest.clone()).collect()
    }

    /// Let those of `digests` count, and no others.
    pub fn keep(&mut self, digests: &BTreeSet<String>) {
        for record in &mut self.records {
            record.counts = digests.contains(&record.digest);
        }
    }

    /// The record whose ID is `id` or starts with it.
    pub fn find(&self, id: &str) -> Result<&Kept> {
        let mut found: Vec<&Kept> = self.records.iter().collect();
        found.retain(|record| record.id.starts_with(id));
        if let Some(same) = found.iter().find(|record| record.id == id) {
            return Ok(same);
        }
        let (id, name) = (visible_path(id), visible_line(&self.name));
        match found[..] {
            [] => bail!("no record {id} by this key of {name} counts"),
            [record] => Ok(record),
            _ => bail!("{id} is the start of more than one record by this key of {name}"),
        }
    }

    /// What comes of signing the list for this key.
    pub fn rows(&self) -> Vec<(Row, String)> {
        let who = format!("{} of {} is retired.", self.key, visible_line(&self.name));
        let (kept, gone): (Vec<&Kept>, Vec<&Kept>) =
            self.records.iter().partition(|record| record.counts);
        let holds = gone.iter().any(|record| record.holds_anyway().is_some());
        let text = match kept.len() {
            0 if holds => format!("{who} Of what it signed, only what is marked here holds."),
            0 => format!("{who} Nothing it signed counts."),
            1 => format!("{who} This record of it still counts:"),
            many => format!("{who} These {many} records still count:"),
        };
        let mut rows = vec![(Row::Heading, text)];
        if let Some(last) = self.last.filter(|_| !kept.is_empty()) {
            let text = "Its last day is {}. The date in a record is only what it says itself.";
            rows.push((Row::Text, text.replace("{}", &last.to_string())));
        }
        let row = |record: &Kept| format!("  {}", record.label());
        rows.extend(kept.into_iter().map(|record| (Row::Text, row(record))));
        if !gone.is_empty() {
            let text = match gone.len() {
                1 => "This one does not, as chosen here:".to_owned(),
                many => format!("These {many} do not, as chosen here:"),
            };
            rows.push((Row::Heading, text));
            rows.extend(gone.into_iter().map(|record| (Row::Removed, row(record))));
        }
        if holds {
            let text = "Withdrawals and changes of the signers hold whatever is chosen. To take back such a \
                        change, like a key that was added, edit the list.";
            rows.push((Row::Text, text.to_owned()));
        }
        rows
    }
}

/// Where the choices are. Each linked worktree has its own, like the list that they are about.
pub(crate) fn file(repo: &Repo) -> Result<PathBuf> {
    let folder = repo.line(&["rev-parse", "--absolute-git-dir"])?;
    Ok(PathBuf::from(folder).join("countersign/keep.toml"))
}

pub(crate) fn load(repo: &Repo) -> Result<Choices> {
    let file = file(repo)?;
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Choices::new()),
        Err(err) => return Err(err).with_context(|| format!("could not read {}", file.display())),
    };
    // Without it all records would count, so what cannot be read is no choice to skip.
    let written: Written = toml::from_str(&text)
        .map_err(|err| anyhow::anyhow!("{}", visible_line(err.message())))
        .with_context(|| {
            let file = file.display();
            format!("{file} does not say which records of a retired key count. Delete it and choose again")
        })?;
    let written = written.keep.into_iter();
    Ok(written
        .map(|keep| (keep.key, keep.records.into_iter().collect()))
        .collect())
}

/// The records of `key` that were chosen here, or `None` when nobody chose.
pub fn chosen(repo: &Repo, key: &str) -> Result<Option<Vec<String>>> {
    let chosen = load(repo)?.remove(key);
    Ok(chosen.map(|records| records.into_iter().collect()))
}

/// Choose which records of `key` still count once the list of signers is signed here. Without `records`, all
/// that there are then.
pub fn choose(repo: &Repo, key: &str, records: Option<&[String]>) -> Result<()> {
    let mut choices = load(repo)?;
    let before = choices.remove(key);
    if let Some(records) = records {
        choices.insert(key.to_owned(), records.iter().cloned().collect());
    } else if before.is_none() {
        return Ok(());
    }
    let keep = choices.into_iter().map(|(key, records)| Frozen {
        key,
        records: records.into_iter().collect(),
    });
    let written = Written {
        keep: keep.collect(),
    };
    write_whole(&file(repo)?, &toml::to_string(&written)?)
}

/// The SHA-256 of every record that the commit `rev` has, whether or not its signature is valid.
pub fn records_in(repo: &Repo, rev: &str) -> Result<BTreeSet<String>> {
    let commit = repo.commit(rev)?;
    let entries = repo.entries(&commit)?.into_iter();
    let records = entries.filter(|entry| {
        let name = entry.path.strip_prefix(RECORDS);
        name.is_some_and(|name| name.starts_with('/') && name.ends_with(".toml"))
    });
    let records = repo.committed(records.map(|entry| entry.blob).collect())?;
    Ok(records.values().map(|text| sha256(text)).collect())
}
