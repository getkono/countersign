//! Decides what each file's state is. Commits are never consulted, only content.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result, bail};

use crate::config::{CONFIG, Config, SIGNERS, Signers, Tier, parse_signers};
use crate::git::{Entry, Repo, text};
use crate::record::{self, Kind, Pin, Record};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Audited {
        by: String,
        on: String,
    },
    Waived {
        by: String,
        on: String,
        reason: String,
    },
    /// Audited before, but not with this content. Holds the last audited blob.
    Changed {
        base: String,
        on: String,
    },
    New,
    Outside,
}

#[derive(Clone, Debug)]
pub struct File {
    pub entry: Entry,
    pub tier: Tier,
    pub state: State,
}

impl File {
    pub fn needs_review(&self) -> bool {
        matches!(self.state, State::Changed { .. } | State::New)
    }

    pub fn blocks(&self) -> bool {
        self.tier == Tier::Locked && self.needs_review()
    }

    /// The last audited blob, when it differs from the current one.
    pub fn base(&self) -> Option<&str> {
        match &self.state {
            State::Changed { base, .. } => Some(base),
            _ => None,
        }
    }
}

pub struct Report {
    pub commit: String,
    pub files: Vec<File>,
    /// Audited once, gone now.
    pub removed: Vec<String>,
    /// Reasons to block that belong to no file.
    pub problems: Vec<String>,
    /// Records that do not count, and why.
    pub refused: Vec<String>,
    /// Who may sign the next record.
    pub signers: Signers,
    /// The signers blob the next change of signers must be compared with.
    pub signers_base: Option<String>,
}

impl Report {
    pub fn blocked(&self) -> bool {
        !self.problems.is_empty() || self.files.iter().any(File::blocks)
    }

    /// What a record says about `file`.
    pub fn pin(&self, file: &File) -> Pin {
        let base = if file.entry.path == SIGNERS {
            self.signers_base.clone()
        } else {
            file.base().map(str::to_owned)
        };
        Pin {
            path: file.entry.path.clone(),
            mode: file.entry.mode.clone(),
            blob: file.entry.blob.clone(),
            base,
        }
    }
}

/// The signers a person has approved, followed from the first record to the last.
struct Trust {
    /// The approved list, with who approved it and when.
    approved: Option<Approval>,
    signers: Signers,
}

struct Approval {
    blob: String,
    by: String,
    on: String,
}

impl Approval {
    fn new(record: &Record, pin: &Pin, signers: &Signers) -> Self {
        Self {
            blob: pin.blob.clone(),
            by: name(signers, &record.key),
            on: day(record),
        }
    }
}

fn name(signers: &Signers, key: &str) -> String {
    match signers.get(key) {
        Some(name) if !name.is_empty() => name.clone(),
        _ => key.to_owned(),
    }
}

fn day(record: &Record) -> String {
    record.body.created.strftime("%Y-%m-%d").to_string()
}

/// Each change of signers must be signed by a key from the list before it. The first is trusted.
fn trust(repo: &Repo, records: &[Record], current: Option<&Entry>) -> Result<Trust> {
    let list = |blob: &str| -> Result<Signers> {
        if current.is_some_and(|entry| entry.blob == blob) {
            return parse_signers(&read(repo, SIGNERS)?);
        }
        parse_signers(&text(repo.blob(blob)?)?)
    };
    let changes: Vec<(&Record, &Pin)> = records
        .iter()
        .filter(|record| record.body.kind == Kind::Audit)
        .flat_map(|record| record.body.files.iter().map(move |pin| (record, pin)))
        .filter(|(_, pin)| pin.path == SIGNERS)
        .collect();

    let mut firsts = Vec::new();
    for (record, pin) in changes.iter().filter(|(_, pin)| pin.base.is_none()) {
        if list(&pin.blob)?.contains_key(&record.key) {
            firsts.push((*record, *pin));
        }
    }
    let first = match firsts[..] {
        [] => {
            // Nothing signed yet: the file as written says who may sign it.
            let signers = current.map_or(Ok(Signers::new()), |entry| list(&entry.blob))?;
            return Ok(Trust {
                approved: None,
                signers,
            });
        }
        [first] => first,
        _ => bail!("{SIGNERS} has more than one first signature; remove the one you did not make"),
    };

    let mut signers = list(&first.1.blob)?;
    let mut approved = Approval::new(first.0, first.1, &signers);
    for (record, pin) in changes {
        if pin.base.as_ref() == Some(&approved.blob) && signers.contains_key(&record.key) {
            approved = Approval::new(record, pin, &signers);
            signers = list(&pin.blob)?;
        }
    }
    Ok(Trust {
        approved: Some(approved),
        signers,
    })
}

/// The state of every file in `rev`.
///
/// `.countersign/` itself is read from the working tree, so records count as soon as they are signed.
pub fn report(repo: &Repo, config: &Config, rev: &str) -> Result<Report> {
    let commit = repo.commit(rev)?;
    let mut entries = repo.entries(&commit)?;
    entries.retain(|entry| !entry.path.starts_with(".countersign/"));
    let signers_entry = repo.worktree_entry(SIGNERS)?;
    entries.extend(repo.worktree_entry(CONFIG)?);
    entries.extend(signers_entry.clone());
    entries.sort_by(|a, b| a.path.cmp(&b.path));

    let (records, mut refused) = record::load(repo)?;
    let trust = trust(repo, &records, signers_entry.as_ref())?;
    let (records, unknown): (Vec<_>, Vec<_>) = records
        .into_iter()
        .partition(|record| trust.approved.is_some() && trust.signers.contains_key(&record.key));
    refused.extend(
        unknown
            .iter()
            .map(|record| format!("record {}: {} may not sign", record.id, record.key)),
    );

    let mut pins: HashMap<&str, Vec<(&Record, &Pin)>> = HashMap::new();
    for record in &records {
        for pin in &record.body.files {
            pins.entry(&pin.path).or_default().push((record, pin));
        }
    }

    let paths: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    let removed = pins
        .keys()
        .filter(|path| !paths.contains(*path) && config.tier(path) == Tier::Locked)
        .map(|path| (*path).to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut problems = Vec::new();
    if signers_entry.is_none() {
        problems.push(format!("{SIGNERS} is missing; run `countersign init`"));
    }
    for scope in &config.scopes {
        if !paths.iter().any(|path| scope.contains(path)) {
            problems.push(format!("scope `{}` matches no file", scope.name));
        }
    }

    let files = entries
        .into_iter()
        .map(|entry| {
            let tier = config.tier(&entry.path);
            let known = pins.get(entry.path.as_str()).map_or(&[][..], Vec::as_slice);
            let state = match entry.path.as_str() {
                _ if tier == Tier::Outside => State::Outside,
                SIGNERS => match &trust.approved {
                    Some(ok) if ok.blob == entry.blob => State::Audited {
                        by: ok.by.clone(),
                        on: ok.on.clone(),
                    },
                    Some(ok) => State::Changed {
                        base: ok.blob.clone(),
                        on: ok.on.clone(),
                    },
                    None => State::New,
                },
                // Only the newest approval counts, so going back to an older config, which may
                // lock less, needs a signature again.
                CONFIG => state(
                    &entry,
                    &known[known.len().saturating_sub(1)..],
                    known,
                    &trust,
                ),
                _ => state(&entry, known, known, &trust),
            };
            File { entry, tier, state }
        })
        .collect();

    Ok(Report {
        commit,
        files,
        removed,
        problems,
        refused,
        signers: trust.signers,
        signers_base: trust.approved.map(|ok| ok.blob),
    })
}

fn state(
    entry: &Entry,
    current: &[(&Record, &Pin)],
    all: &[(&Record, &Pin)],
    trust: &Trust,
) -> State {
    let covering = |kind| {
        current.iter().rev().find(move |(record, pin)| {
            record.body.kind == kind && pin.blob == entry.blob && pin.mode == entry.mode
        })
    };
    if let Some((record, _)) = covering(Kind::Audit) {
        return State::Audited {
            by: name(&trust.signers, &record.key),
            on: day(record),
        };
    }
    if let Some((record, _)) = covering(Kind::Waive) {
        return State::Waived {
            by: name(&trust.signers, &record.key),
            on: day(record),
            reason: record.body.reason.clone().unwrap_or_default(),
        };
    }
    match all
        .iter()
        .rev()
        .find(|(record, _)| record.body.kind == Kind::Audit)
    {
        Some((record, pin)) => State::Changed {
            base: pin.blob.clone(),
            on: day(record),
        },
        None => State::New,
    }
}

/// Audited files that `HEAD` itself changed, and files it added beside audited ones.
pub fn touched(repo: &Repo, config: &Config) -> Result<Vec<String>> {
    let Ok(parent) = repo.commit("HEAD^") else {
        return Ok(Vec::new());
    };
    let before: BTreeMap<String, bool> = report(repo, config, &parent)?
        .files
        .into_iter()
        .filter(|file| file.tier == Tier::Locked)
        .map(|file| (file.entry.path.clone(), !file.needs_review()))
        .collect();
    let after = report(repo, config, "HEAD")?;
    let started = |path: &str| {
        config.scopes.iter().any(|scope| {
            scope.contains(path) && before.iter().any(|(path, ok)| *ok && scope.contains(path))
        })
    };
    Ok(after
        .files
        .iter()
        .filter(|file| file.blocks())
        .filter(|file| match before.get(&file.entry.path) {
            Some(passed) => *passed,
            None => started(&file.entry.path),
        })
        .map(|file| file.entry.path.clone())
        .collect())
}

pub fn read(repo: &Repo, path: &str) -> Result<String> {
    std::fs::read_to_string(repo.root.join(path)).with_context(|| format!("could not read {path}"))
}
