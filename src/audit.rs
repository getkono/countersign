//! Decides what each file's state is. Commits are never consulted, only content.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::config::{CONFIG, Config, SIGNERS, Signers, Tier, parse_signers};
use crate::git::{Entry, Repo, text};
use crate::record::{self, Body, Kind, Pin, Record, Removal};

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
    /// Audited before, but not as it is now. Holds the last audited blob.
    Changed {
        base: String,
        on: String,
    },
    /// Taken back, and not audited again since.
    Withdrawn {
        by: String,
        on: String,
        reason: String,
        /// The last audited blob, when it is another one.
        base: Option<String>,
    },
    New,
    Outside,
}

#[derive(Clone, Debug)]
pub struct File {
    /// What is there now or, when it is `gone`, what was last recorded there.
    pub entry: Entry,
    /// Recorded once, and not in this revision.
    pub gone: bool,
    pub tier: Tier,
    pub state: State,
    /// The last audited content, unless it is withdrawn already.
    pub audited: Option<Pin>,
}

impl File {
    pub fn needs_review(&self) -> bool {
        matches!(
            self.state,
            State::Changed { .. } | State::Withdrawn { .. } | State::New
        )
    }

    pub fn blocks(&self) -> bool {
        self.tier == Tier::Locked && self.needs_review()
    }

    /// The last audited blob, when it differs from the current one.
    pub fn base(&self) -> Option<&str> {
        match &self.state {
            State::Changed { base, .. } => Some(base),
            State::Withdrawn { base, .. } => base.as_deref(),
            _ => None,
        }
    }
}

pub struct Report {
    pub commit: String,
    /// Every file in the revision, and every one gone from it without an audit of the removal.
    pub files: Vec<File>,
    /// Reasons to block that belong to no file.
    pub problems: Vec<String>,
    /// Records that do not count because their key may not sign.
    pub refused: Vec<String>,
    /// Who may sign the next record.
    pub signers: Signers,
    /// The signers blob the next change of signers must be compared with.
    pub signers_base: Option<String>,
    /// When the newest record was made. The next one must be later to count as newer.
    pub newest: Option<jiff::Timestamp>,
}

impl Report {
    pub fn blocked(&self) -> bool {
        !self.problems.is_empty() || self.files.iter().any(File::blocks)
    }

    /// A record of `kind` about `files`, whether they are there or gone.
    ///
    /// A withdrawal names the last audited content of each, not what is there now.
    pub fn body(&self, kind: Kind, reason: Option<String>, files: &[&File]) -> Body {
        if kind == Kind::Withdraw {
            let pins = files.iter().filter_map(|file| file.audited.clone());
            return Body::new(kind, reason, pins.collect(), Vec::new()).after(self.newest);
        }
        let (gone, there): (Vec<&File>, Vec<&File>) = files.iter().partition(|file| file.gone);
        let removal = |file: &File| Removal {
            path: file.entry.path.clone(),
            base: file.entry.blob.clone(),
        };
        Body::new(
            kind,
            reason,
            there.into_iter().map(|file| self.pin(file)).collect(),
            gone.into_iter().map(removal).collect(),
        )
        .after(self.newest)
    }

    /// What a record says about `file`, which must be there.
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

    let (records, broken) = record::load(repo)?;
    let trust = trust(repo, &records, signers_entry.as_ref())?;
    let mut refused = Vec::new();

    // Dropping a key ends what it approved, not the fact that a file was there, or gone, when it
    // signed. So every record stays in the history, and only some of them can approve.
    let mut history: BTreeMap<&str, Known> = BTreeMap::new();
    for record in &records {
        let counts = trust.approved.is_some() && trust.signers.contains_key(&record.key);
        if !counts {
            refused.push(format!("record {}: {} may not sign", record.id, record.key));
        }
        if record.body.kind == Kind::Withdraw {
            for pin in &record.body.files {
                let known = history.entry(&pin.path).or_default();
                let after = known.said.len();
                known.withdrawn.push(Withdrawal { record, pin, after });
            }
            continue;
        }
        let mut say = |path, pin| {
            history.entry(path).or_default().said.push(Said {
                record,
                pin,
                counts,
            });
        };
        for pin in &record.body.files {
            say(&pin.path, Some(pin));
        }
        for removal in &record.body.removed {
            say(&removal.path, None);
        }
    }

    let paths: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    let gone: Vec<File> = history
        .iter()
        .filter(|(path, _)| !paths.contains(*path) && !path.starts_with(".countersign/"))
        .filter_map(|(path, known)| gone(known, config.tier(path), &trust))
        .collect();

    // What a broken record names cannot be believed, so a removed file may be hidden in it.
    let mut problems = broken;
    if signers_entry.is_none() {
        problems.push(format!("{SIGNERS} is missing; run `countersign init`"));
    }
    for scope in &config.scopes {
        if !paths.iter().any(|path| scope.contains(path)) {
            problems.push(format!("scope `{}` matches no file", scope.name));
        }
    }

    let nothing = Known::default();
    let mut files: Vec<File> = entries
        .into_iter()
        .map(|entry| {
            let tier = config.tier(&entry.path);
            let known = history.get(entry.path.as_str()).unwrap_or(&nothing);
            let all = &known.said[..];
            let standing = standing(all, false);
            let withdrawn = known.withdrawal(&entry.mode, &entry.blob).map(|record| {
                let base = match &trust.approved {
                    Some(ok) if entry.path == SIGNERS => Some(&ok.blob),
                    _ => last_audited(all).map(|(_, pin)| &pin.blob),
                };
                State::Withdrawn {
                    by: name(&trust.signers, &record.key),
                    on: day(record),
                    reason: record.body.reason.clone().unwrap_or_default(),
                    base: base.filter(|base| **base != entry.blob).cloned(),
                }
            });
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
                CONFIG => {
                    let newest = standing.iter().rposition(|said| said.counts);
                    let newest = &standing[newest.unwrap_or(standing.len())..];
                    state(Some(&entry), newest, all, &trust)
                }
                _ => state(Some(&entry), standing, all, &trust),
            };
            let state = match withdrawn {
                Some(withdrawn) if tier != Tier::Outside => withdrawn,
                _ => state,
            };
            File {
                entry,
                gone: false,
                tier,
                state,
                audited: known.audited(),
            }
        })
        .collect();
    files.extend(gone);
    files.sort_by(|a, b| a.entry.path.cmp(&b.entry.path));

    Ok(Report {
        commit,
        files,
        problems,
        refused,
        signers: trust.signers,
        signers_base: trust.approved.map(|ok| ok.blob),
        newest: records.last().map(|record| record.body.created),
    })
}

/// One thing a record says about a path.
struct Said<'a> {
    record: &'a Record,
    /// What was there, or `None` when it was gone.
    pin: Option<&'a Pin>,
    /// Whether its key may sign. If not, it can end an approval but never be one.
    counts: bool,
}

/// A record that takes back what others said of `pin`.
struct Withdrawal<'a> {
    record: &'a Record,
    pin: &'a Pin,
    /// How many things had been said about the path by then. Only what follows can approve again.
    after: usize,
}

/// Everything recorded about one path, oldest first.
#[derive(Default)]
struct Known<'a> {
    said: Vec<Said<'a>>,
    /// Kept apart, because taking content back says nothing about it being there or gone.
    withdrawn: Vec<Withdrawal<'a>>,
}

impl<'a> Known<'a> {
    /// The record that withdrew this content, unless an audit has covered it again since.
    ///
    /// It holds whoever signed it, so dropping a key cannot bring back what that key withdrew.
    fn withdrawal(&self, mode: &str, blob: &str) -> Option<&'a Record> {
        let same = |pin: &Pin| pin.mode == mode && pin.blob == blob;
        let last = self.withdrawn.iter().rev().find(|last| same(last.pin))?;
        let again = self.said[last.after..].iter().any(|said| {
            said.counts && said.record.body.kind == Kind::Audit && said.pin.is_some_and(same)
        });
        (!again).then_some(last.record)
    }

    /// What a withdrawal signed now would name.
    fn audited(&self) -> Option<Pin> {
        let (_, pin) = last_audited(&self.said)?;
        let standing = self.withdrawal(&pin.mode, &pin.blob).is_none();
        standing.then(|| Pin {
            base: None,
            ..pin.clone()
        })
    }
}

/// What is not over yet of `all`, oldest first, for a path that is there or `gone`.
///
/// A removal ends every approval of the content before it, and content ends every removal.
fn standing<'a, 'b>(all: &'b [Said<'a>], gone: bool) -> &'b [Said<'a>] {
    let ended = all.iter().rposition(|said| said.pin.is_none() != gone);
    &all[ended.map_or(0, |index| index + 1)..]
}

/// The last content of a path that a person audited.
fn last_audited<'a>(all: &[Said<'a>]) -> Option<(&'a Record, &'a Pin)> {
    all.iter()
        .rev()
        .filter(|said| said.counts && said.record.body.kind == Kind::Audit)
        .find_map(|said| Some((said.record, said.pin?)))
}

/// The last content recorded at a path, preferring what a key that may sign recorded.
///
/// Content from before a removal that counts was reviewed as removed, so anything later wins.
fn last_there<'a>(all: &[Said<'a>]) -> Option<&'a Pin> {
    let last = |all: &[Said<'a>]| {
        let counted = all.iter().rev().filter(|said| said.counts);
        let pin = counted.filter_map(|said| said.pin).next();
        pin.or_else(|| all.iter().rev().find_map(|said| said.pin))
    };
    let removed = all
        .iter()
        .rposition(|said| said.counts && said.pin.is_none());
    last(&all[removed.map_or(0, |index| index + 1)..]).or_else(|| last(all))
}

/// A path with no file where something was once recorded, or `None` when nobody has to know about
/// it any more.
fn gone(known: &Known, tier: Tier, trust: &Trust) -> Option<File> {
    let all = &known.said[..];
    let pin = last_there(all)?;
    let state = state(None, standing(all, true), all, trust);
    if tier == Tier::Outside || matches!(state, State::Audited { .. }) {
        return None;
    }
    Some(File {
        entry: Entry {
            path: pin.path.clone(),
            mode: pin.mode.clone(),
            blob: pin.blob.clone(),
        },
        gone: true,
        tier,
        state,
        audited: known.audited(),
    })
}

/// The state of a path that holds `entry`, or nothing, when only `current` can approve that.
fn state(entry: Option<&Entry>, current: &[Said], all: &[Said], trust: &Trust) -> State {
    let covering = |kind| {
        let covers = move |said: &&Said| {
            said.counts
                && said.record.body.kind == kind
                && match (said.pin, entry) {
                    (Some(pin), Some(entry)) => pin.blob == entry.blob && pin.mode == entry.mode,
                    (None, None) => true,
                    _ => false,
                }
        };
        current.iter().rev().find(covers).map(|said| said.record)
    };
    if let Some(record) = covering(Kind::Audit) {
        return State::Audited {
            by: name(&trust.signers, &record.key),
            on: day(record),
        };
    }
    if let Some(record) = covering(Kind::Waive) {
        return State::Waived {
            by: name(&trust.signers, &record.key),
            on: day(record),
            reason: record.body.reason.clone().unwrap_or_default(),
        };
    }
    match last_audited(all) {
        Some((record, pin)) => State::Changed {
            base: pin.blob.clone(),
            on: day(record),
        },
        None => State::New,
    }
}

/// Audited files that `HEAD` itself changed or removed, and files it added beside audited ones.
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
