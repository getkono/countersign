//! Decides what each file's state is. Commits are never consulted, only content.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::config::{CONFIG, Config, SIGNERS, Signers, Tier, parse_signers, together};
use crate::git::{Entry, Repo, SUBMODULE, sha256, text};
use crate::preview::{visible_line, visible_path};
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
    /// Audited before, but not as it is now.
    Changed {
        /// The last audited blob, unless what this clone has under that ID is not what was audited,
        /// or it is an older config that is back.
        base: Option<String>,
        on: String,
    },
    /// Taken back, and not audited again since.
    Withdrawn {
        by: String,
        on: String,
        reason: String,
        /// The last audited blob, as for `Changed`, when it is another one.
        base: Option<String>,
    },
    New,
    /// Not for a person to review here, or nobody has decided that yet.
    Unreviewed,
}

#[derive(Clone, Debug)]
pub struct File {
    /// What is there now or, when it is `gone`, what was last recorded there.
    pub entry: Entry,
    /// Recorded once, and not in this revision.
    pub gone: bool,
    pub tier: Tier,
    /// The tier, and what decides it, in words for the screen.
    pub decided: String,
    /// The area it belongs to, when there is one.
    pub area: Option<String>,
    pub state: State,
    /// When other content was audited here later than this, which is audited too.
    pub newer: Option<String>,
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
        self.tier == Tier::Undecided || self.tier == Tier::Locked && self.needs_review()
    }

    /// The last audited blob, when the current content is to be compared with it.
    pub fn base(&self) -> Option<&str> {
        match &self.state {
            State::Changed { base, .. } | State::Withdrawn { base, .. } => base.as_deref(),
            _ => None,
        }
    }
}

pub struct Report {
    pub commit: String,
    /// Every file in the revision, and every one gone from it without an audit of the removal.
    pub files: Vec<File>,
    /// Paths gone like those in `files`, but in a tier that nobody reviews. In another tier they would
    /// wait for a review.
    pub gone_unreviewed: Vec<String>,
    /// Reasons to block that belong to no file.
    pub problems: Vec<String>,
    /// Entries of the config that cover no file, although a file missing from them would not be locked.
    pub unused: Vec<String>,
    /// Records that do not count, because their key may not sign or they lack a SHA-256.
    pub refused: Vec<String>,
    /// Files that came to open folders, or why that is unknown. It decides nothing.
    pub added: std::result::Result<Added, String>,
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

    /// Every path this knows of, each with whether it is gone.
    pub fn paths(&self) -> impl Iterator<Item = (&str, bool)> {
        let files = self.files.iter();
        let files = files.map(|file| (file.entry.path.as_str(), file.gone));
        files.chain(self.gone_unreviewed.iter().map(|path| (&**path, true)))
    }

    /// Files that no entry of the config covers, as whole folders where that says it. Beside each is how
    /// many files it stands for.
    pub fn undecided(&self) -> Vec<(String, usize)> {
        self.those(|file| file.tier == Tier::Undecided)
    }

    /// The files that came to open folders since then, in the same way.
    pub fn those_added(&self, added: &Added) -> Vec<(String, usize)> {
        self.those(|file| added.paths.contains(&file.entry.path))
    }

    fn those(&self, are: impl Fn(&File) -> bool) -> Vec<(String, usize)> {
        let there = self.files.iter().filter(|file| !file.gone);
        let all = there.map(|file| (&*file.entry.path, are(file).then_some(())));
        let found = together(&all.collect::<Vec<_>>()).into_iter();
        found.map(|(name, count, ())| (name, count)).collect()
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
            sha256: file.entry.sha256.clone(),
            base,
        }
    }
}

/// The signers a person has approved, followed from the first record to the last.
struct Trust {
    /// The approved list, with who approved it and when.
    approved: Option<Approval>,
    /// The records whose change of the list counts, oldest first.
    changes: Vec<String>,
    /// The list the first of them approved.
    first: Signers,
    signers: Signers,
}

struct Approval {
    pin: Pin,
    by: String,
    on: String,
}

impl Approval {
    fn new(record: &Record, pin: &Pin, signers: &Signers) -> Self {
        Self {
            pin: pin.clone(),
            by: name(signers, &record.key),
            on: day(record),
        }
    }
}

pub(crate) fn name(signers: &Signers, key: &str) -> String {
    match signers.get(key) {
        Some(name) if !name.is_empty() => name.clone(),
        _ => key.to_owned(),
    }
}

pub(crate) fn day(record: &Record) -> String {
    record.body.created.strftime("%Y-%m-%d").to_string()
}

/// What the records say about who may sign.
pub(crate) enum Followed<'a> {
    /// Nobody has signed a list yet.
    Nothing,
    /// The records contradict each other. This says how to settle it.
    Unclear(String),
    /// Every change that counts, from the first signature on, and the list that the last one approved.
    Changes(Vec<(&'a Record, &'a Pin)>, Signers),
}

/// Follow the list of signers from its first signature on. `records` are oldest first.
///
/// Each change must be signed by a key from the list before it. The first is trusted. Where several
/// start from the same list, `Changes::settle` says which one counts.
pub(crate) fn follow<'a>(
    records: &[&'a Record],
    list: impl Fn(&Pin) -> Result<Signers>,
) -> Result<Followed<'a>> {
    let mut changes: Vec<(&Record, &Pin)> = records
        .iter()
        .filter(|record| record.body.kind == Kind::Audit)
        .flat_map(|record| record.body.files.iter().map(move |pin| (*record, pin)))
        .filter(|(_, pin)| pin.path == SIGNERS && pin.sha256.is_some())
        .collect();

    let mut firsts = Vec::new();
    for (index, (record, pin)) in changes.iter().enumerate() {
        if pin.base.is_none() && list(pin)?.contains_key(&record.key) {
            firsts.push(index);
        }
    }
    let first = match firsts[..] {
        [] => return Ok(Followed::Nothing),
        [first] => first,
        _ => {
            return Ok(Followed::Unclear(format!(
                "{SIGNERS} has more than one first signature; remove the one you did not make"
            )));
        }
    };
    let first = changes.remove(first);
    changes.insert(0, first);

    let changes = Changes::new(changes, list)?;
    Ok(match changes.settle() {
        Ok(steps) => {
            let last = steps.last().and_then(|step| changes.lists[*step].clone());
            let steps = steps.into_iter().map(|step| changes.all[step]).collect();
            Followed::Changes(steps, last.unwrap_or_default())
        }
        Err((one, other)) => {
            let id = |index: usize| visible_path(&changes.all[index].0.id);
            Followed::Unclear(format!(
                "{SIGNERS} was changed in two ways, and the records {} and {} do not settle which one \
                 counts; remove the one you did not make",
                id(one),
                id(other)
            ))
        }
    })
}

/// Every change of the list of signers, the first signature and then the oldest first.
struct Changes<'a> {
    all: Vec<(&'a Record, &'a Pin)>,
    /// The list that each of them approved, if a key from a list before it signed it.
    lists: Vec<Option<Signers>>,
}

impl<'a> Changes<'a> {
    fn new(
        all: Vec<(&'a Record, &'a Pin)>,
        list: impl Fn(&Pin) -> Result<Signers>,
    ) -> Result<Self> {
        let lists = vec![Some(list(all[0].1)?)];
        let mut new = Self { all, lists };
        for index in 1..new.all.len() {
            let follows = (0..index).any(|from| new.follows(index, from));
            let approved = follows.then(|| list(new.all[index].1)).transpose()?;
            new.lists.push(approved);
        }
        Ok(new)
    }

    fn key(&self, change: usize) -> &'a str {
        &self.all[change].0.key
    }

    fn has(&self, change: usize, key: &str) -> bool {
        let list = self.lists[change].as_ref();
        list.is_some_and(|list| list.contains_key(key))
    }

    /// Whether `change` starts from the list that `from` approved, signed by a key on it.
    fn follows(&self, change: usize, from: usize) -> bool {
        from < change
            && self.all[change].1.base.as_ref() == Some(&self.all[from].1.blob)
            && self.has(from, self.key(change))
    }

    /// The changes that count, from the first to the last, or two that nothing settles.
    fn settle(&self) -> std::result::Result<Vec<usize>, (usize, usize)> {
        // What counts after each change, if that one does. Whatever follows a change is after it.
        let mut after: Vec<std::result::Result<Vec<usize>, (usize, usize)>> =
            vec![Ok(Vec::new()); self.all.len()];
        for from in (0..self.all.len()).rev() {
            let next = (from + 1..self.all.len()).filter(|change| self.follows(*change, from));
            let next: Vec<usize> = next.collect();
            let mut unsettled = None;
            for change in &next {
                let line = after[*change].as_deref().unwrap_or_default();
                let line = [&[*change], line].concat();
                let others = next.iter().filter(|other| *other != change);
                match others
                    .map(|other| self.holds(&line, *other))
                    .find_map(Result::err)
                {
                    None => {
                        after[from] = after[*change].clone().map(|_| line);
                        unsettled = None;
                        break;
                    }
                    Some(against) => unsettled = unsettled.or(Some((*change, against))),
                }
            }
            if let Some(pair) = unsettled {
                after[from] = Err(pair);
            }
        }
        let line = after.swap_remove(0)?;
        Ok([&[0], &line[..]].concat())
    }

    /// Whether `line`, a change and those that count after it, holds against `other`, which starts from
    /// the same list as its first. If not, this is a change that speaks against it.
    ///
    /// The date in a record is only what its signer says, so a key that was dropped can still date a
    /// change from before that. The earlier change therefore counts only when nothing that follows from
    /// the other one drops the key that signed it. The later one counts only when it, or what follows,
    /// drops the key that signed the earlier one, and nobody there drops a key that led to that.
    fn holds(&self, line: &[usize], other: usize) -> std::result::Result<(), usize> {
        // The same list is back later in this line, and `other` was held against what follows there.
        if line.iter().any(|change| self.follows(other, *change)) {
            return Ok(());
        }
        let led = if line[0] < other {
            1
        } else {
            let key = self.key(other);
            let drops = line.iter().position(|change| !self.has(*change, key));
            drops.ok_or(other)? + 1
        };
        let against = |change: &usize| self.dropping(self.key(*change), other, line);
        line[..led].iter().find_map(against).map_or(Ok(()), Err)
    }

    /// The change that drops `key`, of `from` and all that follows it but is not in `line`.
    fn dropping(&self, key: &str, from: usize, line: &[usize]) -> Option<usize> {
        let (mut open, mut seen) = (vec![from], BTreeSet::from([from]));
        while let Some(at) = open.pop() {
            if !self.has(at, key) {
                return Some(at);
            }
            let next = (at + 1..self.all.len()).filter(|change| self.follows(*change, at));
            open.extend(next.filter(|change| !line.contains(change) && seen.insert(*change)));
        }
        None
    }
}

/// The list of signers that `pin` names, as this clone has it.
pub(crate) fn signed_list(repo: &Repo, pin: &Pin) -> Result<Signers> {
    let bytes = repo.blob(&pin.blob)?;
    if pin.sha256 != Some(sha256(&bytes)) {
        bail!("blob {} is not the {SIGNERS} that was signed", pin.blob);
    }
    parse_signers(&text(bytes)?)
}

fn trust(repo: &Repo, records: &[Record], current: Option<&Entry>) -> Result<Trust> {
    let written = || parse_signers(&read(repo, SIGNERS)?);
    let list = |pin: &Pin| match current {
        Some(entry) if pin.holds(entry) => written(),
        _ => signed_list(repo, pin),
    };
    let records: Vec<&Record> = records.iter().collect();
    match follow(&records, list)? {
        Followed::Unclear(why) => bail!(why),
        // Nothing signed yet: the file as written says who may sign it.
        Followed::Nothing => Ok(Trust {
            approved: None,
            changes: Vec::new(),
            first: Signers::new(),
            signers: current.map_or_else(|| Ok(Signers::new()), |_| written())?,
        }),
        Followed::Changes(changes, signers) => {
            let (record, pin) = changes[changes.len() - 1];
            // Whoever signed it was on the list before, and may have left it with this change.
            let before = match changes.len() {
                1 => list(pin)?,
                len => list(changes[len - 2].1)?,
            };
            Ok(Trust {
                approved: Some(Approval::new(record, pin, &before)),
                changes: changes
                    .iter()
                    .map(|(record, _)| record.id.clone())
                    .collect(),
                first: list(changes[0].1)?,
                signers,
            })
        }
    }
}

/// The first list of signers that `records`, oldest first, approve, and the one that counts now.
///
/// `None` when nobody has signed one. Unlike a report, this does not fall back on the list as written.
pub(crate) fn approved_lists(
    repo: &Repo,
    records: &[Record],
) -> Result<Option<(Signers, Signers)>> {
    let trust = trust(repo, records, repo.worktree_entry(SIGNERS)?.as_ref())?;
    Ok(trust.approved.map(|_| (trust.first, trust.signers)))
}

/// What a record says about one path.
pub struct Version {
    /// The record.
    pub id: String,
    pub kind: Kind,
    pub by: String,
    pub on: String,
    /// Whether it can approve anything now.
    pub counts: bool,
    /// What was there, or `None` when it was gone.
    pub pin: Option<Pin>,
}

impl Version {
    /// What it is, in words for the screen.
    pub fn label(&self) -> String {
        let (by, id) = (visible_line(&self.by), visible_path(&self.id));
        let but = if self.counts { "" } else { ", does not count" };
        format!("{} {} by {by}, record {id}{but}", self.kind, self.on)
    }
}

/// Everything recorded about `path`, oldest first.
pub fn versions(repo: &Repo, path: &str) -> Result<Vec<Version>> {
    let (records, _) = record::load(repo)?;
    let trust = trust(repo, &records, repo.worktree_entry(SIGNERS)?.as_ref())?;
    let mut versions = Vec::new();
    for record in &records {
        let body = &record.body;
        let files = body.files.iter().map(|pin| (&pin.path, Some(pin)));
        let removed = body.removed.iter().map(|removal| (&removal.path, None));
        for (_, pin) in files.chain(removed).filter(|(named, _)| *named == path) {
            let may_sign = trust.approved.is_some() && trust.signers.contains_key(&record.key);
            versions.push(Version {
                id: record.id.clone(),
                kind: body.kind,
                by: name(&trust.signers, &record.key),
                on: day(record),
                counts: match path {
                    // A change of signers counts by the list it started from.
                    SIGNERS => trust.changes.contains(&record.id),
                    _ => may_sign && pin.is_none_or(Pin::is_whole),
                },
                pin: pin.cloned(),
            });
        }
    }
    Ok(versions)
}

/// The state of every file in `rev`.
///
/// `.countersign/` itself is read from the working tree, so records count as soon as they are signed.
pub fn report(repo: &Repo, config: &Config, rev: &str) -> Result<Report> {
    report_since(repo, config, rev, None)
}

/// The same, with the files that came to open folders after the commit `since`.
pub fn report_since(
    repo: &Repo,
    config: &Config,
    rev: &str,
    since: Option<&str>,
) -> Result<Report> {
    let revision = revision(repo, rev)?;
    let mut report = judge(repo, config, revision, &record::load(repo)?)?;
    report.added = added(repo, &report.commit, &report.files, since)?;
    Ok(report)
}

/// The commit that `rev` names and every file to judge in it, by path.
fn revision(repo: &Repo, rev: &str) -> Result<(String, Vec<Entry>)> {
    let commit = repo.commit(rev)?;
    let mut entries = repo.entries(&commit)?;
    entries.retain(|entry| !entry.path.starts_with(".countersign/"));
    let signers_entry = repo.worktree_entry(SIGNERS)?;
    entries.extend(repo.worktree_entry(CONFIG)?);
    entries.extend(signers_entry);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((commit, entries))
}

/// The state of every file in a revision, by what `record::load` found.
fn judge(
    repo: &Repo,
    config: &Config,
    (commit, mut entries): (String, Vec<Entry>),
    (records, broken): &(Vec<Record>, Vec<String>),
) -> Result<Report> {
    let signers_entry = entries.iter().find(|entry| entry.path == SIGNERS).cloned();
    let trust = trust(repo, records, signers_entry.as_ref())?;
    let mut refused = Vec::new();

    // Dropping a key ends what it approved, not the fact that a file was there, or gone, when it
    // signed. So every record stays in the history, and only some of them can approve.
    let mut history: BTreeMap<&str, Known> = BTreeMap::new();
    for record in records {
        let counts = trust.approved.is_some() && trust.signers.contains_key(&record.key);
        let partial = record.body.files.iter().filter(|pin| !pin.is_whole());
        let partial = match record.body.kind {
            // It holds without one, because that can only ask for more reviews.
            Kind::Withdraw => 0,
            _ => partial.count(),
        };
        let id = visible_path(&record.id);
        if partial > 0 {
            refused.push(format!(
                "record {id}: does not cover {partial} of its {} files, for lack of a SHA-256",
                record.body.files.len()
            ));
        } else if !counts {
            refused.push(format!("record {id}: {} may not sign", record.key));
        }
        if record.body.kind == Kind::Withdraw {
            for pin in &record.body.files {
                let known = history.entry(&pin.path).or_default();
                let after = known.said.len();
                known.withdrawn.push(Withdrawal { record, pin, after });
            }
            continue;
        }
        let mut say = |path, pin, counts| {
            history.entry(path).or_default().said.push(Said {
                record,
                pin,
                counts,
            });
        };
        for pin in &record.body.files {
            say(&pin.path, Some(pin), counts && pin.is_whole());
        }
        for removal in &record.body.removed {
            say(&removal.path, None, counts);
        }
    }

    let paths: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    let (gone, gone_unreviewed): (Vec<File>, Vec<File>) = history
        .iter()
        .filter(|(path, _)| !paths.contains(*path) && !path.starts_with(".countersign/"))
        .filter_map(|(path, known)| gone(path, known, config, &trust))
        .partition(|file| file.tier.reviewed());
    let gone_unreviewed = gone_unreviewed.into_iter().map(|file| file.entry.path);

    // What a broken record names cannot be believed, so a removed file may be hidden in it.
    let mut problems = broken.clone();
    if signers_entry.is_none() {
        problems.push(format!("{SIGNERS} is missing; run `countersign init`"));
    }
    let mut unused = Vec::new();
    for rule in config.unused(&paths) {
        let key = visible_line(&rule.key);
        // What it was meant to lock may be open instead, with nothing else to show for it.
        if rule.tier == Tier::Locked {
            problems.push(format!("`{key}` is to be locked, but covers no file"));
        } else {
            unused.push(key);
        }
    }

    let nothing = Known::default();
    let digests = read_contents(repo, config, &mut entries, &history)?;
    let mut files: Vec<File> = entries
        .into_iter()
        .map(|entry| {
            let tier = config.tier(&entry.path);
            let known = history.get(entry.path.as_str()).unwrap_or(&nothing);
            let all = &known.said[..];
            let standing = standing(all, false);
            let withdrawn = known.withdrawal(&entry).map(|record| {
                let base = match &trust.approved {
                    Some(ok) if entry.path == SIGNERS => Some(&ok.pin),
                    _ => last_audited(all).map(|(_, pin)| pin),
                };
                State::Withdrawn {
                    by: name(&trust.signers, &record.key),
                    on: day(record),
                    reason: record.body.reason.clone().unwrap_or_default(),
                    base: base
                        .filter(|base| !base.holds(&entry))
                        .and_then(|base| baseline(base, &digests)),
                }
            });
            let state = match entry.path.as_str() {
                _ if !tier.reviewed() => State::Unreviewed,
                SIGNERS => match &trust.approved {
                    Some(ok) if ok.pin.holds(&entry) => State::Audited {
                        by: ok.by.clone(),
                        on: ok.on.clone(),
                    },
                    Some(ok) => State::Changed {
                        base: baseline(&ok.pin, &digests),
                        on: ok.on.clone(),
                    },
                    None => State::New,
                },
                // Only the newest approval counts, so going back to an older config, which may
                // lock less, needs a signature again. Dropping the key that signed anything else
                // since does not change that.
                CONFIG => {
                    let same = |pin: &Pin| pin.mode == entry.mode && pin.holds(&entry);
                    let newest = standing.iter().rposition(|said| said.counts);
                    let mut newest = &standing[newest.unwrap_or(standing.len())..];
                    if !newest.iter().all(|said| said.pin.is_some_and(same)) {
                        newest = &[];
                    }
                    match state(Some(&entry), newest, all, &trust, &digests) {
                        // A diff with the last audit would be empty, and hide what is to be signed.
                        State::Changed { on, .. }
                            if last_audited(all).is_some_and(|(_, pin)| same(pin)) =>
                        {
                            State::Changed { base: None, on }
                        }
                        state => state,
                    }
                }
                _ => state(Some(&entry), standing, all, &trust, &digests),
            };
            let state = match withdrawn {
                Some(withdrawn) if tier.reviewed() => withdrawn,
                _ => state,
            };
            // Everything passes that was audited once. Somebody may have put this back unseen, though.
            let newer = match state {
                State::Audited { .. } if !entry.path.starts_with(".countersign/") => {
                    let same = |pin: &Pin| pin.mode == entry.mode && pin.holds(&entry);
                    last_audited(all).filter(|(_, pin)| !same(pin))
                }
                _ => None,
            };
            File {
                newer: newer.map(|(record, _)| day(record)),
                decided: config.decided_by(&entry.path),
                area: config.area(&entry.path).map(str::to_owned),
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
        gone_unreviewed: gone_unreviewed.collect(),
        problems,
        unused,
        refused,
        added: Err("nobody asked".to_owned()),
        signers: trust.signers,
        signers_base: trust.approved.map(|ok| ok.pin.blob),
        newest: records.last().map(|record| record.body.created),
    })
}

/// The SHA-256 of blobs in this clone, by ID.
type Digests = BTreeMap<String, String>;

/// Give each of `entries` that a person reviews the SHA-256 of its content, and return those of the last audited
/// contents that this clone has.
fn read_contents(
    repo: &Repo,
    config: &Config,
    entries: &mut [Entry],
    history: &BTreeMap<&str, Known>,
) -> Result<Digests> {
    let mut wanted = BTreeSet::new();
    let mut unread = Vec::new();
    for entry in entries {
        if !config.tier(&entry.path).reviewed() {
            continue;
        }
        let known = history.get(entry.path.as_str());
        if let Some((_, pin)) = known.and_then(|known| last_audited(&known.said)) {
            wanted.insert(pin.blob.clone());
        }
        if entry.sha256.is_none() && entry.mode != SUBMODULE {
            wanted.insert(entry.blob.clone());
            unread.push(entry);
        }
    }
    let digests = repo.digests(wanted)?;
    for entry in unread {
        let Entry { path, blob, .. } = &*entry;
        let digest = digests.get(blob).with_context(|| {
            let path = visible_path(path);
            format!("blob {blob} of {path} is not in this clone (is it shallow?)")
        })?;
        entry.sha256 = Some(digest.clone());
    }
    Ok(digests)
}

/// The blob to compare with to see what changed since `pin`.
///
/// A blob this clone lacks is still named, so that the review says it is missing.
fn baseline(pin: &Pin, digests: &Digests) -> Option<String> {
    let found = digests.get(&pin.blob);
    let same = found.is_none() || found == pin.sha256.as_ref();
    same.then(|| pin.blob.clone())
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
    fn withdrawal(&self, entry: &Entry) -> Option<&'a Record> {
        let same = |pin: &Pin| pin.mode == entry.mode && pin.holds(entry);
        let taken = |pin: &Pin| {
            let vague = !pin.is_whole() && pin.mode == entry.mode && pin.blob == entry.blob;
            vague || same(pin)
        };
        let last = self.withdrawn.iter().rev().find(|last| taken(last.pin))?;
        let again = self.said[last.after..].iter().any(|said| {
            said.counts && said.record.body.kind == Kind::Audit && said.pin.is_some_and(same)
        });
        (!again).then_some(last.record)
    }

    /// What a withdrawal signed now would name.
    fn audited(&self) -> Option<Pin> {
        let (_, pin) = last_audited(&self.said)?;
        let standing = self.withdrawal(&entry(pin)).is_none();
        standing.then(|| Pin {
            base: None,
            ..pin.clone()
        })
    }
}

/// What was there when `pin` was signed.
fn entry(pin: &Pin) -> Entry {
    Entry {
        path: pin.path.clone(),
        mode: pin.mode.clone(),
        blob: pin.blob.clone(),
        sha256: pin.sha256.clone(),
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

/// A path with no file where something was once recorded, or `None` when a person audited that it is
/// gone.
fn gone(path: &str, known: &Known, config: &Config, trust: &Trust) -> Option<File> {
    let all = &known.said[..];
    let pin = last_there(all)?;
    let state = state(None, standing(all, true), all, trust, &Digests::new());
    if matches!(state, State::Audited { .. }) {
        return None;
    }
    // An entry only for something that is gone would be of no use, so without one it is locked.
    let (tier, decided) = match config.tier(path) {
        Tier::Undecided => (Tier::Locked, "locked, as no entry covers it".to_owned()),
        tier => (tier, config.decided_by(path)),
    };
    Some(File {
        entry: entry(pin),
        gone: true,
        tier,
        decided,
        area: config.area(path).map(str::to_owned),
        newer: None,
        state,
        audited: known.audited(),
    })
}

/// The state of a path that holds `entry`, or nothing, when only `current` can approve that.
fn state(
    entry: Option<&Entry>,
    current: &[Said],
    all: &[Said],
    trust: &Trust,
    digests: &Digests,
) -> State {
    let covering = |kind| {
        let covers = move |said: &&Said| {
            said.counts
                && said.record.body.kind == kind
                && match (said.pin, entry) {
                    (Some(pin), Some(entry)) => pin.holds(entry) && pin.mode == entry.mode,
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
            base: baseline(pin, digests),
            on: day(record),
        },
        None => State::New,
    }
}

/// What `HEAD` itself did that a person would want to know before a release.
pub struct Touched {
    /// Audited files that it changed or removed, and files it added beside audited ones.
    pub audited: Vec<String>,
    /// Files it added that no entry of the config covers, by `together`.
    pub undecided: Vec<(String, usize)>,
    /// The same for files it added that nobody has to read.
    pub open: Vec<(String, usize)>,
}

/// `None` when there is no commit before `HEAD` to compare with.
pub fn touched(repo: &Repo, config: &Config) -> Result<Option<Touched>> {
    let Ok(parent) = repo.commit("HEAD^") else {
        return Ok(None);
    };
    let parent = revision(repo, &parent)?;
    let loaded = record::load(repo)?;
    // Whether each file that was there passed.
    let before: BTreeMap<String, bool> = judge(repo, config, parent, &loaded)?
        .files
        .into_iter()
        .map(|file| (file.entry.path.clone(), !file.blocks()))
        .collect();
    let after = judge(repo, config, revision(repo, "HEAD")?, &loaded)?;
    // Where one entry locks a new file and an audited one, somebody has begun to read what it is about.
    let started = |path: &str| {
        let rule = config.rule(path);
        let mut read = before.iter().filter(|(_, ok)| **ok);
        rule.is_some() && read.any(|(path, _)| config.rule(path) == rule)
    };
    let audited = after.files.iter().filter(|file| file.blocks());
    let audited = audited.filter(|file| match before.get(&file.entry.path) {
        Some(passed) => *passed,
        None => started(&file.entry.path),
    });
    let added = |tier| {
        let new = |file: &File| file.tier == tier && !before.contains_key(&file.entry.path);
        after.those(new)
    };
    Ok(Some(Touched {
        audited: audited.map(|file| file.entry.path.clone()).collect(),
        undecided: added(Tier::Undecided),
        open: added(Tier::Open),
    }))
}

/// Files that came to open folders. This comes from the history and never decides a state.
pub struct Added {
    /// The commit from which on they are new.
    pub since: String,
    pub paths: BTreeSet<String>,
}

/// The open files that `commit` has and `since` lacks, or by default the last commit that changed the
/// config. An `Err` inside says why that is unknown.
fn added(
    repo: &Repo,
    commit: &str,
    files: &[File],
    since: Option<&str>,
) -> Result<std::result::Result<Added, String>> {
    let since = match since {
        Some(rev) => repo.commit(rev)?,
        None => {
            // The first commit of a shallow clone would seem to have changed everything.
            if repo.line(&["rev-parse", "--is-shallow-repository"])? != "false" {
                return Ok(Err("this clone is shallow".to_owned()));
            }
            let args = ["log", "-1", "--format=%H", commit, "--", CONFIG];
            repo.line(&args)?
        }
    };
    if since.is_empty() {
        return Ok(Err(format!("{CONFIG} is not committed yet")));
    }
    let args = [
        "diff",
        "--name-only",
        "--diff-filter=A",
        "--no-renames",
        "--no-ext-diff",
        "-z",
        &since,
        commit,
    ];
    let out = repo.run(&args)?;
    let out = String::from_utf8_lossy(&out);
    let new: BTreeSet<&str> = out.split_terminator('\0').collect();
    let open = files.iter().filter(|file| file.tier == Tier::Open);
    let paths = open.map(|file| &file.entry.path);
    let paths = paths.filter(|path| new.contains(path.as_str())).cloned();
    let paths = paths.collect();
    Ok(Ok(Added { since, paths }))
}

pub fn read(repo: &Repo, path: &str) -> Result<String> {
    std::fs::read_to_string(repo.root.join(path)).with_context(|| format!("could not read {path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Always the same numbers, so that a failure can be looked at again.
    struct Random(u64);

    impl Random {
        fn below(&mut self, end: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % end as u64) as usize
        }
    }

    /// The signers in a blob, whose ID is their keys, a letter each, and a digit.
    fn keys(blob: &str) -> Signers {
        let keys = blob.chars().filter(char::is_ascii_alphabetic);
        keys.map(|key| (key.to_string(), String::new())).collect()
    }

    fn change(key: &str, base: Option<&str>, to: &str, second: i64) -> Record {
        let pin = Pin {
            path: SIGNERS.to_owned(),
            mode: "100644".to_owned(),
            blob: to.to_owned(),
            sha256: Some(to.to_owned()),
            base: base.map(str::to_owned),
        };
        let mut body = Body::new(Kind::Audit, None, vec![pin], Vec::new());
        body.created = jiff::Timestamp::from_second(second).unwrap();
        Record {
            id: format!("{second}-{key}-{to}"),
            key: key.to_owned(),
            body,
        }
    }

    /// The last list that counts, or `None` when nothing settles that.
    fn settled(records: &[Record]) -> Option<String> {
        let mut records: Vec<&Record> = records.iter().collect();
        records.sort_by_cached_key(|record| record::order(record));
        match follow(&records, |pin| Ok(keys(&pin.blob))).unwrap() {
            Followed::Changes(steps, _) => Some(steps[steps.len() - 1].1.blob.clone()),
            Followed::Unclear(_) => None,
            Followed::Nothing => panic!("there is a first signature"),
        }
    }

    #[test]
    fn a_key_off_the_list_never_changes_who_may_sign() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let some_list = |random: &mut Random| {
            let mut keys: String = "abcd".chars().filter(|_| random.below(3) > 0).collect();
            if keys.is_empty() {
                keys.push('a');
            }
            keys + ["0", "1"][random.below(2)]
        };
        let (mut kept, mut unclear) = (0, 0);
        for _ in 0..20_000 {
            // Changes in good faith, some of them made apart.
            let mut records = vec![change("a", None, "abcd0", 100)];
            for step in 1..=1 + random.below(4) {
                let from = records[random.below(records.len())].body.files[0]
                    .blob
                    .clone();
                let key = from[..random.below(from.len() - 1) + 1].chars().last();
                let to = some_list(&mut random);
                let second = 100 + 100 * step as i64;
                records.push(change(&key.unwrap().to_string(), Some(&from), &to, second));
            }
            let Some(before) = settled(&records) else {
                continue;
            };
            // Then whoever is not on the list signs anything, with any date.
            let off: Vec<&str> = ["a", "b", "c", "d"]
                .into_iter()
                .filter(|key| !before.contains(key))
                .collect();
            if off.is_empty() {
                continue;
            }
            for _ in 0..=random.below(3) {
                let key = off[random.below(off.len())];
                let from = records[random.below(records.len())].body.files[0]
                    .blob
                    .clone();
                let to = some_list(&mut random);
                let second = 50 + random.below(700) as i64;
                records.push(change(key, Some(&from), &to, second));
            }
            match settled(&records) {
                Some(after) => {
                    let ids: Vec<&String> = records.iter().map(|record| &record.id).collect();
                    assert_eq!(keys(&after), keys(&before), "{ids:?}");
                    kept += 1;
                }
                None => unclear += 1,
            }
        }
        assert!(kept > 1000 && unclear > 100, "{kept} {unclear}");
    }
}
