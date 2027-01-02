//! Decides what each file's state is. Commits are never consulted, only content.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::config::{CONFIG, Config, LISTS, Row, SIGNERS, Tier, together};
use crate::git::{Entry, Repo, SUBMODULE, differ_in_kind, sha256, text};
use crate::kept::{self, Kept, Retiring};
use crate::key::Key;
use crate::record::{self, Body, Frozen, Kind, Pin, Record, Removal};
use crate::signers::{NEEDS_KEYS, Roll, Signers, Vouching, today};
use crate::visible::{visible_line, visible_path};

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

/// The exact version of a file that somebody looks at, with what it is compared with. A mark or a question is
/// about this one and no other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exact {
    pub path: String,
    pub mode: String,
    pub blob: String,
    /// Whether it is about the removal of that content.
    pub gone: bool,
    pub base: Option<String>,
    /// What approving the list of signers says about the keys it retires. Empty for any other file.
    pub frozen: Vec<Frozen>,
    /// The SHA-256 of each record that approving the list of signers can vouch for. Empty for any other file.
    pub vouched: Vec<String>,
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
    /// Keys whose last day is over or near, each with whether it is over. One that is over is in `problems`.
    pub endings: Vec<(bool, String)>,
    /// Entries of the config that cover no file, although a file missing from them would not be locked.
    pub unused: Vec<String>,
    /// Records that do not count, because their key may not sign or they lack a SHA-256.
    pub refused: Vec<String>,
    /// Files that came to open folders, or why that is unknown. It decides nothing.
    pub added: std::result::Result<Added, String>,
    /// Who may sign the next record.
    pub signers: Signers,
    /// Every change of that list that counts, the first signature and then the oldest first.
    pub changes: Vec<ListChange>,
    /// What a record that approves the list of signers as written has to say about the keys it retires.
    pub frozen: Vec<Frozen>,
    /// The same keys, with all of their records to choose from.
    pub retiring: Vec<Retiring>,
    /// What a signature of the list of signers can vouch for, oldest first.
    pub vouching: Vec<Vouching>,
    /// The approved list of signers, which the next change of it must be compared with.
    pub signers_base: Option<Pin>,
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
            let id = self.signers.repository();
            return Body::new(id, kind, reason, pins.collect(), Vec::new()).after(self.newest);
        }
        let (gone, there): (Vec<&File>, Vec<&File>) = files.iter().partition(|file| file.gone);
        let about_signers = there.iter().any(|file| file.entry.path == SIGNERS);
        let removal = |file: &File| Removal {
            path: file.entry.path.clone(),
            base: file.entry.blob.clone(),
        };
        let mut body = Body::new(
            self.signers.repository(),
            kind,
            reason,
            there.into_iter().map(|file| self.pin(file)).collect(),
            gone.into_iter().map(removal).collect(),
        );
        if kind == Kind::Audit && about_signers {
            body.frozen = self.frozen.clone();
        }
        body.after(self.newest)
    }

    /// What comes of signing the list of signers for each key it retires.
    pub fn frozen_rows(&self) -> Vec<(Row, String)> {
        let mut rows: Vec<_> = self.retiring.iter().flat_map(Retiring::rows).collect();
        if self.retiring.iter().any(|key| !key.records.is_empty()) {
            let text = "To choose others: `c` in the `S` view, or `countersign signer keep`.";
            rows.push((Row::Text, text.to_owned()));
        }
        rows
    }

    /// The SHA-256 of each record that a signature of the list of signers by `key` vouches for.
    pub fn vouched_by(&self, key: &Key) -> Vec<String> {
        let Some(kind) = key.rule().filter(|_| key.counts_alone()) else {
            return Vec::new();
        };
        let theirs = self.vouching.iter().filter(|one| one.lasts < kind.last);
        theirs.map(|one| one.record.digest.clone()).collect()
    }

    /// What a signature of the list of signers can vouch for, in words for the screen.
    pub fn vouching_rows(&self) -> Vec<(Row, String)> {
        let text = match self.vouching.len() {
            0 => return Vec::new(),
            1 => "Somebody whose kind of key lasts longer can vouch for this record by signing the list:"
                .to_owned(),
            many => format!(
                "Somebody whose kind of key lasts longer can vouch for these {many} records by signing the \
                 list:"
            ),
        };
        let mut rows = vec![(Row::Heading, text)];
        let label = |one: &Vouching| format!("  {}", one.record.label());
        rows.extend(self.vouching.iter().map(|one| (Row::Text, label(one))));
        let text = "They go on counting then when what their own kind signed no longer counts by itself. Look for \
                    any you do not know.";
        rows.push((Row::Text, text.to_owned()));
        rows
    }

    /// The key that `who` stands for, by its fingerprint or the name of somebody, when the list as written
    /// retires it and nobody has signed that yet.
    pub fn one_retiring(&self, who: &str) -> Result<&Retiring> {
        let found = self.retiring.iter();
        let found = found.filter(|key| key.key == who || key.name == who);
        let found: Vec<&Retiring> = found.collect();
        let shown = visible_line(who);
        let mut people = self.signers.people();
        let is_gone = people.any(|(name, signer)| {
            name == who && signer.keys.is_empty() && !signer.retired.is_empty()
        });
        match found[..] {
            [key] => Ok(key),
            [] if self.signers.is_retired(who) || is_gone => bail!(
                "{shown} is retired already, and the signature of that says which records count. To let none \
                 of them count, drop the key"
            ),
            [] => bail!(
                "{shown} has no key that is being retired. Retire it first, and choose before the list is signed"
            ),
            _ => bail!(
                "{shown} has more than one key that is being retired. Name one by its fingerprint"
            ),
        }
    }

    /// What a record says about `file`, which must be there.
    pub fn pin(&self, file: &File) -> Pin {
        Pin {
            path: file.entry.path.clone(),
            mode: file.entry.mode.clone(),
            blob: file.entry.blob.clone(),
            sha256: file.entry.sha256.clone(),
            base: self.base(file),
            base_sha256: match &self.signers_base {
                Some(base) if file.entry.path == SIGNERS => base.sha256.clone(),
                _ => None,
            },
        }
    }

    /// The version of `file` that this report is about.
    pub fn exact(&self, file: &File) -> Exact {
        let is_signers = file.entry.path == SIGNERS;
        Exact {
            path: file.entry.path.clone(),
            mode: file.entry.mode.clone(),
            blob: file.entry.blob.clone(),
            gone: file.gone,
            base: self.base(file),
            frozen: if is_signers {
                self.frozen.clone()
            } else {
                Vec::new()
            },
            vouched: if is_signers {
                let all = self.vouching.iter();
                all.map(|one| one.record.digest.clone()).collect()
            } else {
                Vec::new()
            },
        }
    }

    fn base(&self, file: &File) -> Option<String> {
        if file.entry.path == SIGNERS {
            self.signers_base.as_ref().map(|base| base.blob.clone())
        } else {
            file.base().map(str::to_owned)
        }
    }
}

/// A change of the list of signers that counts.
pub struct ListChange {
    /// The record, and the SHA-256 of what was signed.
    pub id: String,
    pub digest: String,
    pub by: String,
    pub on: String,
    /// The list it approved.
    pub signers: Signers,
    /// How many earlier records it vouches for.
    pub vouched: usize,
}

/// The signers a person has approved, followed from the first record to the last.
struct Trust {
    /// The approved list, with who approved it and when.
    approved: Option<Approval>,
    changes: Vec<ListChange>,
    /// The list the first of them approved.
    first: Roll,
    roll: Roll,
    /// Whether nobody vouched yet for some of the changes that the approved list rests on, although what such a
    /// key signed no longer counts by itself.
    is_forgeable: bool,
}

impl Trust {
    fn is_change(&self, record: &Record) -> bool {
        self.changes.iter().any(|change| change.id == record.id)
    }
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
    signers.name(key).unwrap_or(key).to_owned()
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
    /// Every change that counts, from the first signature on.
    Changes(Vec<Step<'a>>),
}

/// A change of the signers that counts, and what counts after it.
pub(crate) struct Step<'a> {
    pub record: &'a Record,
    pub pin: &'a Pin,
    pub roll: Roll,
}

/// Follow the list of signers from its first signature on. `records` are oldest first.
///
/// Each change must be signed by a key that governs the list before it. The first is trusted. Where several
/// start from the same list, `Changes::settle` says which one counts.
///
/// A change by a kind of key that no longer counts by itself needs a later one that vouches for it. While nobody
/// has vouched for the first signature, all are followed, so that somebody on the list still can: see
/// `is_forgeable`.
pub(crate) fn follow<'a>(
    records: &[&'a Record],
    list: impl Fn(&Pin) -> Result<Signers>,
) -> Result<Followed<'a>> {
    follow_by(records, list, |record| record.needs_vouching)
}

/// The same, as it was when what every kind of key signed still counted by itself.
pub(crate) fn follow_as_then<'a>(
    records: &[&'a Record],
    list: impl Fn(&Pin) -> Result<Signers>,
) -> Result<Followed<'a>> {
    follow_by(records, list, |_| false)
}

fn follow_by<'a>(
    records: &[&'a Record],
    list: impl Fn(&Pin) -> Result<Signers>,
    needs_vouching: impl Fn(&Record) -> bool,
) -> Result<Followed<'a>> {
    let mut changes: Vec<(&Record, &Pin)> = records
        .iter()
        .filter(|record| record.body.kind == Kind::Audit)
        .flat_map(|record| record.body.files.iter().map(move |pin| (*record, pin)))
        .filter(|(_, pin)| pin.path == SIGNERS && pin.sha256.is_some())
        .collect();

    let mut firsts = Vec::new();
    for (index, (record, pin)) in changes.iter().enumerate() {
        if pin.base.is_none() {
            let list = list(pin)?;
            if list.governs(&record.key) && list.is_for(record) {
                firsts.push(index);
            }
        }
    }
    // One that nobody vouched for is one of them too. Without it, any stranger could take its place.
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

    let changes = Changes::new(changes, list, needs_vouching)?;
    Ok(match changes.settle() {
        Ok(steps) => {
            let mut roll = Roll::default();
            let steps = steps.into_iter().map(|step| {
                let (record, pin) = changes.all[step];
                let list = changes.lists[step].clone().unwrap_or_default();
                roll = roll.then(list, record);
                let roll = roll.clone();
                Step { record, pin, roll }
            });
            Followed::Changes(steps.collect())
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
    /// The list that each of them approved, if a key from a list before it signed it, for the same repository.
    lists: Vec<Option<Signers>>,
    /// Those before each of them that it may follow. All of them approved the same list.
    froms: Vec<Vec<usize>>,
    /// Whether each of them needs another one to vouch for it, because somebody could forge what its key signs.
    forgeable: Vec<bool>,
    /// Whether nobody vouches for it who could change the list before it, so that whoever does may have come to
    /// the list by it.
    unbacked: Vec<bool>,
    /// The keys that signed those.
    weak: BTreeSet<&'a str>,
}

impl<'a> Changes<'a> {
    fn new(
        all: Vec<(&'a Record, &'a Pin)>,
        list: impl Fn(&Pin) -> Result<Signers>,
        needs_vouching: impl Fn(&Record) -> bool,
    ) -> Result<Self> {
        let forgeable: Vec<bool> = all
            .iter()
            .map(|(record, _)| needs_vouching(record))
            .collect();
        let weak = all.iter().zip(&forgeable).filter(|(_, weak)| **weak);
        let weak = weak.map(|((record, _), _)| &*record.key).collect();
        let mut new = Self {
            lists: vec![Some(list(all[0].1)?)],
            froms: vec![Vec::new()],
            unbacked: vec![false],
            all,
            forgeable,
            weak,
        };
        let has_begun = !new.forgeable[0] || new.vouchers(0).next().is_some();
        // Whether each comes after somebody vouched, or starts from a first signature that needs nobody to.
        let mut is_firm = vec![!new.forgeable[0]];
        for index in 1..new.all.len() {
            let (record, pin) = new.all[index];
            let mut froms: Vec<usize> =
                (0..index).filter(|from| new.starts(index, *from)).collect();
            let is_backing = |by: usize| {
                let key = new.key(by);
                froms.iter().any(|from| new.is_governed(*from, key))
            };
            let unbacked =
                has_begun && new.forgeable[index] && !new.vouchers(index).any(is_backing);
            if unbacked {
                // Only before the first signature that vouches there may be nobody else to do it.
                let is_named = new.vouchers(index).next().is_some();
                froms.retain(|from| is_named && !is_firm[*from]);
            }
            let approved = (!froms.is_empty()).then(|| list(pin)).transpose()?;
            is_firm.push(new.vouches(index) || froms.iter().any(|from| is_firm[*from]));
            new.lists.push(approved.filter(|list| list.is_for(record)));
            new.froms.push(froms);
            new.unbacked.push(unbacked);
        }
        Ok(new)
    }

    /// Whether `change` vouches for others, by a key that can.
    fn vouches(&self, change: usize) -> bool {
        !self.forgeable[change] && !self.all[change].0.body.vouched.is_empty()
    }

    /// Those that vouch for `change`.
    fn vouchers(&self, change: usize) -> impl Iterator<Item = usize> {
        let digest = &self.all[change].0.digest;
        let others = (0..self.all.len()).filter(|other| !self.forgeable[*other]);
        others.filter(move |other| self.all[*other].0.body.vouched.contains(digest))
    }

    /// Whether `key` may change the list that `change` approved.
    fn is_governed(&self, change: usize, key: &str) -> bool {
        let list = self.lists[change].as_ref();
        list.is_some_and(|list| list.governs(key))
    }

    fn key(&self, change: usize) -> &'a str {
        &self.all[change].0.key
    }

    /// Whether `key` may change the list that `change` approved. One that was limited or retired is as good as
    /// dropped here, and so is one whose signatures somebody could forge.
    fn has(&self, change: usize, key: &str) -> bool {
        !self.weak.contains(key) && self.is_governed(change, key)
    }

    /// Whether `change` starts from the list that `from` approved, signed by a key on it for the same repository.
    fn starts(&self, change: usize, from: usize) -> bool {
        let (record, pin) = self.all[change];
        let list = self.lists[from].as_ref();
        from < change
            && self.all[from].1.is_base_of(pin)
            && list.is_some_and(|list| list.governs(&record.key) && list.is_for(record))
    }

    /// The same, when somebody vouched for it where that is needed, and the list that `change` approved is for that
    /// repository too.
    fn follows(&self, change: usize, from: usize) -> bool {
        self.lists[change].is_some() && self.froms[change].contains(&from)
    }

    /// Whether `line` may come back with its change at `back` to the list it started from.
    ///
    /// Somebody could forge a way onto the list, vouch there for what they like, and leave the list as it was. So
    /// the first signature in the line that vouches must come after that, and name each change before it that
    /// nobody else backs.
    fn may_return(&self, line: &[usize], back: usize) -> bool {
        let mut unbacked = line[..=back].iter().filter(|at| self.unbacked[**at]);
        let first = line.iter().position(|change| self.vouches(*change));
        let named = first
            .filter(|first| *first > back)
            .map(|first| &self.all[line[first]].0.body.vouched);
        unbacked.all(|at| named.is_some_and(|named| named.contains(&self.all[*at].0.digest)))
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
        let back = line.iter().position(|change| self.follows(other, *change));
        if back.is_some_and(|back| self.may_return(line, back)) {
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

/// Whether a change in `steps` was signed by a kind of key that no longer counts by itself, and none that follows
/// vouches for it.
fn is_forgeable(steps: &[Step]) -> bool {
    steps.iter().enumerate().any(|(at, step)| {
        let digest = &step.record.digest;
        let mut later = steps[at + 1..].iter().map(|step| step.record);
        step.record.needs_vouching
            && !later.any(|by| !by.needs_vouching && by.body.vouched.contains(digest))
    })
}

/// The list of signers that `pin` names, as this clone has it.
pub(crate) fn signed_list(repo: &Repo, pin: &Pin) -> Result<Signers> {
    let bytes = pin.content(repo)?;
    if pin.sha256 != Some(sha256(&bytes)) {
        bail!("blob {} is not the {SIGNERS} that was signed", pin.blob);
    }
    Signers::parse(&text(bytes)?)
}

fn trust(repo: &Repo, records: &[Record], current: Option<&Entry>) -> Result<Trust> {
    let written = || Signers::parse(&read(repo, SIGNERS)?);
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
            first: Roll::default(),
            roll: match current {
                Some(_) => Roll::new(written()?),
                None => Roll::default(),
            },
            is_forgeable: false,
        }),
        Followed::Changes(steps) => {
            let Step { record, pin, roll } = &steps[steps.len() - 1];
            // Whoever signed it was on the list before, and may have left it with this change.
            let before = &steps[steps.len().saturating_sub(2)].roll.signers;
            let changes = steps.iter().enumerate().map(|(at, step)| {
                let before = &steps[at.saturating_sub(1)].roll.signers;
                ListChange {
                    id: step.record.id.clone(),
                    digest: step.record.digest.clone(),
                    by: name(before, &step.record.key),
                    on: day(step.record),
                    signers: step.roll.signers.clone(),
                    vouched: step.record.body.vouched.len(),
                }
            });
            Ok(Trust {
                approved: Some(Approval::new(record, pin, before)),
                changes: changes.collect(),
                first: steps[0].roll.clone(),
                roll: roll.clone(),
                is_forgeable: is_forgeable(&steps),
            })
        }
    }
}

/// The first list of signers that `records`, oldest first, approve, and the one that counts now.
///
/// `None` when nobody has signed one. Unlike a report, this does not fall back on the list as written.
pub(crate) fn approved_lists(repo: &Repo, records: &[Record]) -> Result<Option<(Roll, Roll)>> {
    let trust = trust(repo, records, repo.worktree_entry(SIGNERS)?.as_ref())?;
    Ok(trust.approved.map(|_| (trust.first, trust.roll)))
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
    // With a config that cannot be read, nobody with a limit reaches anything.
    let config = read(repo, CONFIG).and_then(|text| Config::parse(&text));
    let config = config.unwrap_or_default();
    let area = config.area(path);
    let mut versions = Vec::new();
    for record in &records {
        let body = &record.body;
        let files = body.files.iter().map(|pin| (&pin.path, Some(pin)));
        let removed = body.removed.iter().map(|removal| (&removal.path, None));
        for (_, pin) in files.chain(removed).filter(|(named, _)| *named == path) {
            let may_sign = trust.approved.is_some() && trust.roll.approves(record, path, area);
            versions.push(Version {
                id: record.id.clone(),
                kind: body.kind,
                by: name(&trust.roll.signers, &record.key),
                on: day(record),
                counts: match path {
                    // A change of signers counts by the list it started from.
                    SIGNERS => trust.is_change(record),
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
        let refusal = trust.roll.refusal(record);
        let counts = trust.approved.is_some() && refusal.is_none();
        let reaches = |path: &str| {
            let signers = &trust.roll.signers;
            signers.reaches(&record.key, path, config.area(path))
        };
        let partial = record.body.files.iter().filter(|pin| !pin.is_whole());
        let partial = match record.body.kind {
            // It holds without one, because that can only ask for more reviews.
            Kind::Withdraw => 0,
            _ => partial.count(),
        };
        let id = visible_path(&record.id);
        // A change of the signers counts by the list it started from, whoever it took off.
        let only_signers = record.body.removed.is_empty()
            && record.body.files.iter().all(|pin| pin.path == SIGNERS);
        if only_signers && trust.is_change(record) {
            // It did all it was for.
        } else if partial > 0 {
            refused.push(format!(
                "record {id}: does not cover {partial} of its {} files, for lack of a SHA-256",
                record.body.files.len()
            ));
        } else if let Some(why) = refusal {
            refused.push(format!("record {id}: {why}"));
        } else if !counts {
            refused.push(format!("record {id}: {SIGNERS} is not signed yet"));
        } else if record.body.kind != Kind::Withdraw {
            let removed = record.body.removed.iter().map(|removal| &removal.path);
            let paths = record.body.files.iter().map(|pin| &pin.path);
            // A change of the signers counts by the list it started from.
            let mut beyond = paths
                .chain(removed)
                .filter(|path| *path != SIGNERS && !reaches(path));
            if let Some(first) = beyond.next() {
                let more = match beyond.count() {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                };
                let who = visible_line(&name(&trust.roll.signers, &record.key));
                let first = visible_path(first);
                refused.push(format!("record {id}: {who} may not sign for {first}{more}"));
            }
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
            say(
                &pin.path,
                Some(pin),
                counts && pin.is_whole() && reaches(&pin.path),
            );
        }
        for removal in &record.body.removed {
            say(&removal.path, None, counts && reaches(&removal.path));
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
        let old = if repo.root.join(".countersign/signers").exists() {
            ". `.countersign/signers` is of 0.1.0-rc.4 or older and no longer read"
        } else {
            ""
        };
        problems.push(format!("{SIGNERS} is missing; run `countersign init`{old}"));
    }
    // The list as written, which may wait for its own signature.
    let written = match &signers_entry {
        Some(_) => Some(Signers::parse(&read(repo, SIGNERS)?)?),
        None => None,
    };
    // One that was signed before there was another format goes on counting until somebody changes it.
    let is_first = trust.changes.len() == 1
        && signers_entry.as_ref().is_some_and(|entry| {
            let approved = trust.approved.as_ref();
            approved.is_some_and(|ok| ok.pin.holds(entry))
        });
    if written.as_ref().is_some_and(Signers::hides_kinds) && !is_first {
        problems.push(NEEDS_KEYS.to_owned());
    }
    for (who, area) in written.iter().flat_map(Signers::areas) {
        if !config.has_area(area) {
            let (who, area) = (visible_line(who), visible_line(area));
            problems.push(format!(
                "{who} may sign for area `{area}`, which {CONFIG} does not have"
            ));
        }
    }
    if let Some(written) = &written
        && written.repository() != trust.roll.signers.repository()
    {
        let id = trust.roll.signers.repository();
        problems.push(format!(
            "{SIGNERS} is for another repository. Put back `repository = \"{id}\"`, which never changes"
        ));
    }
    if trust.is_forgeable {
        problems.push(format!(
            "{SIGNERS} rests on signatures by a kind of key that no longer count by themselves. Somebody on the \
             list with a key of another kind has to vouch for them, by signing it again"
        ));
    }
    // No file changes state by the clock. Somebody has to say what still counts of a key that is over.
    let endings = trust.roll.signers.endings(today());
    let over = endings.iter().filter(|(over, _)| *over);
    problems.extend(over.map(|(_, text)| text.clone()));
    let retiring = match &written {
        Some(written) => {
            let choices = kept::load(repo)?;
            let is_change = |record: &Record| trust.is_change(record);
            trust.roll.freeze(written, records, &choices, is_change)
        }
        None => Vec::new(),
    };
    // What somebody chose to leave out is nothing to vouch for.
    let is_left_out = |one: &Kept| {
        let mut records = retiring.iter().flat_map(|key| &key.records);
        records.any(|record| record.digest == one.digest && !record.counts)
    };
    let vouching = match &trust.approved {
        Some(_) => trust
            .roll
            .vouching(records, |record| trust.is_change(record)),
        None => Vec::new(),
    };
    let vouching = vouching.into_iter().filter(|one| {
        let is_change = trust
            .changes
            .iter()
            .any(|change| change.digest == one.record.digest);
        is_change || !is_left_out(&one.record)
    });
    let vouching = vouching.collect();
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
    let approved = trust.approved.as_ref().map(|ok| &ok.pin);
    let contents = read_contents(repo, config, &mut entries, &history, approved)?;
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
                    by: name(&trust.roll.signers, &record.key),
                    on: day(record),
                    reason: record.body.reason.clone().unwrap_or_default(),
                    base: base
                        .filter(|base| !base.holds(&entry))
                        .and_then(|base| baseline(base, &contents)),
                }
            });
            let state = match entry.path.as_str() {
                _ if !tier.reviewed() => State::Unreviewed,
                SIGNERS => match &trust.approved {
                    // There is no diff, as what it says is not what has to be signed.
                    Some(ok) if trust.is_forgeable && ok.pin.holds(&entry) => State::Changed {
                        base: None,
                        on: ok.on.clone(),
                    },
                    Some(ok) if ok.pin.holds(&entry) => State::Audited {
                        by: ok.by.clone(),
                        on: ok.on.clone(),
                    },
                    Some(ok) => State::Changed {
                        base: baseline(&ok.pin, &contents),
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
                    match state(Some(&entry), newest, all, &trust, &contents) {
                        // A diff with the last audit would be empty, and hide what is to be signed.
                        State::Changed { on, .. }
                            if last_audited(all).is_some_and(|(_, pin)| same(pin)) =>
                        {
                            State::Changed { base: None, on }
                        }
                        state => state,
                    }
                }
                _ => state(Some(&entry), standing, all, &trust, &contents),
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
        endings,
        unused,
        refused,
        added: Err("nobody asked".to_owned()),
        signers: trust.roll.signers,
        changes: trust.changes,
        frozen: retiring.iter().map(Retiring::frozen).collect(),
        retiring,
        vouching,
        signers_base: trust.approved.map(|ok| ok.pin),
        newest: records.last().map(|record| record.body.created),
    })
}

/// What this clone has of what a review needs.
#[derive(Default)]
struct Contents {
    /// The SHA-256 of blobs, by ID.
    digests: BTreeMap<String, String>,
    /// The ID of blobs by SHA-256, for what was audited under another kind of ID.
    moved: BTreeMap<String, String>,
}

/// Give each of `entries` that a person reviews the SHA-256 of its content, and return those of the last audited
/// contents that this clone has.
fn read_contents(
    repo: &Repo,
    config: &Config,
    entries: &mut [Entry],
    history: &BTreeMap<&str, Known>,
    approved: Option<&Pin>,
) -> Result<Contents> {
    let audited = |path: &str| match path {
        SIGNERS => approved,
        _ => last_audited(&history.get(path)?.said).map(|(_, pin)| pin),
    };
    let mut wanted = BTreeSet::new();
    let mut unread = Vec::new();
    for entry in &mut *entries {
        if !config.tier(&entry.path).reviewed() {
            continue;
        }
        if let Some(pin) = audited(&entry.path) {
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
    // Only what changed is compared with what was audited, so only that has to be found.
    let mut moved = BTreeSet::new();
    for entry in &*entries {
        let pin = audited(&entry.path).filter(|pin| {
            let is_lost = entry.sha256.is_some() && !digests.contains_key(&pin.blob);
            is_lost && differ_in_kind(&pin.blob, &entry.blob) && !pin.holds(entry)
        });
        if let Some(pin) = pin {
            moved.insert(&*pin.path);
            if pin.path == SIGNERS {
                moved.insert(LISTS);
            }
        }
    }
    let moved = repo.find(&moved)?;
    Ok(Contents { digests, moved })
}

/// The blob to compare with to see what changed since `pin`.
///
/// A blob this clone lacks is still named, so that the review says it is missing.
fn baseline(pin: &Pin, contents: &Contents) -> Option<String> {
    let found = contents.digests.get(&pin.blob);
    let moved = pin.sha256.as_ref().and_then(|sha| contents.moved.get(sha));
    if let (None, Some(blob)) = (found, moved) {
        return Some(blob.clone());
    }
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
            // What else a record says of that blob tells what it was, where blob IDs are of another kind since.
            let mut said = self.said.iter().filter_map(|said| said.pin);
            let vague = !pin.is_whole() && pin.mode == entry.mode;
            same(pin)
                || vague && pin.blob == entry.blob
                || vague && said.any(|said| said.blob == pin.blob && said.holds(entry))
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
            base_sha256: None,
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
    let state = state(None, standing(all, true), all, trust, &Contents::default());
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
    contents: &Contents,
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
            by: name(&trust.roll.signers, &record.key),
            on: day(record),
        };
    }
    if let Some(record) = covering(Kind::Waive) {
        return State::Waived {
            by: name(&trust.roll.signers, &record.key),
            on: day(record),
            reason: record.body.reason.clone().unwrap_or_default(),
        };
    }
    match last_audited(all) {
        Some((record, pin)) => State::Changed {
            base: baseline(pin, contents),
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
    /// How things are now.
    pub now: Report,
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
        now: after,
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
    use crate::key::Key;
    use crate::signers::Signer;

    const ID: &str = "0123456789abcdef0123456789abcdef";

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

    /// The signers in a blob, whose ID is their keys, a letter each, and a digit. One with a capital letter
    /// may not change the list.
    fn keys(blob: &str) -> Signers {
        let keys = blob.chars().filter(char::is_ascii_alphabetic);
        let signer = |key: char| {
            let name = key.to_ascii_lowercase().to_string();
            let fingerprint = vec![Key::fake(&name)];
            let (keys, retired, only) = match key {
                'A' | 'B' => (Vec::new(), fingerprint, None),
                'C' | 'D' => (fingerprint, Vec::new(), Some(vec!["net".to_owned()])),
                _ => (fingerprint, Vec::new(), None),
            };
            (
                name,
                Signer {
                    keys,
                    retired,
                    only,
                    until: BTreeMap::new(),
                },
            )
        };
        Signers::new(ID.to_owned(), keys.map(signer).collect()).unwrap()
    }

    fn change(key: &str, base: Option<&str>, to: &str, second: i64) -> Record {
        let pin = Pin {
            path: SIGNERS.to_owned(),
            mode: "100644".to_owned(),
            blob: to.to_owned(),
            sha256: Some(to.to_owned()),
            base: base.map(str::to_owned),
            base_sha256: base.map(str::to_owned),
        };
        let mut body = Body::new(ID, Kind::Audit, None, vec![pin], Vec::new());
        body.created = jiff::Timestamp::from_second(second).unwrap();
        let id = format!("{second}-{key}-{}-{to}", base.unwrap_or_default());
        Record {
            digest: id.clone(),
            id,
            key: Key::fake(key).fingerprint().to_owned(),
            lasts: Key::fake(key).rule().unwrap().last,
            needs_vouching: false,
            body,
        }
    }

    /// The last list that counts, or `None` when nothing settles that.
    fn settled(records: &[Record]) -> Option<String> {
        let mut records: Vec<&Record> = records.iter().collect();
        records.sort_by_cached_key(|record| record::order(record));
        match follow(&records, |pin| Ok(keys(&pin.blob))).unwrap() {
            Followed::Changes(steps) if is_forgeable(&steps) => None,
            Followed::Changes(steps) => Some(steps[steps.len() - 1].pin.blob.clone()),
            Followed::Unclear(_) => None,
            Followed::Nothing => panic!("there is a first signature"),
        }
    }

    #[test]
    fn a_key_that_may_not_govern_never_changes_who_may_sign() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let some_list = |random: &mut Random| {
            let mut keys = String::new();
            for key in "abcd".chars() {
                match random.below(6) {
                    0 => {}
                    1 => keys.push(key.to_ascii_uppercase()),
                    _ => keys.push(key),
                }
            }
            if !keys.contains(|key: char| key.is_ascii_lowercase()) {
                keys = "a".to_owned();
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
                let govern: Vec<char> = from.chars().filter(char::is_ascii_lowercase).collect();
                let key = govern[random.below(govern.len())];
                let to = some_list(&mut random);
                let second = 100 + 100 * step as i64;
                records.push(change(&key.to_string(), Some(&from), &to, second));
            }
            let Some(before) = settled(&records) else {
                continue;
            };
            // Then whoever may not change the list signs anything, with any date.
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

    /// Every change that counts, in order.
    fn line(records: &[Record]) -> Vec<String> {
        let mut records: Vec<&Record> = records.iter().collect();
        records.sort_by_cached_key(|record| record::order(record));
        match follow(&records, |pin| Ok(keys(&pin.blob))).unwrap() {
            Followed::Changes(steps) => steps.iter().map(|step| step.record.id.clone()).collect(),
            _ => panic!("nothing settles it"),
        }
    }

    /// Whoever can forge what `a` signs, whose kind no longer counts by itself, and has a key `z` of their own.
    #[test]
    fn a_forged_change_never_changes_who_may_sign() {
        let mut random = Random(0x2545_f491_4f6c_dd1d);
        let weak = |mut record: Record| {
            record.needs_vouching = true;
            record
        };
        let (mut kept, mut unclear) = (0, 0);
        for _ in 0..20_000 {
            // `b` came to the list by a change of `a`, and vouches for all there is. Then the list may go on. It may
            // have been the same one twice before, with or without `b`.
            let lists: &[&str] = match random.below(3) {
                0 => &["a0", "ab0"],
                1 => &["a0", "a1", "a0", "ab0"],
                _ => &["a0", "ab0", "ab1", "ab0"],
            };
            let mut records = vec![weak(change("a", None, "a0", 100))];
            for (at, pair) in lists.windows(2).enumerate() {
                let second = 120 + 20 * at as i64;
                records.push(weak(change("a", Some(pair[0]), pair[1], second)));
            }
            let named = |records: &[Record]| -> Vec<String> {
                records.iter().map(|record| record.digest.clone()).collect()
            };
            let mut vouch = change("b", Some("ab0"), "ab0", 200);
            vouch.body = vouch.body.vouching(named(&records));
            records.push(vouch);
            if random.below(2) == 0 {
                records.push(change(
                    "b",
                    Some("ab0"),
                    ["abc0", "b0"][random.below(2)],
                    220,
                ));
            }
            let last_list = settled(&records).unwrap();
            let before = line(&records);
            assert_eq!(before.len(), records.len());

            let (mut last, mut second) = ("a0", 0);
            for _ in 0..=random.below(4) {
                let lists = ["a0", "ab0", "abc0", "b0", "az0", "z0", "abz0", "bz0"];
                // Half of them go on from the one before, which is how to get anywhere.
                let from = if second > 0 && random.below(2) == 0 {
                    second += 1 + random.below(20) as i64;
                    last
                } else {
                    second = 90 + random.below(150) as i64;
                    lists[random.below(lists.len())]
                };
                let to = lists[random.below(lists.len())];
                last = to;
                let mut forged = if random.below(4) > if from.contains('z') { 0 } else { 2 } {
                    change("z", Some(from), to, second)
                } else {
                    weak(change("a", Some(from), to, second))
                };
                if !forged.needs_vouching {
                    // It can name whatever there is, the real ones included.
                    forged.body = forged.body.vouching(named(&records));
                }
                records.push(forged);
            }
            match settled(&records) {
                Some(after) => {
                    let ids: Vec<&String> = records.iter().map(|record| &record.id).collect();
                    assert_eq!(after, last_list, "{ids:?}");
                    // Nothing forged is in the line, so what it vouches for does not count either.
                    let line = line(&records);
                    assert!(
                        line.iter().all(|id| before.contains(id)),
                        "{ids:?} {line:?}"
                    );
                    kept += 1;
                }
                None => unclear += 1,
            }
        }
        assert!(kept > 1000 && unclear > 100, "{kept} {unclear}");
    }

    /// A repository where `old` signed the list first and audited `a/one.rs`, then put `new` on the list too.
    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let new = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            std::fs::create_dir(new.repo().root).unwrap();
            new.run("git", &["init", "-q", "-b", "master"]);
            // Two kinds, one of which lasts longer.
            for (name, kind, bits) in [
                ("old", "ed25519", "256"),
                ("new", "ecdsa", "384"),
                ("thief", "ecdsa", "384"),
            ] {
                let file = new.file(name);
                let file = file.to_str().unwrap();
                new.run(
                    "ssh-keygen",
                    &["-q", "-t", kind, "-b", bits, "-N", "", "-C", "", "-f", file],
                );
            }
            new.write(CONFIG, "version = 1\n[files]\n'a/' = 'locked'\n");
            new.write("a/one.rs", "one\n");
            new.list(&["old"]);
            new.commit();
            new.sign("old", &[SIGNERS, CONFIG, "a/one.rs"], &[]);
            new.commit();
            new.list(&["old", "new"]);
            new.commit();
            new.sign("old", &[SIGNERS], &[]);
            new.commit();
            assert!(new.problems() == [""; 0]);
            new
        }

        fn repo(&self) -> Repo {
            Repo {
                root: self.dir.path().join("repo"),
            }
        }

        fn file(&self, key: &str) -> std::path::PathBuf {
            self.dir.path().join(key)
        }

        fn key(&self, name: &str) -> Key {
            Key::read(&self.file(name)).unwrap()
        }

        fn run(&self, program: &str, args: &[&str]) {
            let mut program = std::process::Command::new(program);
            for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("GIT_")) {
                program.env_remove(name);
            }
            let program = program.current_dir(self.repo().root).args(args);
            let program = program.env("GIT_CONFIG_GLOBAL", "/dev/null");
            assert!(program.status().unwrap().success(), "{args:?}");
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.repo().root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        fn list(&self, names: &[&str]) {
            let people = names.iter().map(|name| {
                let key = self.key(name);
                format!("[signer.{name}]\nkeys = ['{}']\n", key.line())
            });
            let people: String = people.collect();
            self.write(
                SIGNERS,
                &format!("version = 2\nrepository = '{ID}'\n{people}"),
            );
        }

        fn commit(&self) {
            self.run("git", &["add", "-A"]);
            let who = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
            self.run("git", &[&who[..], &["commit", "-q", "-m", "x"]].concat());
        }

        fn report(&self) -> Report {
            let config = Config::parse(&read(&self.repo(), CONFIG).unwrap()).unwrap();
            report(&self.repo(), &config, "HEAD").unwrap()
        }

        /// Sign `paths` as they are, and vouch for `vouched`. Dated in 2027, while both kinds sign.
        fn sign(&self, key: &str, paths: &[&str], vouched: &[String]) {
            let report = self.report();
            let files = report.files.iter();
            let files: Vec<&File> = files
                .filter(|file| paths.contains(&&*file.entry.path))
                .collect();
            let mut body = report.body(Kind::Audit, None, &files);
            body.created = "2027-01-01T00:00:00Z".parse().unwrap();
            let body = body.after(report.newest).vouching(vouched.to_vec());
            record::sign(&self.repo(), &self.file(key), &body, |_| true).unwrap();
        }

        /// Sign the list with `names` on it as what comes after the one that `base` names, or as the first one,
        /// this many seconds into 2027. The list in the checkout stays as it is.
        fn sign_list(
            &self,
            key: &str,
            base: Option<&str>,
            names: &[&str],
            second: i64,
            vouched: &[String],
        ) -> Pin {
            let now = read(&self.repo(), SIGNERS).unwrap();
            self.list(names);
            let entry = self.repo().worktree_entry(SIGNERS).unwrap().unwrap();
            let bytes = std::fs::read(self.repo().root.join(SIGNERS)).unwrap();
            let pin = Pin {
                path: entry.path,
                mode: entry.mode,
                blob: entry.blob,
                sha256: Some(sha256(&bytes)),
                base: base.map(str::to_owned),
                base_sha256: None,
            };
            let mut body = Body::new(ID, Kind::Audit, None, vec![pin.clone()], Vec::new());
            let start: jiff::Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
            body.created = start + jiff::SignedDuration::from_secs(second);
            let body = body.vouching(vouched.to_vec());
            record::sign(&self.repo(), &self.file(key), &body, |_| true).unwrap();
            self.write(SIGNERS, &now);
            self.commit();
            pin
        }

        /// The SHA-256 of every record there is, oldest first.
        fn digests(&self) -> Vec<String> {
            let records = record::load(&self.repo()).unwrap().0;
            records.into_iter().map(|record| record.digest).collect()
        }

        /// What blocks, except that the last day of the other kind is over, which the clock decides.
        fn problems(&self) -> Vec<String> {
            let report = self.report();
            let blocks = report.files.iter().filter(|file| file.blocks());
            let blocks = blocks.map(|file| file.entry.path.clone());
            let problems = report.problems.iter().cloned().chain(blocks);
            problems
                .filter(|text| !text.starts_with("the last day of"))
                .collect()
        }

        fn vouch(&self) {
            let vouched = self.report().vouched_by(&self.key("new"));
            self.sign("new", &[SIGNERS], &vouched);
            self.commit();
        }

        /// What a file is, by how it starts.
        fn state(&self, path: &str) -> State {
            let report = self.report();
            let file = report.files.iter().find(|file| file.entry.path == path);
            file.unwrap().state.clone()
        }

        fn phase_out(&self) {
            crate::key::tests::phase_out(&self.key("old"));
        }

        /// How many problems the history has that nobody repaired, and all of it.
        fn log(&self) -> (usize, String) {
            let history = crate::history::History::load(&self.repo()).unwrap();
            let rows = history.rows("").into_iter().map(|row| row.text + "\n");
            (history.open(), rows.collect())
        }
    }

    #[test]
    fn what_somebody_vouched_for_outlives_its_kind_of_key() {
        let repo = Fixture::new();
        // The first signature, which also audits the file, and the change that added the other key.
        assert_eq!(repo.report().vouching.len(), 2);
        assert!(repo.report().vouched_by(&repo.key("old")).is_empty());
        repo.vouch();
        assert!(repo.report().vouching.is_empty());
        repo.phase_out();
        let report = repo.report();
        assert_eq!(repo.problems(), [""; 0]);
        assert_eq!(report.refused, [""; 0]);
        assert_eq!(report.changes.len(), 3);
        assert_eq!(repo.log().0, 0);

        // Whatever comes with that kind of key now could be forged.
        repo.write("a/one.rs", "evil\n");
        repo.commit();
        repo.sign("old", &["a/one.rs"], &[]);
        repo.commit();
        assert!(matches!(repo.state("a/one.rs"), State::Changed { .. }));
        let refused = repo.report().refused;
        assert!(
            refused[0].contains("no longer counts by itself"),
            "{refused:?}"
        );
        let (open, said) = repo.log();
        assert_eq!(open, 1);
        assert!(
            said.contains("with a kind of key that no longer counts by itself"),
            "{said}"
        );

        // So is a list with another key, also when that key vouches for it.
        repo.list(&["old", "new", "thief"]);
        repo.commit();
        repo.sign("old", &[SIGNERS], &[]);
        repo.commit();
        let records = record::load(&repo.repo()).unwrap().0;
        let all: Vec<String> = records.iter().map(|record| record.digest.clone()).collect();
        // What the list would say if the change counted, which is the base that the thief needs.
        let forged = records.last().unwrap().body.files[0].clone();
        let pin = Pin {
            base: Some(forged.blob.clone()),
            base_sha256: None,
            ..forged
        };
        let body = Body::new(ID, Kind::Audit, None, vec![pin], Vec::new()).vouching(all);
        let body = body.after(records.last().map(|record| record.body.created));
        record::sign(&repo.repo(), &repo.file("thief"), &body, |_| true).unwrap();
        let report = repo.report();
        assert!(
            report
                .signers
                .name(repo.key("thief").fingerprint())
                .is_none()
        );
        assert!(matches!(repo.state(SIGNERS), State::Changed { .. }));
        assert!(matches!(repo.state("a/one.rs"), State::Changed { .. }));
        assert_eq!(report.changes.len(), 3);
    }

    #[test]
    fn a_kind_that_nobody_vouched_for_blocks_until_somebody_does() {
        let repo = Fixture::new();
        repo.phase_out();
        let report = repo.report();
        let problem = report
            .problems
            .iter()
            .any(|one| one.contains("has to vouch for them"));
        assert!(problem, "{:?}", report.problems);
        assert!(matches!(
            repo.state(SIGNERS),
            State::Changed { base: None, .. }
        ));
        assert_eq!(repo.state("a/one.rs"), State::New);
        assert!(repo.log().0 > 0);

        // To sign the list again is not enough.
        repo.sign("new", &[SIGNERS], &[]);
        repo.commit();
        assert!(!repo.problems().is_empty());
        // Nor is it when the same kind vouches for itself.
        let vouched = repo.report().vouched_by(&repo.key("new"));
        assert_eq!(vouched.len(), 2);
        repo.sign("old", &[SIGNERS], &vouched);
        repo.commit();
        assert!(!repo.problems().is_empty());

        repo.vouch();
        assert_eq!(repo.problems(), [""; 0]);
        assert_eq!(repo.log().0, 0);
    }

    #[test]
    fn a_forged_way_onto_the_list_and_back_vouches_for_nothing() {
        let repo = Fixture::new();
        let base = repo.report().signers_base.unwrap().blob;
        repo.sign_list("new", Some(&base), &["old", "new"], 100, &repo.digests());
        let real: Vec<String> = repo
            .report()
            .changes
            .into_iter()
            .map(|one| one.id)
            .collect();
        assert_eq!(real.len(), 3);
        repo.phase_out();
        assert_eq!(repo.problems(), [""; 0]);

        // The thief audits a file with the forged key, comes to the list with it before anybody vouched, vouches
        // for both, and leaves the list as it was.
        repo.write("a/one.rs", "evil\n");
        repo.commit();
        repo.sign("old", &["a/one.rs"], &[]);
        let with_thief = ["old", "new", "thief"];
        let forged = repo.sign_list("old", Some(&base), &with_thief, 10, &[]);
        let all = repo.digests();
        repo.sign_list("thief", Some(&forged.blob), &["old", "new"], 20, &all);
        let report = repo.report();
        let changes: Vec<String> = report.changes.into_iter().map(|one| one.id).collect();
        assert_eq!(changes, real);
        assert!(matches!(repo.state("a/one.rs"), State::Changed { .. }));
        assert_eq!(repo.problems(), ["a/one.rs"]);
        // The audit and both changes.
        assert_eq!(report.refused.len(), 3, "{:?}", report.refused);
        assert!(repo.log().0 > 0);

        // One that nobody vouches for does not even speak against the real change from the same list.
        let records = record::load(&repo.repo()).unwrap().0;
        let first = records.iter().find(|record| record.id == real[0]).unwrap();
        let mut pins = first.body.files.iter();
        let first = &pins.find(|pin| pin.path == SIGNERS).unwrap().blob;
        repo.sign_list("old", Some(first), &with_thief, 5, &[]);
        let changes = repo.report().changes.into_iter().map(|one| one.id);
        assert_eq!(changes.collect::<Vec<_>>(), real);
    }

    #[test]
    fn a_stranger_never_takes_the_place_of_the_first_signature() {
        let repo = Fixture::new();
        repo.sign_list("thief", None, &["thief"], 100, &[]);
        let why = || {
            let config = Config::parse(&read(&repo.repo(), CONFIG).unwrap()).unwrap();
            let report = report(&repo.repo(), &config, "HEAD");
            report.err().map(|err| format!("{err:#}"))
        };
        let before = why().unwrap();
        assert!(before.contains("more than one first signature"), "{before}");
        repo.phase_out();
        assert_eq!(why(), Some(before));
    }

    #[test]
    fn a_later_change_by_the_old_kind_needs_somebody_from_before_it() {
        for (by, counts) in [("new", true), ("thief", false)] {
            let repo = Fixture::new();
            repo.vouch();
            let base = repo.report().signers_base.unwrap().blob;
            let names = ["old", "new", "thief"];
            repo.list(&names);
            let pin = repo.sign_list("old", Some(&base), &names, 100, &[]);
            assert_eq!(repo.report().vouching.len(), 1);
            repo.sign_list(by, Some(&pin.blob), &names, 200, &repo.digests());
            assert_eq!(repo.report().changes.len(), 5);
            repo.phase_out();
            let report = repo.report();
            assert_eq!(report.changes.len(), if counts { 5 } else { 3 }, "{by}");
            let thief = repo.key("thief");
            assert_eq!(report.signers.is_active(thief.fingerprint()), counts);
            assert_eq!(repo.problems().is_empty(), counts, "{by}");
        }
    }

    #[test]
    fn a_change_that_lost_against_another_is_not_offered() {
        let repo = Fixture::new();
        let base = repo.report().signers_base.unwrap().blob;
        let names = ["old", "new", "thief"];
        repo.list(&names);
        repo.sign_list("old", Some(&base), &names, 100, &[]);
        // It starts from the same list, and is later.
        repo.sign_list("old", Some(&base), &["old"], 200, &[]);
        let lost = repo.digests().pop().unwrap();
        let report = repo.report();
        let changes: Vec<&String> = report.changes.iter().map(|one| &one.digest).collect();
        let offered = report.vouching.iter().map(|one| &one.record.digest);
        let offered: Vec<&String> = offered.collect();
        assert_eq!(offered, changes);
        assert!(offered.len() == 3 && !offered.contains(&&lost));
    }

    #[test]
    fn a_record_that_was_left_out_is_not_vouched_for() {
        let repo = Fixture::new();
        let (old, new) = (repo.key("old"), repo.key("new"));
        let text = format!(
            "version = 2\nrepository = '{ID}'\n[signer.old]\nretired = ['{}']\n[signer.new]\nkeys = ['{}']\n",
            old.line(),
            new.line()
        );
        repo.write("a/two.rs", "two\n");
        repo.commit();
        repo.sign("old", &["a/two.rs"], &[]);
        repo.write(SIGNERS, &text);
        repo.commit();
        assert_eq!(repo.report().vouching.len(), 3);
        kept::choose(&repo.repo(), old.fingerprint(), Some(&[])).unwrap();
        // Changes of the signers hold whatever is chosen.
        let report = repo.report();
        let changes: Vec<&String> = report.changes.iter().map(|change| &change.id).collect();
        let offered: Vec<&String> = report.vouching.iter().map(|one| &one.record.id).collect();
        assert_eq!(offered, changes);
    }
}
