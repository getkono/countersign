//! `.countersign/signers.toml`: who may sign, and for what.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jiff::civil::Date;
use serde::Deserialize;
use toml::value::Datetime;
use toml_edit::{Array, InlineTable, Item, Table, TableLike};

use crate::audit;
use crate::config::{CONFIG, Change, Config, Edit, Row, SIGNERS, Written, from_toml, quoted};
use crate::git::Repo;
use crate::kept::{self, Choices, Kept, Retiring};
use crate::key::{self, Key, better};
use crate::record::{self, Record};
use crate::visible::visible_line;

/// The format of the list read and written here. Every list that was ever signed is read again, so a format
/// that is out must stay readable. Only what an older countersign would misread needs the next one.
const VERSION: i64 = 2;

/// Has fingerprints, which hide the kind of a key. Such a list counts where it was signed first, and no other can
/// be signed.
const PRINTS: i64 = 1;

/// What to do about a list of format 1.
pub(crate) const NEEDS_KEYS: &str = "the list of signers has only fingerprints, which do not tell whether everybody \
    can verify a key. Write `version = 2` in signers.toml, and for each fingerprint the whole key, which is the \
    first two words in its `.pub` file";

/// How many days ahead `check` says that the last day of a key is near.
const NOTICE: i64 = 14;

/// Where `git config` has the file of the key to sign with.
const KEY: &str = "countersign.key";

/// Where it has the one that comes next, from when a rotation is written until the list with it is signed.
const NEXT: &str = "countersign.nextKey";

/// Today in UTC, like every day here.
pub fn today() -> Date {
    day_of(jiff::Timestamp::now())
}

fn day_of(time: jiff::Timestamp) -> Date {
    jiff::tz::TimeZone::UTC.to_datetime(time).date()
}

/// The list as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    version: i64,
    repository: String,
    #[serde(default)]
    signer: BTreeMap<String, RawSigner>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSigner {
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    retired: Vec<String>,
    only: Option<Vec<String>>,
    #[serde(default)]
    until: BTreeMap<String, Datetime>,
}

/// One person, by the name of their table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    pub keys: Vec<Key>,
    /// Keys that sign nothing new.
    pub retired: Vec<Key>,
    /// The areas they may sign for, instead of everything.
    pub only: Option<Vec<String>>,
    /// The last day of a key in `keys`, in UTC, for each that has one. By fingerprint.
    pub until: BTreeMap<String, Date>,
}

impl RawSigner {
    fn read(self, version: i64) -> Result<Signer> {
        let read = match version {
            PRINTS => Key::printed,
            _ => written_key,
        };
        let keys = |lines: &[String]| -> Result<Vec<Key>> {
            lines.iter().map(|line| read(line)).collect()
        };
        let (keys, retired) = (keys(&self.keys)?, keys(&self.retired)?);
        let mut until = BTreeMap::new();
        for (line, last) in &self.until {
            let Some(key) = keys.iter().find(|key| key.line() == line) else {
                let line = visible_line(line);
                bail!("`until` is about {line}, which is not in `keys` there");
            };
            let day = last
                .date
                .filter(|_| last.time.is_none() && last.offset.is_none());
            let day = day.and_then(|_| last.to_string().parse().ok());
            let day = day.with_context(|| {
                format!("`until`: expected a day like 2027-03-31, found {last}")
            })?;
            until.insert(key.fingerprint().to_owned(), day);
        }
        Ok(Signer {
            keys,
            retired,
            only: self.only,
            until,
        })
    }
}

/// A key exactly as the list has to have it.
fn written_key(line: &str) -> Result<Key> {
    if line.starts_with("SHA256:") {
        bail!(
            "{} is a fingerprint. Put the whole public key there, which is the first two words in its \
             `.pub` file",
            visible_line(line)
        );
    }
    let key = Key::parse(line)?;
    if key.line() != line {
        bail!(
            "leave out what follows the key {}. It is often the name of a computer, and everybody can read \
             this file",
            key.fingerprint()
        );
    }
    Ok(key)
}

/// Everybody on the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signers {
    version: i64,
    /// What tells this repository from others. Every record names it.
    repository: String,
    people: BTreeMap<String, Signer>,
    /// Whose each key is, and whether it is retired.
    keys: BTreeMap<String, (String, bool)>,
    /// The last day of each key in use that has one: its own, or that of its kind when that is earlier.
    until: BTreeMap<String, Date>,
}

impl Signers {
    pub fn parse(text: &str) -> Result<Self> {
        Self::read(text).map_err(|err| err.context(format!("invalid {SIGNERS}")))
    }

    /// The list `init` writes.
    pub fn starter(user: &str, key: &Key, until: Option<Date>) -> Result<String> {
        let key = key.line();
        let mut random = [0; 16];
        getrandom::fill(&mut random).context("could not make an ID for this repository")?;
        let until = until.map_or(String::new(), |last| {
            format!("until = {{ \"{key}\" = {last} }}\n")
        });
        let id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(format!(
            "\
# Who may sign. A change here counts once somebody without `only` who was on the list signed it.
#   keys     public keys, without the comment that follows them in a `.pub` file
#   retired  keys that sign nothing new; what they signed before still counts
#   only     areas from config.toml they may sign for, instead of everything
#   until    the last day of a key, in UTC, like {{ \"ecdsa-sha2-nistp384 AAAA…\" = 2027-03-31 }}
version = {VERSION}
# Every record names this, so that none counts in another repository. It never changes.
repository = \"{id}\"

[signer.{}]
keys = [\"{key}\"]
{until}",
            quoted(user)
        ))
    }

    fn read(text: &str) -> Result<Self> {
        let table: toml::Table = from_toml(text)?;
        match table.get("version").map(toml::Value::as_integer) {
            Some(Some(PRINTS | VERSION)) => {}
            Some(Some(version)) => {
                bail!("format {version}; this countersign is too old to read it")
            }
            _ => bail!(
                "it has no `version = {VERSION}`. Write that at its top, and each person as a table like \
                 `[signer.octocat]`"
            ),
        }
        let raw: Raw = from_toml(text)?;
        let id = raw.repository.as_bytes();
        if id.len() != 32 || !id.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            bail!(
                "`repository` is not an ID of 32 digits from 0 to f, as `countersign init` makes it"
            );
        }
        let people = raw.signer.into_iter().map(|(name, signer)| {
            let signer = signer.read(raw.version);
            let signer = signer.with_context(|| format!("signer `{}`", visible_line(&name)))?;
            Ok((name, signer))
        });
        let people = people.collect::<Result<_>>()?;
        let list = Self::new(raw.repository, people)?;
        Ok(Self {
            version: raw.version,
            ..list
        })
    }

    pub(crate) fn new(repository: String, people: BTreeMap<String, Signer>) -> Result<Self> {
        let (mut keys, mut until) = (BTreeMap::new(), BTreeMap::new());
        for (name, signer) in &people {
            let shown = visible_line(name);
            if name.trim().is_empty() {
                bail!("a signer needs a name");
            }
            if signer.only.as_ref().is_some_and(Vec::is_empty) {
                bail!(
                    "`only` of `{shown}` names no area. Leave it out for someone who signs for everything"
                );
            }
            let active = signer.keys.iter().map(|key| (key, false));
            for (key, retired) in active.chain(signer.retired.iter().map(|key| (key, true))) {
                let whose = (name.clone(), retired);
                if keys.insert(key.fingerprint().to_owned(), whose).is_some() {
                    bail!("the key {} is on the list twice", key.fingerprint());
                }
            }
            for key in &signer.keys {
                let own = signer.until.get(key.fingerprint()).copied();
                let days = own.into_iter().chain(key.rule().map(|kind| kind.last));
                if let Some(last) = days.min() {
                    until.insert(key.fingerprint().to_owned(), last);
                }
            }
        }
        let new = Self {
            version: VERSION,
            repository,
            people,
            keys,
            until,
        };
        if !new.keys.keys().any(|key| new.governs(key)) {
            bail!(
                "nobody could change it again: somebody needs a key in `keys`, and no `only` beside it"
            );
        }
        Ok(new)
    }

    /// Whether it has only fingerprints, so that a key of a kind that is not accepted could be on it.
    pub(crate) fn hides_kinds(&self) -> bool {
        self.version == PRINTS
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Whether `record` says that it is for this repository.
    pub(crate) fn is_for(&self, record: &Record) -> bool {
        record.body.repository.as_ref() == Some(&self.repository)
    }

    pub fn people(&self) -> impl Iterator<Item = (&str, &Signer)> {
        self.people.iter().map(|(name, signer)| (&**name, signer))
    }

    /// The name beside a key, retired or not.
    pub fn name(&self, key: &str) -> Option<&str> {
        self.keys.get(key).map(|(name, _)| name.as_str())
    }

    /// Whether a key may sign anything new.
    pub fn is_active(&self, key: &str) -> bool {
        self.keys.get(key).is_some_and(|(_, retired)| !retired)
    }

    pub fn is_retired(&self, key: &str) -> bool {
        self.keys.get(key).is_some_and(|(_, retired)| *retired)
    }

    /// The last day of a key in use, when it or its kind has one.
    pub fn until(&self, key: &str) -> Option<Date> {
        self.until.get(key).copied()
    }

    /// Whether the last day of a key is before `day`.
    pub fn is_over(&self, key: &str, day: Date) -> bool {
        self.until(key).is_some_and(|last| last < day)
    }

    /// What to say on `today` about keys whose last day is over or near, or whose kind is deprecated, each with
    /// whether it is over.
    pub fn endings(&self, today: Date) -> Vec<(bool, String)> {
        let soon = today.saturating_add(jiff::Span::new().days(NOTICE));
        let keys = self.people().flat_map(|(name, signer)| {
            signer.keys.iter().map(move |key| (visible_line(name), key))
        });
        keys.filter_map(|(name, key)| {
            let (rule, key) = (key.rule(), key.fingerprint());
            let last = self.until(key)?;
            let over = last < today;
            let text = match rule.filter(|kind| kind.last == last) {
                Some(kind) if over => format!(
                    "the last day of {key} of {name} was {last}, as of every `{}` key. Retire it{}",
                    kind.name,
                    better(today)
                ),
                None if over => format!(
                    "the last day of {key} of {name} was {last}. Retire it, or give it a later day"
                ),
                None if last <= soon => format!("{key} of {name} signs until {last}"),
                _ => {
                    let kind = rule.filter(|kind| kind.is_deprecated(today))?;
                    format!(
                        "{key} of {name} signs until {last}, because `{}` is deprecated{}",
                        kind.name,
                        better(today)
                    )
                }
            };
            Some((over, text))
        })
        .collect()
    }

    /// Each key with whose it is and what it may do, for the screen.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (name, signer) in &self.people {
            let name = visible_line(name);
            let only = signer.only.as_ref();
            let only = only.map_or("everything".to_owned(), |only| {
                format!("only {}", visible_line(&only.join(", ")))
            });
            for key in &signer.keys {
                let (kind, key) = (key.kind(), key.fingerprint());
                let last = signer.until.get(key);
                let last = last.map_or(String::new(), |last| format!(" until {last}"));
                lines.push(format!("{name}, {only}{last}: {key} ({kind})"));
            }
            for key in &signer.retired {
                let (kind, key) = (key.kind(), key.fingerprint());
                lines.push(format!("{name}, retired: {key} ({kind})"));
            }
        }
        lines
    }

    fn limits(&self, key: &str) -> Option<&[String]> {
        let (name, _) = self.keys.get(key)?;
        self.people.get(name)?.only.as_deref()
    }

    /// Whether a key may change this list and the config.
    ///
    /// Both say who has to read what, so a limited signer could lift their own limit with them.
    pub fn governs(&self, key: &str) -> bool {
        self.is_active(key) && self.limits(key).is_none()
    }

    /// Whether the person a key belongs to may sign for `path`, which is in `area`.
    pub fn reaches(&self, key: &str, path: &str, area: Option<&str>) -> bool {
        self.keys.contains_key(key) && allows(self.limits(key), path, area)
    }

    /// The names of everybody who may sign for `path`, which is in `area`.
    pub fn who(&self, path: &str, area: Option<&str>) -> Vec<&str> {
        let people = self.people.iter();
        people
            .filter(|(_, signer)| !signer.keys.is_empty())
            .filter(|(_, signer)| allows(signer.only.as_deref(), path, area))
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// Every area that somebody is limited to, with who.
    pub fn areas(&self) -> impl Iterator<Item = (&str, &str)> {
        self.people.iter().flat_map(|(name, signer)| {
            let only = signer.only.iter().flatten();
            only.map(|area| (name.as_str(), area.as_str()))
        })
    }
}

/// What each key may do after `new` that it might not in `old`, and the other way around.
pub fn effects(old: &Signers, new: &Signers) -> Vec<(Row, String)> {
    let (old, new) = (old.lines(), new.lines());
    let gone = old.iter().filter(|line| !new.contains(line));
    let gone = gone.map(|line| (Row::Removed, format!("- {line}")));
    let came = new.iter().filter(|line| !old.contains(line));
    let came = came.map(|line| (Row::Added, format!("+ {line}")));
    gone.chain(came).collect()
}

fn allows(only: Option<&[String]>, path: &str, area: Option<&str>) -> bool {
    match only {
        None => true,
        Some(_) if path == CONFIG || path == SIGNERS => false,
        Some(only) => area.is_some_and(|area| only.iter().any(|name| name == area)),
    }
}

/// An approved list, and which records of its retired keys still count.
///
/// The date in a record is only what its signer says, so it cannot tell what a key signed before it was
/// retired. Whoever approved that named the records there were.
#[derive(Clone, Debug, Default)]
pub struct Roll {
    pub signers: Signers,
    /// By key, the SHA-256 of each record.
    frozen: BTreeMap<String, BTreeSet<String>>,
    /// The SHA-256 of each record that a later change of the list vouches for, with the last day of the kind of
    /// key that did. The latest, when there are more.
    vouched: BTreeMap<String, Date>,
}

/// A record that a signature of the list can vouch for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vouching {
    pub record: Kept,
    /// The last day of its kind of key. Only a kind that lasts longer can vouch for it.
    pub lasts: Date,
}

impl Roll {
    /// The first list, or one that nobody has approved yet.
    pub fn new(signers: Signers) -> Self {
        Self {
            signers,
            ..Self::default()
        }
    }

    /// The list that comes after this one, with what the record that approved it says.
    pub fn then(&self, signers: Signers, by: &Record) -> Self {
        let said = &by.body.frozen;
        let mut vouched = self.vouched.clone();
        // What somebody could forge vouches for nothing.
        for digest in by.body.vouched.iter().filter(|_| !by.needs_vouching) {
            let last = vouched.entry(digest.clone()).or_insert(by.lasts);
            *last = by.lasts.max(*last);
        }
        let retired = signers.keys.iter().filter(|(_, (_, retired))| *retired);
        let frozen = retired.map(|(key, _)| {
            // It stays as it was from when the key was retired. Nobody can add to it later.
            let known = self.frozen.get(key).cloned();
            let known = known.unwrap_or_else(|| {
                let said = said.iter().filter(|frozen| frozen.key == *key);
                said.flat_map(|frozen| frozen.records.iter().cloned())
                    .collect()
            });
            (key.clone(), known)
        });
        Self {
            frozen: frozen.collect(),
            signers,
            vouched,
        }
    }

    /// Whether `record` can approve anything.
    pub fn counts(&self, record: &Record) -> bool {
        self.refusal(record).is_none()
    }

    /// Whether it counts by its kind of key: by itself, or because somebody vouched for it.
    pub(crate) fn vouches_for(&self, record: &Record) -> bool {
        !record.needs_vouching || self.vouched.contains_key(&record.digest)
    }

    /// Whether the list lets `record` count, whatever its kind of key is worth today.
    pub(crate) fn admits(&self, record: &Record) -> bool {
        self.ban(record).is_none()
    }

    /// Why `record` can approve nothing, if so.
    pub fn refusal(&self, record: &Record) -> Option<String> {
        let forged = || {
            let text = "signed with a kind of key that no longer counts by itself, and no later change of the \
                        signers vouches for it";
            (!self.vouches_for(record)).then(|| text.to_owned())
        };
        self.ban(record).or_else(forged)
    }

    /// Why the list does not let `record` count, if so.
    fn ban(&self, record: &Record) -> Option<String> {
        let key = &record.key;
        if record.body.repository.is_none() {
            return Some("made by 0.1.0-rc.4 or older, which names no repository".to_owned());
        }
        if !self.signers.is_for(record) {
            return Some("made for another repository".to_owned());
        }
        if self.signers.is_over(key, day_of(record.body.created)) {
            return Some(format!("made after the last day of {key}"));
        }
        if self.signers.is_active(key) {
            return None;
        }
        let Some(frozen) = self.frozen.get(key) else {
            return Some(format!("{key} may not sign"));
        };
        let kept = frozen.contains(&record.digest);
        (!kept).then(|| {
            format!("{key} is retired, and this is not one of its records that still count")
        })
    }

    /// Whether `record` can approve `path`, which is in `area`.
    pub fn approves(&self, record: &Record, path: &str, area: Option<&str>) -> bool {
        self.counts(record) && self.signers.reaches(&record.key, path, area)
    }

    /// Each key that `next` retires, with the ones of `records` that count now. Where somebody chose between
    /// them, only the `choices` go on counting. `is_change` is whether a record changed the list that counts now.
    pub(crate) fn freeze(
        &self,
        next: &Signers,
        records: &[Record],
        choices: &Choices,
        is_change: impl Fn(&Record) -> bool,
    ) -> Vec<Retiring> {
        let retired = next.keys.iter().filter(|(_, (_, retired))| *retired);
        retired
            .filter(|(key, _)| !self.frozen.contains_key(*key))
            .map(|(key, _)| {
                let theirs = records.iter().filter(|record| record.key == *key);
                // One that nobody vouched for yet can still be vouched for, and counts then.
                let theirs = theirs.filter(|record| self.admits(record));
                let chosen = choices.get(key);
                let stays =
                    |record: &Record| chosen.is_none_or(|only| only.contains(&record.digest));
                Retiring {
                    key: key.clone(),
                    name: audit::name(&self.signers, key),
                    last: self.signers.until(key),
                    records: theirs
                        .map(|record| Kept::new(record, stays(record), is_change(record)))
                        .collect(),
                }
            })
            .collect()
    }

    /// Those of `records` that a signature of the list can vouch for now, when somebody on it has a key that lasts
    /// longer. `is_change` is whether a record changed the list that counts now.
    pub(crate) fn vouching(
        &self,
        records: &[Record],
        is_change: impl Fn(&Record) -> bool,
    ) -> Vec<Vouching> {
        let keys = self.signers.people().flat_map(|(_, signer)| &signer.keys);
        let able = keys.filter(|key| self.signers.governs(key.fingerprint()));
        let able = able.filter(|key| !self.signers.is_over(key.fingerprint(), today()));
        let Some(longest) = able
            .filter_map(Key::rule)
            .filter(|kind| kind.counts_alone)
            .map(|kind| kind.last)
            .max()
        else {
            return Vec::new();
        };
        let can = |record: &&Record| {
            let done = self.vouched.get(&record.digest);
            let open = record.lasts < longest && done.is_none_or(|last| *last < longest);
            // A change that lost against another one stays out, or both would seem to count later. A withdrawal
            // holds without this.
            open && (is_change(record)
                || record.body.kind != record::Kind::Withdraw
                    && !record.body.is_about_signers()
                    && self.admits(record))
        };
        let found = records.iter().filter(can);
        found
            .map(|record| Vouching {
                record: Kept::new(record, true, is_change(record)),
                lasts: record.lasts,
            })
            .collect()
    }
}

/// A change of the list, for `plan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Give this person a key, and put them on the list when they are not.
    Add {
        name: String,
        key: Key,
        /// Only for somebody new.
        only: Option<Vec<String>>,
        until: Option<Date>,
    },
    /// Give this key, or the one key of this person, a last day, or none.
    Until { who: String, last: Option<Date> },
    /// Limit this person to areas, or let them sign for everything.
    Limit {
        name: String,
        only: Option<Vec<String>>,
    },
    /// Let this key, or the one key of this person, sign nothing new.
    Retire(String),
    /// Put the key `new` in the place of `old`, and sign with it here once the list is signed. `rotation` makes
    /// one.
    Rotate {
        old: Key,
        /// A key that is known to work.
        new: Key,
        until: Option<Date>,
        /// The file of the new key, for `git config`.
        file: String,
    },
    /// Take this key off the list, or everything about this person.
    Drop(String),
}

/// The edit of the list in the checkout that `step` asks for, and what comes of it.
pub fn plan(repo: &Repo, step: &Step) -> Result<Change> {
    let (records, _) = record::load(repo)?;
    let config = Config::parse(&audit::read(repo, CONFIG)?)?;
    let text = audit::read(repo, SIGNERS)?;
    // Each change is checked against the list before it, which git has only once it is committed.
    let now = repo.worktree_entry(SIGNERS)?;
    let pins = records.iter().flat_map(|record| &record.body.files);
    let is_signed = pins
        .filter(|pin| pin.path == SIGNERS)
        .any(|pin| now.as_ref().is_some_and(|now| pin.holds(now)));
    let committed = repo.entries("HEAD")?;
    let committed = committed.into_iter().find(|entry| entry.path == SIGNERS);
    if is_signed && committed.map(|entry| entry.blob) != now.map(|entry| entry.blob) {
        bail!(
            "{SIGNERS} is signed as it is, but not committed. Commit it first: without that version, \
             nobody can check the next one"
        );
    }
    let mut pins = records.iter().flat_map(|record| &record.body.files);
    if matches!(step, Step::Rotate { .. }) && !pins.any(|pin| pin.path == SIGNERS) {
        bail!("nobody has signed {SIGNERS} yet. Sign it first, with the key that is on it");
    }
    change(&text, &config, &records, step)
}

/// The edit of the list `text` that `step` asks for, and what comes of it. `records` are all there are.
fn change(text: &str, config: &Config, records: &[Record], step: &Step) -> Result<Change> {
    let before = Signers::parse(text)?;
    if before.hides_kinds() {
        bail!("{NEEDS_KEYS}");
    }
    let mut edit = Edit::new(SIGNERS, text)?;
    let shown = |name: &str| visible_line(name);
    let limit = |only: &Option<Vec<String>>| match only {
        None => "everything".to_owned(),
        Some(only) => format!("only {}", visible_line(&only.join(", "))),
    };
    let ours = || records.iter().filter(|record| before.is_for(record));
    let count = |key: &str| ours().filter(|record| record.key == key).count();
    let mut after = Vec::new();
    let about = match step {
        Step::Add {
            name,
            key,
            only,
            until,
        } => {
            match before.people.get(name) {
                Some(_) if only.is_some() => bail!(
                    "{} is on the list already. Change the limit on its own",
                    shown(name)
                ),
                Some(_) => {}
                None => {
                    let mut new = Table::new();
                    new.decor_mut().set_prefix("\n");
                    people(&mut edit)?.insert(name, Item::Table(new));
                    set_only(&mut edit, name, only.as_deref())?;
                }
            }
            after.extend(about_new(key, *until)?);
            list(&mut edit, name, "keys")?.push(key.line());
            if until.is_some() {
                set_until(&mut edit, name, key, *until)?;
            }
            let signer = before.people.get(name);
            let only = signer.map_or(only, |signer| &signer.only);
            let last = until.map_or(String::new(), |last| format!(" until {last}"));
            format!(
                "Let {} of {} sign for {}{last}.",
                key.fingerprint(),
                shown(name),
                limit(only)
            )
        }
        Step::Until { who, last } => {
            let (name, key) = before.one_key(who)?;
            if let Some(kind) = key.rule()
                && let Some(text) = kind.admit(today(), *last)?
            {
                after.push((Row::Heading, text));
            }
            set_until(&mut edit, &name, &key, *last)?;
            let key = key.fingerprint();
            match last {
                Some(last) => format!("Let {key} of {} sign until {last}.", shown(&name)),
                None => format!("Let {key} of {} sign without a last day.", shown(&name)),
            }
        }
        Step::Limit { name, only } => {
            before.known(name)?;
            set_only(&mut edit, name, only.as_deref())?;
            let text = "What they signed for other files needs review again.".to_owned();
            if only.is_some() {
                after.push((Row::Heading, text));
            }
            format!("Let {} sign for {}.", shown(name), limit(only))
        }
        Step::Retire(who) => {
            let (name, key) = before.one_key(who)?;
            take(&mut edit, &name, "keys", &key)?;
            list(&mut edit, &name, "retired")?.push(key.line());
            let key = key.fingerprint();
            let signed = count(key);
            after.push((Row::Heading, kept("It", signed)));
            if signed > 0 {
                let text = "If somebody else may have used the key, choose which of them still count before the \
                            list is signed: with `countersign signer keep`, or `c` in the `S` view of the review.";
                after.push((Row::Text, text.to_owned()));
            }
            format!("Retire {key} of {}. It signs nothing new.", shown(&name))
        }
        Step::Rotate {
            old,
            new,
            until,
            file,
        } => {
            let (name, _) = before.one_key(old.fingerprint())?;
            after.extend(about_new(new, *until)?);
            // It may be there already, added in a step of its own.
            let is_there = before.is_active(new.fingerprint())
                && before.name(new.fingerprint()) == Some(&*name);
            if !is_there {
                list(&mut edit, &name, "keys")?.push(new.line());
            }
            if until.is_some() {
                set_until(&mut edit, &name, new, *until)?;
            }
            take(&mut edit, &name, "keys", old)?;
            list(&mut edit, &name, "retired")?.push(old.line());
            after.push((Row::Heading, kept("The old key", count(old.fingerprint()))));
            let text = "What the old key signed on a branch that is not merged here yet will not count. Merge \
                        such branches before the list is signed, or audit those files again.";
            after.push((Row::Removed, text.to_owned()));
            if !before.governs(old.fingerprint()) {
                let text = "The old key may not change the list, so somebody without `only` has to sign it.";
                after.push((Row::Heading, text.to_owned()));
            }
            let text = format!(
                "Once the list is signed, the review here sets `git config {KEY}` to {}.",
                visible_line(file)
            );
            after.push((Row::Heading, text));
            format!(
                "Let {} of {} sign in place of {}, which signs nothing new.",
                new.fingerprint(),
                shown(&name),
                old.fingerprint()
            )
        }
        Step::Drop(who) => {
            let keys = match before.people.get(who) {
                Some(signer) => [&signer.keys[..], &signer.retired].concat(),
                None => vec![before.owner(who)?.1],
            };
            let lost: usize = keys.iter().map(|key| count(key.fingerprint())).sum();
            let name = match before.people.get(who) {
                Some(_) => who.clone(),
                None => before.owner(who)?.0,
            };
            for key in &keys {
                let retired = before.is_retired(key.fingerprint());
                let field = if retired { "retired" } else { "keys" };
                take(&mut edit, &name, field, key)?;
            }
            let signer = &before.people[&name];
            let whole = keys.len() == signer.keys.len() + signer.retired.len();
            let has_comment = people(&mut edit)?
                .get(&name)
                .and_then(Item::as_table)
                .is_none_or(|table| {
                    let prefix = table.decor().prefix().and_then(|raw| raw.as_str());
                    prefix.is_some_and(|text| text.contains('#'))
                });
            if whole && !has_comment {
                people(&mut edit)?.remove(&name);
            }
            let text = match lost {
                0 => "Nothing on record was signed with it.".to_owned(),
                1 => "1 record approves nothing any more.".to_owned(),
                many => format!("{many} records approve nothing any more."),
            };
            after.push((Row::Removed, text));
            if whole {
                format!("Take {} off the list.", shown(&name))
            } else {
                let key = keys[0].fingerprint();
                format!("Take {key} of {} off the list.", shown(&name))
            }
        }
    };
    let new = edit.text();
    let list = Signers::parse(&new)?;
    if let Some((_, area)) = list.areas().find(|(_, area)| !config.has_area(area)) {
        let area = visible_line(area);
        bail!("{CONFIG} has no area `{area}`. Put it under `[areas]` first");
    }
    // A key that signed something is there and works. Of others nobody knows.
    let proven = |list: &Signers| ours().any(|record| list.governs(&record.key));
    let is_tried = matches!(step, Step::Rotate { .. });
    if !is_tried && proven(&before) && !proven(&list) {
        let text = "No key that could still change this list ever signed here. Sign something with one of them \
                    first: if none of them works, nobody can change the list again.";
        after.push((Row::Removed, text.to_owned()));
    }
    let edit = Written::new(SIGNERS, text, new);
    Ok(Change::new(edit, about, after))
}

/// What to say about a key that comes to the list, or an error when it cannot.
fn about_new(key: &Key, until: Option<Date>) -> Result<Vec<(Row, String)>> {
    let mut rows = Vec::new();
    if let Some(kind) = key.rule()
        && let Some(text) = kind.admit(today(), until)?
    {
        rows.push((Row::Heading, text));
    }
    if let Some(application) = key.application() {
        let text = "This key has the name `{}` in it, which everybody can read in the list and in \
                    what it signs. It can only be changed by making another key.";
        let text = text.replace("{}", &visible_line(application));
        rows.push((Row::Heading, text));
    }
    Ok(rows)
}

/// What becomes of the records of a key that is retired.
fn kept(who: &str, count: usize) -> String {
    match count {
        0 => format!("{who} signed no record so far."),
        1 => format!("{who} signed 1 record, which counts on once the list is signed."),
        many => format!("{who} signed {many} records, which count on once the list is signed."),
    }
}

/// The file that `git config` has under `name`.
fn configured(repo: &Repo, name: &str) -> Option<PathBuf> {
    let file = repo.line(&["config", "--type=path", "--get", name]).ok();
    file.filter(|file| !file.is_empty()).map(PathBuf::from)
}

/// The file of the key to sign with here.
pub fn key_file(repo: &Repo) -> Result<PathBuf> {
    configured(repo, KEY)
        .with_context(|| format!("no signing key; pass --key or run `git config {KEY} <path>`"))
}

/// The step that puts the key in the file `new` in the place of the one that signs here, which is in the file
/// `old` or the one in `git config`.
///
/// The new key has to sign something first, as it may be the only one that can change the list after this. So
/// somebody may be asked for a passphrase or a touch, and the terminal must be in its normal state.
pub fn rotation(repo: &Repo, old: Option<&Path>, new: &Path, until: Option<Date>) -> Result<Step> {
    let known = match old {
        Some(old) => Key::read(old)?,
        None => Key::read(&key_file(repo)?)?,
    };
    // It would stay there, because it goes on signing.
    if let Some(Ok(set)) = configured(repo, KEY).map(|file| Key::read(&file))
        && set != known
    {
        bail!(
            "`git config {KEY}` has {}, which is not the key of --key. Leave out --key to rotate that one",
            set.fingerprint()
        );
    }
    if Key::read(new)? == known {
        bail!("{} has the key that signs here now", new.display());
    }
    let file = std::path::absolute(new)?;
    let file = file.to_str().context("the key's path is not UTF-8")?;
    Ok(Step::Rotate {
        old: known,
        new: key::try_out(repo, new)?,
        until,
        file: file.to_owned(),
    })
}

/// Write the edit `change` that `plan` made for `step`.
pub fn write(repo: &Repo, step: &Step, change: &Change) -> Result<()> {
    // What was chosen for an earlier retirement of the key says nothing about this one.
    let retired = match step {
        Step::Retire(who) => Some(Signers::parse(change.old())?.one_key(who)?.1),
        Step::Rotate { old, .. } => Some(old.clone()),
        _ => None,
    };
    if let Some(key) = retired {
        kept::choose(repo, key.fingerprint(), None)?;
    }
    if let Step::Rotate { file, .. } = step {
        repo.run(&["config", NEXT, file])?;
    }
    change.write(repo)
}

/// Sign with the next key from now on, when `approved` has it and no longer has the one that signs here in use.
/// Returns the file of the key that signs now, if that is another one.
pub fn switch_key(repo: &Repo, approved: &Signers) -> Result<Option<PathBuf>> {
    let Some(next) = configured(repo, NEXT) else {
        return Ok(None);
    };
    let signs = |file: &Path| Ok(approved.is_active(Key::read(file)?.fingerprint()));
    let now = configured(repo, KEY);
    if now.is_some_and(|now| signs(&now).unwrap_or(false)) {
        return Ok(None);
    }
    let is_ready: Result<bool> = signs(&next);
    if !is_ready.with_context(|| format!("`git config {NEXT}` has the key to sign with next"))? {
        return Ok(None);
    }
    let file = next.to_str().context("the key's path is not UTF-8")?;
    repo.run(&["config", KEY, file])?;
    repo.run(&["config", "--unset", NEXT])?;
    Ok(Some(next))
}

impl Signers {
    fn known(&self, name: &str) -> Result<&Signer> {
        let signer = self.people.get(name);
        signer.with_context(|| format!("{} is not on the list", visible_line(name)))
    }

    /// Whose the key `named` is, by its fingerprint or as the list has it.
    fn owner(&self, named: &str) -> Result<(String, Key)> {
        let found = self.people.iter().find_map(|(name, signer)| {
            let mut keys = signer.keys.iter().chain(&signer.retired);
            let key = keys.find(|key| key.fingerprint() == named || key.line() == named)?;
            Some((name.clone(), key.clone()))
        });
        found.with_context(|| format!("{} is not on the list", visible_line(named)))
    }

    /// The name and the key that `who` stands for, when that is one key in use.
    fn one_key(&self, who: &str) -> Result<(String, Key)> {
        let Some(signer) = self.people.get(who) else {
            let (name, key) = self.owner(who)?;
            if self.is_retired(key.fingerprint()) {
                bail!("{} is retired already", key.fingerprint());
            }
            return Ok((name, key));
        };
        match &signer.keys[..] {
            [key] => Ok((who.to_owned(), key.clone())),
            [] => bail!("{} has no key in use", visible_line(who)),
            keys => bail!(
                "{} has more than one key in use. Name one: {}",
                visible_line(who),
                keys.iter()
                    .map(Key::fingerprint)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// The tables of all people, by name.
fn people(edit: &mut Edit) -> Result<&mut dyn TableLike> {
    let table = edit.doc.get_mut("signer");
    let table = table.and_then(Item::as_table_like_mut);
    table.context("`signer` is not a table")
}

/// The table of `name`.
fn person<'a>(edit: &'a mut Edit, name: &str) -> Result<&'a mut dyn TableLike> {
    let table = people(edit)?.get_mut(name);
    let table = table.and_then(Item::as_table_like_mut);
    table.context("a signer is not a table")
}

/// The array `field` of `name`, made when there is none.
fn list<'a>(edit: &'a mut Edit, name: &str, field: &str) -> Result<&'a mut Array> {
    let empty = || toml_edit::value(Array::new());
    let item = person(edit, name)?.entry(field).or_insert_with(empty);
    item.as_array_mut().context("the keys are not a list")
}

fn take(edit: &mut Edit, name: &str, field: &str, key: &Key) -> Result<()> {
    let array = list(edit, name, field)?;
    let at = array
        .iter()
        .position(|value| value.as_str() == Some(key.line()));
    let at = at.context("the key is not where it was")?;
    if array.to_string().contains('#') {
        bail!(
            "`{field}` of {} has comments, which an edit could lose. Edit {SIGNERS} by hand",
            visible_line(name)
        );
    }
    array.remove(at);
    if let Some(first) = array.get_mut(0).filter(|_| at == 0) {
        first.decor_mut().set_prefix("");
    }
    if array.is_empty() {
        person(edit, name)?.remove(field);
    }
    set_until(edit, name, key, None)
}

fn set_until(edit: &mut Edit, name: &str, key: &Key, last: Option<Date>) -> Result<()> {
    let table = person(edit, name)?;
    let Some(last) = last else {
        let days = table.get_mut("until").and_then(Item::as_table_like_mut);
        let Some(days) = days else { return Ok(()) };
        days.remove(key.line());
        if days.is_empty() {
            table.remove("until");
        }
        return Ok(());
    };
    let empty = || toml_edit::value(InlineTable::new());
    let days = table.entry("until").or_insert_with(empty);
    let days = days.as_table_like_mut().context("`until` is not a table")?;
    let last: toml_edit::Datetime = last.to_string().parse()?;
    days.insert(key.line(), toml_edit::value(last));
    Ok(())
}

fn set_only(edit: &mut Edit, name: &str, only: Option<&[String]>) -> Result<()> {
    if only.is_none() {
        person(edit, name)?.remove("only");
        return Ok(());
    }
    let array = list(edit, name, "only")?;
    array.clear();
    only.iter()
        .copied()
        .flatten()
        .for_each(|area| array.push(area));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: &str = "version = 2\nrepository = '0123456789abcdef0123456789abcdef'\n";

    /// `text` with a whole key for each `KEY:name`.
    fn whole(text: &str) -> String {
        let mut parts = text.split("KEY:");
        let mut whole = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let end = part.find(|c: char| !c.is_ascii_lowercase());
            let (name, rest) = part.split_at(end.unwrap_or(part.len()));
            whole += Key::fake(name).line();
            whole += rest;
        }
        whole
    }

    fn print(name: &str) -> String {
        Key::fake(name).fingerprint().to_owned()
    }

    fn refused(text: &str) -> String {
        format!("{:#}", Signers::parse(&whole(text)).unwrap_err())
    }

    #[test]
    fn a_list_says_who_may_sign_for_what() {
        let text = "[signer.ann]\nkeys = ['KEY:a']\nretired = ['KEY:old']\n\
                    [signer.ben]\nkeys = ['KEY:b']\nonly = ['net']\n[signer.cat]\nretired = ['KEY:c']\n";
        let list = Signers::parse(&whole(&format!("{START}{text}"))).unwrap();
        assert!(list.governs(&print("a")) && !list.governs(&print("old")));
        assert!(list.is_active(&print("b")) && !list.governs(&print("b")));
        assert_eq!(list.name(&print("old")), Some("ann"));
        assert!(list.reaches(&print("b"), "x", Some("net")));
        assert!(
            !list.reaches(&print("b"), "x", None) && !list.reaches(&print("b"), "x", Some("a"))
        );
        assert!(!list.reaches(&print("b"), CONFIG, Some("net")));
        assert!(!list.reaches(&print("none"), "x", Some("net")));
        assert_eq!(list.who("x", Some("net")), ["ann", "ben"]);
        assert_eq!(list.who(SIGNERS, None), ["ann"]);
    }

    fn changed(text: &str, step: Step) -> Result<String> {
        let config = Config::parse("version = 1\n[areas]\nnet = ['a/']\nweb = ['b/']\n")?;
        let found = change(&whole(text), &config, &[], &step)?;
        assert!(!found.is_empty());
        let names = ["a", "b", "c", "n"].iter();
        Ok(names.fold(found.new_text().to_owned(), |text, name| {
            text.replace(Key::fake(name).line(), &format!("KEY:{name}"))
        }))
    }

    #[test]
    fn each_step_edits_only_what_it_is_about() {
        let text = "\
version = 2
repository = '0123456789abcdef0123456789abcdef'

# Everybody.
[signer.ann]
keys = ['KEY:a']

# Knows the network.
[signer.ben]
keys = ['KEY:b', 'KEY:c']
only = ['net'] # for now
";
        let ben = |key: &str| Step::Retire(whole(key));
        let names = |only: &[&str]| Some(only.iter().map(|name| (*name).to_owned()).collect());
        let add = |name: &str, only| Step::Add {
            name: name.to_owned(),
            key: Key::fake("n"),
            only,
            until: None,
        };
        let limit = |name: &str, only| Step::Limit {
            name: name.to_owned(),
            only,
        };
        let edited = changed(text, ben("KEY:b")).unwrap();
        let expected = text.replace("['KEY:b', 'KEY:c']", "['KEY:c']");
        assert_eq!(edited, expected + "retired = [\"KEY:b\"]\n");

        let edited = changed(text, add("cat", names(&["web", "net"]))).unwrap();
        let cat = "\n[signer.cat]\nonly = [\"web\", \"net\"]\nkeys = [\"KEY:n\"]\n";
        assert_eq!(edited, format!("{text}{cat}"));
        assert_eq!(
            changed(&edited, Step::Drop("cat".to_owned())).unwrap(),
            text
        );
        let edited = changed(text, add("ann", None)).unwrap();
        assert_eq!(edited, text.replace("'KEY:a'", "'KEY:a', \"KEY:n\""));

        let edited = changed(text, limit("ben", names(&["web"]))).unwrap();
        assert_eq!(edited, text.replace("['net']", "[\"web\"]"));
        assert!(!changed(text, limit("ben", None)).unwrap().contains("only"));
        // A comment above somebody is not lost with them.
        let edited = changed(text, Step::Drop("ben".to_owned())).unwrap();
        assert!(edited.contains("# Knows the network."), "{edited}");

        let until = |who: &str, last: Option<&str>| Step::Until {
            who: whole(who),
            last: last.map(|last| last.parse().unwrap()),
        };
        let edited = changed(text, until("ann", Some("2027-03-31"))).unwrap();
        let day = "keys = ['KEY:a']\nuntil = { \"KEY:a\" = 2027-03-31 }\n";
        assert_eq!(edited, text.replace("keys = ['KEY:a']\n", day));
        assert_eq!(changed(&edited, until("ann", None)).unwrap(), text);
        // A day goes with its key.
        let edited = changed(text, until("KEY:b", Some("2027-03-31"))).unwrap();
        let edited = changed(&edited, ben("KEY:b")).unwrap();
        assert!(!edited.contains("until"), "{edited}");

        for (step, why) in [
            (ben("ben"), "more than one key"),
            (ben("ann"), "nobody could change it"),
            (ben("KEY:x"), "not on the list"),
            (Step::Drop("ann".to_owned()), "nobody could change it"),
            (limit("ann", names(&["net"])), "nobody could change it"),
            (limit("ben", names(&["sea"])), "no area `sea`"),
            (limit("dan", None), "not on the list"),
            (add("ben", names(&["web"])), "on the list already"),
        ] {
            let said = format!("{:#}", changed(text, step.clone()).unwrap_err());
            assert!(said.contains(why), "{step:?}: {said}");
        }
    }

    #[test]
    fn a_key_signs_through_its_last_day() {
        let text = format!(
            "{START}[signer.ann]\nkeys = ['KEY:a', 'KEY:b']\nuntil = {{ 'KEY:a' = 2027-03-31 }}\n"
        );
        let list = Signers::parse(&whole(&text)).unwrap();
        let on = |day: &str| {
            let day = day.parse().unwrap();
            let said = list.endings(day);
            assert!(
                said.iter()
                    .all(|(over, _)| *over == list.is_over(&print("a"), day))
            );
            assert!(!list.is_over(&print("b"), day));
            said.first().map(|(over, _)| *over)
        };
        assert_eq!(on("2027-03-16"), None);
        assert_eq!(on("2027-03-17"), Some(false));
        assert_eq!(on("2027-03-31"), Some(false));
        assert_eq!(on("2027-04-01"), Some(true));
    }

    #[test]
    fn a_key_ends_with_its_kind() {
        let small =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
        let list = |until: &str| {
            let text = format!("{START}[signer.ann]\nkeys = ['KEY:a', '{small}']\n{until}");
            Signers::parse(&whole(&text)).unwrap()
        };
        let on = |list: &Signers, day: &str| list.endings(day.parse().unwrap());
        let key = Key::parse(small).unwrap();
        let key = key.fingerprint();

        let plain = list("");
        assert_eq!(on(&plain, "2026-12-29"), []);
        let said = on(&plain, "2026-12-30");
        assert!(!said[0].0 && said.len() == 1, "{said:?}");
        assert!(
            said[0]
                .1
                .contains("signs until 2027-12-31, because `ssh-ed25519` is deprecated")
        );
        assert_eq!(on(&plain, "2027-12-31").len(), 1);
        let said = on(&plain, "2028-01-01");
        assert!(said[0].0 && said.len() == 1, "{said:?}");
        assert!(
            said[0]
                .1
                .ends_with("Retire it. Use another kind, like `ecdsa-sha2-nistp384`")
        );
        assert!(plain.is_over(key, "2028-01-01".parse().unwrap()));
        assert_eq!(
            on(&plain, "2033-01-01")
                .iter()
                .filter(|(over, _)| *over)
                .count(),
            2
        );

        // Its own last day can only be earlier.
        let early = list(&format!("until = {{ '{small}' = 2027-03-31 }}\n"));
        assert_eq!(early.until(key), Some("2027-03-31".parse().unwrap()));
        let said = on(&early, "2027-01-01");
        assert!(
            said[0].1.contains("signs until 2027-03-31, because"),
            "{said:?}"
        );
        let late = list(&format!("until = {{ '{small}' = 2999-03-31 }}\n"));
        assert_eq!(late.until(key), Some("2027-12-31".parse().unwrap()));
    }

    #[test]
    fn a_list_that_makes_no_sense_is_refused() {
        for (text, why) in [
            ("", "nobody could change it"),
            (
                "[signer.a]\nkeys = ['KEY:a']\nonly = ['x']\n",
                "nobody could change it",
            ),
            (
                "[signer.a]\nretired = ['KEY:a']\n",
                "nobody could change it",
            ),
            (
                "[signer.a]\nkeys = ['ssh-ed25519 AAAA']\n",
                "not a whole public key",
            ),
            (
                "[signer.a]\nkeys = ['KEY:a ann@laptop']\n",
                "leave out what follows the key",
            ),
            (
                "[signer.a]\nkeys = ['SHA256:abc']\n",
                "is a fingerprint. Put the whole public key there",
            ),
            (
                "[signer.a]\nkeys = ['ssh-mldsa44-ed25519 AAAA']\n",
                "does not accept keys of the kind `ssh-mldsa44-ed25519`",
            ),
            (
                "[signer.a]\nkeys = ['KEY:a']\n[signer.b]\nretired = ['KEY:a']\n",
                "twice",
            ),
            ("[signer.a]\nkeys = ['KEY:a']\nonly = []\n", "names no area"),
            ("[signer.a]\nkey = ['KEY:a']\n", "unknown field"),
            ("[a]\n", "unknown field"),
            (
                "[signer.a]\nkeys = ['KEY:a']\nuntil = { 'KEY:b' = 2027-03-31 }\n",
                "not in `keys`",
            ),
            (
                "[signer.a]\nkeys = ['KEY:a']\nuntil = { 'KEY:a' = 2027-03-31T10:00:00Z }\n",
                "expected a day",
            ),
        ] {
            let said = refused(&format!("{START}{text}"));
            assert!(said.contains(why), "{text}: {said}");
        }
        for (text, why) in [
            ("[a]\nkeys = ['KEY:a']\n", "it has no `version = 2`"),
            ("version = 3\n", "too old to read it"),
            ("KEY:abc  octocat\n", "TOML parse error"),
            ("version = 2\n", "missing field `repository`"),
            (
                "version = 2\nrepository = 'ABC'\n",
                "not an ID of 32 digits",
            ),
        ] {
            let said = refused(text);
            assert!(said.contains(why), "{text}: {said}");
        }
    }
}
