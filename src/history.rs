//! Who audited what, and when, from every commit that changed `.countersign/`.
//!
//! It also finds what happened to the records themselves. It never says that a file is audited: that comes
//! from the records alone, in `audit`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;

use anyhow::{Context, Result, bail};

use crate::audit::{File, Followed, approved_lists, day, follow, name, signed_list};
use crate::config::{CONFIG, Config, RECORDS, SIGNERS};
use crate::git::{Repo, sha256};
use crate::parallel;
use crate::preview::{visible, visible_line, visible_path};
use crate::record::{self, Kind, Pin, Record};
use crate::signers::Roll;

const FOLDER: &str = ".countersign";

pub struct History {
    /// Parents come before their children. The last one is the checkout, when it differs from `HEAD`.
    commits: Vec<Commit>,
    /// Why nobody can tell who may sign now, if so.
    pub unclear: Option<String>,
}

struct Commit {
    /// `None` for the checkout.
    id: Option<String>,
    /// The day, in UTC like that of a record.
    on: String,
    subject: String,
    parents: Vec<usize>,
    events: Vec<Event>,
}

/// One thing that a commit did in `.countersign/`.
struct Event {
    what: What,
    /// The record it is about. Empty for the other files.
    id: String,
    /// What the record says, when its signature is valid.
    signed: Option<Signed>,
    /// Whether it has been put right, when it is something to put right.
    repair: Option<Repair>,
}

enum What {
    Signed,
    /// A record that was gone or altered is back.
    Restored,
    /// Signed by a key that was not on the list.
    Refused,
    /// This says why it cannot be read or believed.
    Broken(String),
    Deleted,
    Altered,
    /// Another control file changed.
    Changed(&'static str),
    Removed(&'static str),
}

struct Signed {
    kind: Kind,
    by: String,
    on: String,
    reason: Option<String>,
    /// Each path, with what was there.
    about: Vec<(String, Option<Pin>)>,
}

impl Signed {
    /// What was done, when and by whom, in words for the screen.
    fn says(&self) -> String {
        format!("{} {} by {}", self.kind, self.on, visible_line(&self.by))
    }
}

/// A version of a file that a record in the history names.
pub struct Named<'a> {
    pub id: &'a str,
    /// What it is, in words for the screen.
    pub label: String,
    /// What was there, or `None` when it was gone.
    pub pin: Option<&'a Pin>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Repair {
    /// Nobody has put it right.
    Open,
    Restored,
    /// Everything it names was audited again.
    Audited,
    /// Its key is on the list of signers now.
    MaySign,
    Gone,
    /// What is gone could not approve anything, nor take that back.
    NeverCounted,
}

/// A name and what the two files with that name hold, all by index.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version {
    name: usize,
    record: usize,
    signature: Option<usize>,
}

/// What a commit has in `.countersign/`.
#[derive(Default, PartialEq, Eq)]
struct Tree {
    config: Option<usize>,
    signers: Option<usize>,
    /// By name.
    records: BTreeMap<usize, Version>,
}

impl Tree {
    fn has(&self, version: Version) -> bool {
        self.records.get(&version.name) == Some(&version)
    }
}

/// Numbers for texts, the same one for the same text.
#[derive(Default)]
struct Numbers {
    all: Vec<String>,
    known: HashMap<String, usize>,
}

impl Numbers {
    fn of(&mut self, text: &str) -> usize {
        if let Some(number) = self.known.get(text) {
            return *number;
        }
        self.all.push(text.to_owned());
        self.known.insert(text.to_owned(), self.all.len() - 1);
        self.all.len() - 1
    }
}

/// Put the file at `path`, below `.countersign/`, where it belongs in `tree`.
fn place(
    tree: &mut Tree,
    parts: &mut BTreeMap<usize, (Option<usize>, Option<usize>)>,
    names: &mut Numbers,
    path: &str,
    content: usize,
) {
    match path {
        "config.toml" => tree.config = Some(content),
        "signers.toml" => tree.signers = Some(content),
        _ => {
            let Some(file) = path.strip_prefix("records/") else {
                return;
            };
            if file.contains('/') {
                return;
            }
            if let Some(name) = file.strip_suffix(".toml") {
                parts.entry(names.of(name)).or_default().0 = Some(content);
            } else if let Some(name) = file.strip_suffix(".toml.sig") {
                parts.entry(names.of(name)).or_default().1 = Some(content);
            }
        }
    }
}

/// A signature without a record is nothing.
fn records(parts: BTreeMap<usize, (Option<usize>, Option<usize>)>) -> BTreeMap<usize, Version> {
    let versions = parts.into_iter().filter_map(|(name, (record, signature))| {
        let version = Version {
            name,
            record: record?,
            signature,
        };
        Some((name, version))
    });
    versions.collect()
}

/// Who might sign, by the records in one tree.
enum Standing {
    /// Nobody had signed a list yet.
    Nothing,
    Unclear,
    /// The record that approved each list, and the list. The last one counts.
    Lists(Vec<(String, Roll)>),
}

impl Standing {
    fn last(&self) -> Option<&Roll> {
        match self {
            Self::Lists(lists) => lists.last().map(|(_, list)| list),
            _ => None,
        }
    }
}

/// Everything there is to judge the events by.
struct Judge {
    parents: Vec<Vec<usize>>,
    trees: Vec<Tree>,
    /// The tree of each commit.
    tree_of: Vec<usize>,
    names: Numbers,
    records: BTreeMap<Version, std::result::Result<Record, String>>,
    /// The commits that have a version none of their parents has.
    introduced: BTreeMap<Version, Vec<usize>>,
    /// By tree.
    standings: Vec<Standing>,
    first: Roll,
    now: Roll,
    /// The config in the checkout, for who may sign for what.
    config: Config,
}

impl History {
    /// Read the history of `HEAD`, and what the checkout has on top of it.
    pub fn load(repo: &Repo) -> Result<Self> {
        ensure_whole(repo)?;
        let mut commits = read_commits(repo)?;
        let ids: Vec<&str> = commits.iter().filter_map(|c| c.id.as_deref()).collect();
        let folders = repo.folders(&ids, FOLDER)?;

        let mut distinct: Vec<Option<String>> = folders.clone();
        distinct.sort();
        distinct.dedup();
        let listed = parallel::map(
            &distinct,
            || (),
            |(), folder| match folder {
                Some(id) => repo.run_as_committed(&["ls-tree", "-r", "-z", "--full-tree", id]),
                None => Ok(Vec::new()),
            },
        )?;
        let (mut names, mut contents) = (Numbers::default(), Numbers::default());
        let mut trees = Vec::new();
        for listed in listed {
            trees.push(read_tree(&listed, &mut names, &mut contents)?);
        }
        let mut tree_of = Vec::new();
        for folder in &folders {
            let at = distinct.binary_search(folder);
            tree_of.push(at.ok().context("a folder without its tree")?);
        }

        // By index in `contents`, whose texts are the blob IDs.
        let mut blobs = repo.committed(contents.all.iter().cloned().collect())?;
        let ids = contents.all.iter();
        let mut contents: Vec<Vec<u8>> = ids.filter_map(|id| blobs.remove(id)).collect();

        let checkout = read_checkout(repo, &mut names, &mut contents)?;
        let head = commits.len() - 1;
        if checkout != trees[tree_of[head]] {
            commits.push(Commit {
                id: None,
                on: String::new(),
                subject: "the checkout, not committed".to_owned(),
                parents: vec![head],
                events: Vec::new(),
            });
            tree_of.push(trees.len());
            trees.push(checkout);
        }

        let records = read_records(&trees, &names, &contents)?;
        let last = &trees[tree_of[commits.len() - 1]];
        let mut valid: Vec<Record> = last
            .records
            .values()
            .filter_map(|version| records[version].as_ref().ok().cloned())
            .collect();
        valid.sort_by_cached_key(record::order);
        let (unclear, lists) = match approved_lists(repo, &valid) {
            Ok(lists) => (None, lists.unwrap_or_default()),
            Err(err) => (Some(format!("{err:#}")), Default::default()),
        };
        let standings = standings(repo, &trees, &records);
        let mut judge = Judge {
            parents: commits.iter().map(|c| c.parents.clone()).collect(),
            trees,
            tree_of,
            names,
            records,
            introduced: BTreeMap::new(),
            standings,
            first: lists.0,
            now: lists.1,
            // With one that cannot be read, nobody with a limit reaches anything.
            config: crate::audit::read(repo, CONFIG)
                .and_then(|text| Config::parse(&text))
                .unwrap_or_default(),
        };
        judge.introduced = judge.introductions();
        for (index, commit) in commits.iter_mut().enumerate() {
            commit.events = judge.events(index);
        }
        Ok(Self { commits, unclear })
    }

    fn repairs(&self) -> impl Iterator<Item = (&Event, Repair)> {
        let events = self.commits.iter().flat_map(|commit| &commit.events);
        let events = events.filter_map(|event| Some((event, event.repair?)));
        events.filter(|(_, repair)| *repair != Repair::NeverCounted)
    }

    /// How many things nobody has put right.
    pub fn open(&self) -> usize {
        let open = |(_, repair): &(&Event, Repair)| *repair == Repair::Open;
        self.repairs().filter(open).count()
    }

    /// Whether auditing `file` again as it is helps to put right what is not.
    pub fn wants_again(&self, file: &File) -> bool {
        let entry = &file.entry;
        let now = (!file.gone).then(|| Pin {
            path: entry.path.clone(),
            mode: entry.mode.clone(),
            blob: entry.blob.clone(),
            sha256: entry.sha256.clone(),
            base: None,
        });
        self.repairs()
            .filter(|(_, repair)| *repair == Repair::Open)
            .filter_map(|(event, _)| Some((event.is_loss(), event.signed.as_ref()?)))
            .any(|(loss, signed)| {
                let mut about = signed.about.iter();
                about.any(|(path, was)| {
                    *path == entry.path && makes_up(loss, signed.kind, was.as_ref(), now.as_ref())
                })
            })
    }

    /// What records whose ID starts with `id` said about `path`, also when they are gone or altered now,
    /// each with the ID. With a `commit`, or the start of one, only what that commit brought.
    pub fn versions(&self, path: &str, id: &str, commit: Option<&str>) -> Vec<Named<'_>> {
        let mut found: Vec<Named> = Vec::new();
        for at in &self.commits {
            let here = |start| at.id.as_ref().is_some_and(|id| id.starts_with(start));
            if !commit.is_none_or(here) {
                continue;
            }
            let events = at.events.iter().filter(|event| event.id.starts_with(id));
            for event in events.filter(|event| commit.is_none() || !event.is_loss()) {
                let Some(signed) = &event.signed else {
                    continue;
                };
                for (_, pin) in signed.about.iter().filter(|(named, _)| named == path) {
                    if !found
                        .iter()
                        .any(|had| had.id == event.id && had.pin == pin.as_ref())
                    {
                        let shown = visible_path(&event.id);
                        found.push(Named {
                            id: &event.id,
                            label: format!("{}, record {shown}, from the history", signed.says()),
                            pin: pin.as_ref(),
                        });
                    }
                }
            }
        }
        found
    }

    /// Whether the history can be believed, in a sentence.
    pub fn verdict(&self) -> String {
        let all = self.repairs().count();
        match (&self.unclear, self.open(), all) {
            (Some(why), ..) => format!("cannot tell who may sign: {why}"),
            (None, 0, 0) => "the history is whole.".to_owned(),
            (None, 0, 1) => "1 problem in the history, and it is repaired.".to_owned(),
            (None, 0, all) => format!("{all} problems in the history, all repaired."),
            (None, open, all) => format!(
                "{open} of {all} problems in the history not repaired. Restore the record, or audit \
                 what it names again."
            ),
        }
    }
}

/// Whether an audit that found `now` at a path makes up for what a record of `kind` said, which is that
/// `was` was there. That record was lost, or its key was not on the list.
fn makes_up(loss: bool, kind: Kind, was: Option<&Pin>, now: Option<&Pin>) -> bool {
    match was {
        // What was withdrawn passes again without the withdrawal, whatever else is audited.
        Some(was) if loss && kind == Kind::Withdraw => now.is_some_and(|now| {
            now.is_whole()
                && now.mode == was.mode
                && now.blob == was.blob
                && now.sha256 == was.sha256
        }),
        // So does all that was there before a removal.
        None if loss => now.is_none(),
        _ => now.is_none_or(Pin::is_whole),
    }
}

/// An error when git would show less than all of the history, or another one.
fn ensure_whole(repo: &Repo) -> Result<()> {
    if repo.line(&["rev-parse", "--is-shallow-repository"])? != "false" {
        bail!("this clone is shallow, so its history is not all here; run `git fetch --unshallow`");
    }
    let grafts = repo.line(&["rev-parse", "--git-path", "info/grafts"])?;
    if repo.root.join(&grafts).exists() {
        bail!(
            "{} changes what git says about the history",
            visible_line(&grafts)
        );
    }
    // Asking for a folder does not tell one that is missing from a tree git cannot read. This does.
    let args = [
        "rev-list",
        "--count",
        "--full-history",
        "HEAD",
        "--",
        FOLDER,
    ];
    repo.run_as_committed(&args)?;
    Ok(())
}

/// Every commit in the history of `HEAD`, parents first.
fn read_commits(repo: &Repo) -> Result<Vec<Commit>> {
    let out = repo.run_as_committed(&[
        "log",
        "-z",
        "--topo-order",
        "--reverse",
        "--no-show-signature",
        "--no-color",
        "--format=tformat:%H%x00%P%x00%ct%x00%s",
        "HEAD",
        "--",
    ])?;
    let out = String::from_utf8_lossy(&out);
    let fields: Vec<&str> = out.split_terminator('\0').collect();
    let mut commits: Vec<Commit> = Vec::new();
    let mut known = HashMap::new();
    for fields in fields.chunks(4) {
        let [id, parents, on, subject] = fields[..] else {
            bail!("unexpected git log output");
        };
        let parents = parents.split_ascii_whitespace().map(|id| {
            let found = known.get(id).copied();
            found.with_context(|| format!("commit {} is not in this clone", visible_line(id)))
        });
        let parents = parents.collect::<Result<_>>()?;
        known.insert(id, commits.len());
        commits.push(Commit {
            id: Some(id.to_owned()),
            on: jiff::Timestamp::from_second(on.parse()?)?
                .strftime("%Y-%m-%d")
                .to_string(),
            subject: subject.to_owned(),
            parents,
            events: Vec::new(),
        });
    }
    if commits.is_empty() {
        bail!("there are no commits yet");
    }
    Ok(commits)
}

/// What `git ls-tree` said about one `.countersign/`.
fn read_tree(listed: &[u8], names: &mut Numbers, contents: &mut Numbers) -> Result<Tree> {
    let (mut tree, mut parts) = (Tree::default(), BTreeMap::new());
    for line in listed.split(|byte| *byte == 0).filter(|l| !l.is_empty()) {
        let tab = line.iter().position(|byte| *byte == b'\t');
        let (about, path) = line.split_at(tab.context("unexpected ls-tree output")?);
        let about = std::str::from_utf8(about)?;
        let blob = about.rsplit(' ').next().unwrap_or_default();
        // A name that is not UTF-8 is spelled out, so two of them stay two.
        let path = match std::str::from_utf8(&path[1..]) {
            Ok(path) => path.to_owned(),
            Err(_) => visible_bytes(&path[1..]),
        };
        // Only what counts here has to be in the clone.
        if path == "config.toml" || path == "signers.toml" || path.starts_with("records/") {
            place(&mut tree, &mut parts, names, &path, contents.of(blob));
        }
    }
    tree.records = records(parts);
    Ok(tree)
}

fn visible_bytes(bytes: &[u8]) -> String {
    let mut shown = visible([bytes, b"\n"].concat());
    shown.pop();
    shown
}

/// What the working tree has in `.countersign/`. What no commit has is added to `contents`.
fn read_checkout(repo: &Repo, names: &mut Numbers, contents: &mut Vec<Vec<u8>>) -> Result<Tree> {
    let mut paths = vec![CONFIG.to_owned(), SIGNERS.to_owned()];
    let folder = repo.root.join(RECORDS);
    if folder.is_dir() {
        for file in fs::read_dir(&folder)? {
            let name = file?.file_name();
            let shown = || visible_bytes(name.as_encoded_bytes());
            let name = name
                .to_str()
                .with_context(|| format!("the name of {} in {RECORDS} is not UTF-8", shown()))?;
            paths.push(format!("{RECORDS}/{name}"));
        }
    }
    let known = contents.iter().enumerate();
    let mut known: HashMap<String, usize> = known.map(|(at, text)| (sha256(text), at)).collect();
    let (mut tree, mut parts) = (Tree::default(), BTreeMap::new());
    for path in paths {
        let Some(bytes) = repo.on_disk(&path)? else {
            continue;
        };
        let at = *known.entry(sha256(&bytes)).or_insert_with(|| {
            contents.push(bytes);
            contents.len() - 1
        });
        let path = path.strip_prefix(".countersign/").unwrap_or(&path);
        place(&mut tree, &mut parts, names, path, at);
    }
    tree.records = records(parts);
    Ok(tree)
}

/// Check the signature of every version that any of `trees` has.
fn read_records(
    trees: &[Tree],
    names: &Numbers,
    contents: &[Vec<u8>],
) -> Result<BTreeMap<Version, std::result::Result<Record, String>>> {
    let versions: BTreeSet<Version> = trees
        .iter()
        .flat_map(|t| t.records.values().copied())
        .collect();
    let versions: Vec<Version> = versions.into_iter().collect();
    // ssh-keygen reads a signature only from a file.
    let folder = tempfile::tempdir().context("could not make a temporary folder")?;
    let file = |signature: Option<usize>| match signature {
        Some(at) => folder.path().join(at.to_string()),
        None => folder.path().join("none"),
    };
    let signatures: BTreeSet<usize> = versions.iter().filter_map(|v| v.signature).collect();
    for at in signatures {
        fs::write(file(Some(at)), &contents[at])?;
    }
    let judged = parallel::map(
        &versions,
        || (),
        |(), version| {
            let id = &names.all[version.name];
            record::judge(id, &contents[version.record], &file(version.signature))
        },
    )?;
    Ok(versions.into_iter().zip(judged).collect())
}

/// Who might sign by the records of each tree.
fn standings(
    repo: &Repo,
    trees: &[Tree],
    records: &BTreeMap<Version, std::result::Result<Record, String>>,
) -> Vec<Standing> {
    let about_signers: Vec<(Version, &Record)> = records
        .iter()
        .filter_map(|(version, record)| Some((*version, record.as_ref().ok()?)))
        .filter(|(_, record)| {
            let mut files = record.body.files.iter();
            record.body.kind == Kind::Audit && files.any(|pin| pin.path == SIGNERS)
        })
        .collect();
    // Few commits change the signers, so most trees have the same records about them.
    let mut same: BTreeMap<Vec<Version>, usize> = BTreeMap::new();
    let mut standings: Vec<Standing> = Vec::new();
    for tree in trees {
        let mut here = about_signers.clone();
        here.retain(|(version, _)| tree.has(*version));
        let versions: Vec<Version> = here.iter().map(|(version, _)| *version).collect();
        if let Some(at) = same.get(&versions) {
            let again = match &standings[*at] {
                Standing::Nothing => Standing::Nothing,
                Standing::Unclear => Standing::Unclear,
                Standing::Lists(lists) => Standing::Lists(lists.clone()),
            };
            standings.push(again);
            continue;
        }
        let mut here: Vec<&Record> = here.into_iter().map(|(_, record)| record).collect();
        here.sort_by_cached_key(|record| record::order(record));
        // A list that is not in the clone cannot vouch for anyone.
        let standing = match follow(&here, |pin| signed_list(repo, pin)) {
            Ok(Followed::Nothing) => Standing::Nothing,
            Ok(Followed::Changes(steps)) => {
                let lists = steps.into_iter();
                Standing::Lists(lists.map(|s| (s.record.id.clone(), s.roll)).collect())
            }
            Ok(Followed::Unclear(_)) | Err(_) => Standing::Unclear,
        };
        same.insert(versions, standings.len());
        standings.push(standing);
    }
    standings
}

impl Judge {
    fn tree(&self, commit: usize) -> &Tree {
        &self.trees[self.tree_of[commit]]
    }

    fn standing(&self, commit: usize) -> &Standing {
        &self.standings[self.tree_of[commit]]
    }

    fn record(&self, version: Version) -> Option<&Record> {
        self.records[&version].as_ref().ok()
    }

    /// Whether `commit` is `old`, or has it in its history.
    fn has_in_history(&self, commit: usize, old: usize) -> bool {
        let (mut open, mut seen) = (vec![commit], BTreeSet::new());
        while let Some(at) = open.pop() {
            if at == old {
                return true;
            }
            // Parents come first, so nothing before `old` leads to it.
            let parents = self.parents[at].iter().copied();
            open.extend(parents.filter(|parent| *parent >= old && seen.insert(*parent)));
        }
        false
    }

    /// Whether `commit` or a commit before it had `version`.
    fn ever_had(&self, commit: usize, version: Version) -> bool {
        let mut commits = self.introduced[&version].iter();
        commits.any(|first| self.has_in_history(commit, *first))
    }

    fn introductions(&self) -> BTreeMap<Version, Vec<usize>> {
        let mut introduced: BTreeMap<Version, Vec<usize>> = BTreeMap::new();
        for commit in 0..self.parents.len() {
            let parents = &self.parents[commit];
            if parents
                .iter()
                .any(|p| self.tree_of[*p] == self.tree_of[commit])
            {
                continue;
            }
            for version in self.tree(commit).records.values() {
                if !parents.iter().any(|p| self.tree(*p).has(*version)) {
                    introduced.entry(*version).or_default().push(commit);
                }
            }
        }
        introduced
    }

    /// The lists by which `commit` might add a record: those of its parents, and those it brought.
    fn lists(&self, commit: usize) -> Vec<&Roll> {
        let parents = || self.parents[commit].iter().map(|p| self.standing(*p));
        let mut lists: Vec<&Roll> = parents().filter_map(Standing::last).collect();
        match self.standing(commit) {
            Standing::Nothing => lists.extend([&self.first, &self.now]),
            Standing::Unclear => {}
            Standing::Lists(here) => {
                let known: BTreeSet<&String> = parents()
                    .filter_map(|standing| match standing {
                        Standing::Lists(lists) => Some(lists.iter().map(|(id, _)| id)),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                let brought = here.iter().filter(|(id, _)| !known.contains(id));
                lists.extend(brought.map(|(_, list)| list));
                lists.extend(here.last().map(|(_, list)| list));
            }
        }
        lists
    }

    fn might_sign(&self, commit: usize, record: &Record) -> bool {
        let lists = self.lists(commit);
        lists.iter().any(|list| list.counts(record))
    }

    /// Whether losing `record` loses something that counted. A withdrawal does, whoever signed it.
    fn counted(&self, version: Version, record: &Record) -> bool {
        let mut commits = self.introduced[&version].iter();
        record.body.kind == Kind::Withdraw
            || self.now.counts(record)
            || commits.any(|commit| self.might_sign(*commit, record))
    }

    /// The commits after which `version` is missing, although a parent has it.
    ///
    /// A merge only counts when it did that itself: when no side had lost the version before.
    fn lost(&self, commit: usize) -> BTreeSet<Version> {
        let (tree, parents) = (self.tree(commit), &self.parents[commit]);
        let mut lost = BTreeSet::new();
        for parent in parents {
            if self.tree_of[*parent] == self.tree_of[commit] {
                continue;
            }
            let gone = self.tree(*parent).records.values();
            lost.extend(gone.filter(|version| !tree.has(**version)));
        }
        lost.retain(|version| {
            let mut others = parents.iter().filter(|p| !self.tree(**p).has(*version));
            !others.any(|parent| self.ever_had(*parent, *version))
        });
        lost
    }

    fn events(&self, commit: usize) -> Vec<Event> {
        let (tree, parents) = (self.tree(commit), &self.parents[commit]);
        let mut events = Vec::new();
        type Part = fn(&Tree) -> Option<usize>;
        let files: [(&'static str, Part); 2] =
            [(CONFIG, |tree| tree.config), (SIGNERS, |tree| tree.signers)];
        for (path, of) in files {
            let here = of(tree);
            let same = parents.iter().any(|parent| of(self.tree(*parent)) == here);
            if !same && (here.is_some() || !parents.is_empty()) {
                let what = if here.is_some() {
                    What::Changed(path)
                } else {
                    What::Removed(path)
                };
                events.push(Event {
                    what,
                    id: String::new(),
                    signed: None,
                    repair: None,
                });
            }
        }
        // What is wrong comes first.
        for version in self.lost(commit) {
            events.push(self.loss(commit, version));
        }
        let new = tree.records.values().copied();
        let new = new.filter(|version| {
            let introduced = self.introduced.get(version);
            introduced.is_some_and(|commits| commits.contains(&commit))
        });
        let new: Vec<Event> = new.map(|version| self.arrival(commit, version)).collect();
        let (wrong, right): (Vec<Event>, Vec<Event>) =
            new.into_iter().partition(|event| event.repair.is_some());
        events.extend(wrong);
        events.extend(right);
        events
    }

    /// A record that was there and is not, or not as it was.
    fn loss(&self, commit: usize, version: Version) -> Event {
        let altered = self.tree(commit).records.contains_key(&version.name);
        let repair = match self.record(version) {
            _ if self.is_there(version) => Repair::Restored,
            Some(record) if self.counted(version, record) => {
                if self.is_audited_again(commit, version, record, true) {
                    Repair::Audited
                } else {
                    Repair::Open
                }
            }
            _ => Repair::NeverCounted,
        };
        Event {
            what: if altered {
                What::Altered
            } else {
                What::Deleted
            },
            id: self.names.all[version.name].clone(),
            signed: self.signed(commit, version),
            repair: Some(repair),
        }
    }

    /// A record that no parent of `commit` has like this.
    fn arrival(&self, commit: usize, version: Version) -> Event {
        let there = self.is_there(version);
        let (what, repair) = match &self.records[&version] {
            Err(why) => (
                What::Broken(why.clone()),
                Some(if there { Repair::Open } else { Repair::Gone }),
            ),
            Ok(record) if !self.might_sign(commit, record) => {
                let repair = if self.now.counts(record) {
                    Repair::MaySign
                } else if !there {
                    Repair::Gone
                } else if self.is_audited_again(commit, version, record, false) {
                    Repair::Audited
                } else {
                    Repair::Open
                };
                (What::Refused, Some(repair))
            }
            Ok(_) => {
                let mut parents = self.parents[commit].iter();
                let back = parents.any(|parent| self.ever_had(*parent, version));
                (if back { What::Restored } else { What::Signed }, None)
            }
        };
        Event {
            what,
            id: self.names.all[version.name].clone(),
            signed: self.signed(commit, version),
            repair,
        }
    }

    fn signed(&self, commit: usize, version: Version) -> Option<Signed> {
        let record = self.record(version)?;
        let body = &record.body;
        let mut lists = self.lists(commit);
        lists.push(&self.now);
        let list = lists
            .into_iter()
            .find(|list| list.signers.name(&record.key).is_some());
        Some(Signed {
            kind: body.kind,
            by: name(&list.unwrap_or(&self.now).signers, &record.key),
            on: day(record),
            reason: body.reason.clone(),
            about: about(record)
                .map(|(path, pin)| (path.to_owned(), pin.cloned()))
                .collect(),
        })
    }

    /// Whether the checkout has `version`.
    fn is_there(&self, version: Version) -> bool {
        self.tree(self.parents.len() - 1).has(version)
    }

    /// Whether everything that `lost` names was audited again since `commit` took it in or, when this is
    /// a `loss`, lost it.
    ///
    /// Only by someone who might sign both before that and now: whoever took a record away may have made
    /// themselves a signer by it.
    fn is_audited_again(&self, commit: usize, version: Version, lost: &Record, loss: bool) -> bool {
        let before = &self.parents[commit];
        let trusted = |record: &Record| {
            self.now.counts(record)
                && before.iter().all(|parent| match self.standing(*parent) {
                    Standing::Nothing => true,
                    standing @ Standing::Lists(_) => {
                        standing.last().is_some_and(|list| list.counts(record))
                    }
                    Standing::Unclear => {
                        let mut first = self.introduced[&version].iter();
                        first.any(|at| {
                            let list = self.standing(*at).last();
                            list.is_some_and(|list| list.counts(record))
                        })
                    }
                })
        };
        let since = |version: &Version| {
            let made = &self.introduced[version];
            made.iter().any(|at| self.has_in_history(*at, commit))
                && !before.iter().any(|parent| self.ever_had(*parent, *version))
        };
        let there = self.tree(self.parents.len() - 1).records.values();
        let again: Vec<&Record> = there
            .filter_map(|version| Some((version, self.record(*version)?)))
            .filter(|(_, record)| {
                record.body.kind == Kind::Audit
                    && record.body.created > lost.body.created
                    && trusted(record)
            })
            .filter(|(version, _)| since(version))
            .map(|(_, record)| record)
            .collect();
        let covered = |(path, was): (&str, Option<&Pin>)| {
            let signers = &self.now.signers;
            let area = self.config.area(path);
            again
                .iter()
                .filter(|record| signers.reaches(&record.key, path, area))
                .flat_map(|record| about(record))
                .any(|(named, now)| named == path && makes_up(loss, lost.body.kind, was, now))
        };
        about(lost).all(covered)
    }
}

/// Each path that `record` names, with what was there.
fn about(record: &Record) -> impl Iterator<Item = (&str, Option<&Pin>)> {
    let files = record.body.files.iter();
    let removed = record.body.removed.iter();
    files
        .map(|pin| (&*pin.path, Some(pin)))
        .chain(removed.map(|removal| (&*removal.path, None)))
}

/// What a row of the history is, for its color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Commit,
    Plain,
    Muted,
    /// Something wrong that is put right.
    Repaired,
    Wrong,
}

/// A row of the history as people see it.
pub struct Row {
    /// The lines of the graph before it.
    pub lanes: String,
    /// The same for what follows of it on another row.
    pub below: String,
    pub text: String,
    pub tone: Tone,
    /// The file this row is about, and how to call that version of it.
    pub version: Option<(String, String, Option<Pin>)>,
}

/// Whether `path` is `within`, a file or a folder. Everything is within the empty path.
fn is_within(path: &str, within: &str) -> bool {
    let rest = path.strip_prefix(within);
    within.is_empty() || rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Event {
    fn is_loss(&self) -> bool {
        matches!(self.what, What::Deleted | What::Altered)
    }

    /// What it takes to put it right, when that is more than to audit the files.
    fn remedy(&self) -> &'static str {
        match &self.signed {
            Some(signed) if self.is_loss() && signed.kind == Kind::Withdraw => {
                ": bring it back, or audit exactly what it withdrew"
            }
            Some(signed) if self.is_loss() && signed.about.iter().any(|(_, pin)| pin.is_none()) => {
                ": bring it back, or audit the removal again"
            }
            _ => "",
        }
    }

    /// Whether to show this in the history of `path`. Nobody can leave out what is wrong.
    fn is_about(&self, path: &str) -> bool {
        self.repair.is_some()
            || match self.what {
                What::Changed(file) | What::Removed(file) => is_within(file, path),
                _ => self.signed.as_ref().is_some_and(|signed| {
                    let mut about = signed.about.iter();
                    about.any(|(file, _)| is_within(file, path))
                }),
            }
    }

    /// Its rows, without the graph.
    fn rows(&self, path: &str) -> Vec<Row> {
        let row = |tone, text| Row {
            lanes: String::new(),
            below: String::new(),
            text,
            tone,
            version: None,
        };
        let id = visible_path(&self.id);
        let said = self.signed.as_ref().map(Signed::says).unwrap_or_default();
        let (mut tone, text) = match &self.what {
            What::Changed(file) => (Tone::Muted, format!("changed {file}")),
            What::Removed(file) => (Tone::Muted, format!("removed {file}")),
            What::Signed => (Tone::Plain, format!("{said}, record {id}")),
            What::Restored => (Tone::Plain, format!("restored record {id}, {said}")),
            What::Refused => (
                Tone::Wrong,
                format!("! {said}, who was not on the list, record {id}"),
            ),
            What::Broken(why) => (Tone::Wrong, format!("! {}", why.replace('\n', " "))),
            What::Deleted | What::Altered => {
                let how = match self.what {
                    What::Deleted => "deleted",
                    _ => "altered",
                };
                let said = if said.is_empty() { "not valid" } else { &said };
                (Tone::Wrong, format!("! {how} record {id}, {said}"))
            }
        };
        let state = self.repair.map(|repair| match repair {
            Repair::Open => "not repaired",
            Repair::Restored => "repaired: it is back as it was",
            Repair::Audited => "repaired: what it names was audited again",
            Repair::MaySign => "settled: this key may sign now",
            Repair::Gone => "repaired: it is gone",
            Repair::NeverCounted => "nothing to repair: it could not approve anything",
        });
        let remedy = match self.repair {
            Some(Repair::Open) => self.remedy(),
            _ => "",
        };
        if self.repair.is_some_and(|repair| repair != Repair::Open) {
            tone = Tone::Repaired;
        }
        let mut rows = vec![row(tone, text)];
        rows.extend(state.map(|state| row(tone, format!("  {state}{remedy}"))));
        let Some(signed) = &self.signed else {
            return rows;
        };
        if let Some(reason) = &signed.reason {
            rows.push(row(Tone::Muted, format!("  why: {}", visible_line(reason))));
        }
        let (here, elsewhere): (Vec<_>, Vec<_>) = signed
            .about
            .iter()
            .partition(|(file, _)| is_within(file, path));
        for (file, pin) in here {
            let gone = if pin.is_none() { "  (removed)" } else { "" };
            rows.push(Row {
                version: Some((file.clone(), format!("{said}, record {id}"), pin.clone())),
                ..row(Tone::Plain, format!("  {}{gone}", visible_path(file)))
            });
        }
        if !elsewhere.is_empty() {
            let count = elsewhere.len();
            let files = if count == 1 { "file" } else { "files" };
            let text = format!("  and {count} {files} elsewhere");
            rows.push(row(Tone::Muted, text));
        }
        rows
    }
}

impl History {
    /// The history of `path`, a file or a folder or everything when it is empty: a graph, newest first.
    ///
    /// Whatever is wrong with the records is in every history.
    pub fn rows(&self, path: &str) -> Vec<Row> {
        let parents = self.shown(path);
        let mut lanes = Lanes::default();
        let mut rows = Vec::new();
        for (index, parents) in parents.iter().enumerate().rev() {
            let Some(parents) = parents else {
                continue;
            };
            let commit = &self.commits[index];
            let (joined, node, below, forked) = lanes.add(index, parents);
            let graph = |lanes: String| Row {
                below: lanes.clone(),
                lanes,
                text: String::new(),
                tone: Tone::Muted,
                version: None,
            };
            rows.extend(joined.map(graph));
            let subject = visible_line(&commit.subject);
            let text = match &commit.id {
                Some(id) => format!("{}  {}  {subject}", &id[..id.len().min(9)], commit.on),
                None => subject,
            };
            rows.push(Row {
                lanes: node,
                below: below.clone(),
                text,
                tone: Tone::Commit,
                version: None,
            });
            let events = commit.events.iter().filter(|event| event.is_about(path));
            rows.extend(events.flat_map(|event| event.rows(path)).map(|row| Row {
                lanes: below.clone(),
                below: below.clone(),
                ..row
            }));
            rows.extend(forked.map(graph));
        }
        rows
    }

    /// For each commit to show, those to show right before it. A merge is shown when it joins two.
    fn shown(&self, path: &str) -> Vec<Option<Vec<usize>>> {
        let mut shown: Vec<Option<Vec<usize>>> = Vec::new();
        // What a commit that is not shown leads to.
        let mut nearest: Vec<Vec<usize>> = Vec::new();
        for (index, commit) in self.commits.iter().enumerate() {
            let mut before: Vec<usize> = Vec::new();
            for next in commit.parents.iter().flat_map(|parent| &nearest[*parent]) {
                if !before.contains(next) {
                    before.push(*next);
                }
            }
            if before.len() > 1 {
                let all = before.clone();
                before.retain(|old| {
                    !all.iter()
                        .any(|new| new != old && leads(&shown, *new, *old))
                });
            }
            let events = commit.events.iter().any(|event| event.is_about(path));
            if events || before.len() > 1 {
                shown.push(Some(before));
                nearest.push(vec![index]);
            } else {
                shown.push(None);
                nearest.push(before);
            }
        }
        shown
    }
}

/// Whether `old` is before `new` among the commits that are `shown`.
fn leads(shown: &[Option<Vec<usize>>], new: usize, old: usize) -> bool {
    let (mut open, mut seen) = (vec![new], BTreeSet::new());
    while let Some(at) = open.pop() {
        if at == old {
            return true;
        }
        let parents = shown[at].iter().flatten().copied();
        open.extend(parents.filter(|parent| *parent >= old && seen.insert(*parent)));
    }
    false
}

/// The columns of the graph, each with the commit its line leads down to.
#[derive(Default)]
struct Lanes(Vec<Option<usize>>);

impl Lanes {
    /// Draw a commit: what joins its line above it, its own row, what is beside its events, and where
    /// other lines start below it.
    fn add(
        &mut self,
        commit: usize,
        parents: &[usize],
    ) -> (Option<String>, String, String, Option<String>) {
        let lanes = self.0.iter().enumerate();
        let mine = lanes.filter(|(_, next)| **next == Some(commit));
        let mut mine: Vec<usize> = mine.map(|(at, _)| at).collect();
        if mine.is_empty() {
            mine.push(self.free(0));
            self.0[mine[0]] = Some(commit);
        }
        let at = mine[0];
        let joined = (mine.len() > 1).then(|| self.link(at, &mine[1..], '╯', '┴'));
        for other in &mine[1..] {
            self.0[*other] = None;
        }
        let mut node = self.lines();
        node[2 * at] = '●';
        self.0[at] = parents.first().copied();
        let below = self.lines();
        let mut others = Vec::new();
        for parent in parents.iter().skip(1) {
            let free = self.free(at + 1);
            self.0[free] = Some(*parent);
            others.push(free);
        }
        others.sort_unstable();
        let forked = (!others.is_empty()).then(|| self.link(at, &others, '╮', '┬'));
        while self.0.last() == Some(&None) {
            self.0.pop();
        }
        let text = |cells: Vec<char>| cells.into_iter().collect::<String>();
        (joined, text(node), text(below), forked)
    }

    /// The first column without a line, from `from` on.
    fn free(&mut self, from: usize) -> usize {
        let after = self.0.iter().skip(from);
        let free = after.take_while(|next| next.is_some()).count() + from;
        if free >= self.0.len() {
            self.0.resize(free + 1, None);
        }
        free
    }

    /// Two cells for each column.
    fn lines(&self) -> Vec<char> {
        let line = |next: &Option<usize>| {
            if next.is_some() {
                ['│', ' ']
            } else {
                [' ', ' ']
            }
        };
        self.0.iter().flat_map(line).collect()
    }

    /// A row that links the column `at` with `others`, all after it.
    fn link(&self, at: usize, others: &[usize], last: char, inner: char) -> String {
        let end = others[others.len() - 1];
        let mut cells = self.lines();
        for column in at..=end {
            cells[2 * column] = match self.0[column] {
                _ if column == at => '├',
                _ if column == end => last,
                _ if others.contains(&column) => inner,
                Some(_) => '┼',
                None => '─',
            };
            if column < end {
                cells[2 * column + 1] = '─';
            }
        }
        cells.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The graph of commits with these parents, newest first.
    fn graph(parents: &[&[usize]]) -> String {
        let mut lanes = Lanes::default();
        let mut rows = Vec::new();
        for (index, parents) in parents.iter().enumerate().rev() {
            let (joined, node, _, forked) = lanes.add(index, parents);
            rows.extend(joined);
            rows.push(node);
            rows.extend(forked);
        }
        let rows = rows.iter().map(|row| row.trim_end());
        rows.collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn a_fork_and_its_merge_are_drawn() {
        assert_eq!(
            graph(&[&[], &[0], &[0], &[1, 2], &[3]]),
            "●\n●\n├─╮\n│ ●\n● │\n├─╯\n●"
        );
    }

    #[test]
    fn lines_cross_and_end_in_their_own_commit() {
        // Two merges that share a side, and a history that starts twice.
        assert_eq!(
            graph(&[&[], &[], &[0], &[2, 1, 0]]),
            "●\n├─┬─╮\n● │ │\n│ ● │\n├───╯\n●"
        );
        assert_eq!(graph(&[&[], &[]]), "●\n●");
    }

    #[test]
    fn a_path_is_within_its_folders_only() {
        assert!(is_within("a/b.rs", ""));
        assert!(is_within("a/b.rs", "a"));
        assert!(is_within("a/b.rs", "a/b.rs"));
        assert!(!is_within("ab/c.rs", "a"));
        assert!(!is_within("a/b.rs", "a/b"));
    }
}
