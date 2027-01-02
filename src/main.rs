use std::collections::BTreeSet;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use countersign::index::{Definition, Index, named};
use countersign::preview::{Side, change_rows, difference, outlined};
use countersign::{code, tui, version};
use countersign_core::audit::{self, Report, State, Version, read};
use countersign_core::config::{
    CONFIG, Change, Config, Paths, Row, SIGNERS, Tier, plan, shown_together, starter,
};
use countersign_core::git::Repo;
use countersign_core::history::History;
use countersign_core::kept;
use countersign_core::key::{self, Key};
use countersign_core::notes;
use countersign_core::record::Kind;
use countersign_core::signers::{self, Signers, Step, today};
use countersign_core::trust::{Memory, Standing, Trust};
use countersign_core::visible::{visible_line, visible_path};
use jiff::civil::Date;
use ratatui::crossterm::style::{Color as Ink, Stylize};
use ratatui::style::Color;
use ratatui::text::Line;

/// Keeps git from converting what signatures cover, also when `core.autocrlf` or the repository asks for it.
const ATTRIBUTES: (&str, &str) = (
    ".countersign/.gitattributes",
    "# Signatures cover exact bytes, so git must not convert line ends here.\n* -text\n",
);

/// Signed human audits of source files. With no command, opens the review.
#[derive(Parser)]
#[command(version = version::DETAILS.as_str())]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Review this revision instead of the checkout
    #[arg(long)]
    rev: Option<String>,
    /// SSH key to sign with, instead of `git config countersign.key`
    #[arg(long)]
    key: Option<PathBuf>,
}

/// The tiers that an entry of the config can name.
#[derive(Clone, Copy, ValueEnum)]
enum Chosen {
    /// A person must audit it before a release
    Locked,
    /// Reported when it changes, but never blocks a release
    Warn,
    /// Written by a tool and reviewed by other means
    Generated,
    /// Nobody has to read it
    Open,
}

impl From<Chosen> for Tier {
    fn from(chosen: Chosen) -> Self {
        match chosen {
            Chosen::Locked => Self::Locked,
            Chosen::Warn => Self::Warn,
            Chosen::Generated => Self::Generated,
            Chosen::Open => Self::Open,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Exit 0 when every locked file is audited or waived, 1 when not, 2 when that is unknown
    Check {
        #[arg(long, default_value = "HEAD")]
        rev: String,
        /// Print the same, but always exit 0
        #[arg(long)]
        report: bool,
        /// List files that came to open folders after this commit, not since the config last changed
        #[arg(long, value_name = "REV")]
        since: Option<String>,
    },
    /// Say which audited files the last commit changed, and what it added that nobody will read. For a post-commit hook; never fails
    Notice,
    /// Print the notes written on lines in the review, each with its place, for an agent to work through
    Notes,
    /// Show who audited what, and when, as a graph of the commits that changed `.countersign/`
    ///
    /// Whatever is wrong with the records is always shown: one that was altered or deleted, that has no
    /// valid signature, or whose key might not sign. Exits 0 when nothing is or all of it is repaired, 1
    /// when not, 2 when that is unknown.
    Log {
        /// Only show records that name this file, or one in this folder
        path: Option<PathBuf>,
    },
    /// Show what changed in a file between two versions that records name
    ///
    /// By default from the last audited content to what `check` looks at now. `countersign log PATH`
    /// lists the records. Name one by its ID or the start of it, also when it was deleted or altered
    /// since. COMMIT:ID is the one that this commit brought, for when an altered one has the same ID.
    ///
    /// Exits 0 when both are the same, 1 when they differ, 2 when that is unknown.
    Diff {
        /// A file in the repository, or one that was there
        path: PathBuf,
        /// Start from what this record names, instead of the last audited content
        from: Option<String>,
        /// Compare with what this record names, instead of what is there now
        to: Option<String>,
    },
    /// Say how much a file matters to a release, and which entry of the config decides that
    Why {
        /// A file in the repository, or where one could be
        path: PathBuf,
    },
    /// List what a file defines, each with its line, as the outline in the review does
    ///
    /// `■` marks what is public and `□` what only some others can use, like `pub(crate)`. The number on
    /// the right is how many lines in the repository have that name, the one that defines it included.
    ///
    /// Reads the files as they are on disk. Exits 0 when it could, also when nothing is defined there, and
    /// 2 when not, as for a language it does not know.
    Outline {
        /// A file in the repository
        path: PathBuf,
        /// List the lines that have this name of the outline instead
        #[arg(long, value_name = "NAME")]
        uses: Option<String>,
    },
    /// Show what defines a name: where that is, the comment above it, and its signature
    ///
    /// Everything in the repository that is called so is shown, the nearest to the current folder first.
    /// With OWNER::NAME only what is in that, if there is any.
    ///
    /// Reads the files as they are on disk. Exits 0 when something here defines it, and 2 when not, as for
    /// a name from the standard library or a dependency.
    Define {
        /// A function, type, constant or anything else that code uses by its name
        name: String,
    },
    /// Change what the config says about a file or folder, after showing the edit and what comes of it
    ///
    /// Exits 0 when the config says so in the end, 1 when you decline, 2 when it cannot be done.
    Tier {
        /// A file or folder in the repository, or its top for everything that no nearer entry covers
        path: PathBuf,
        tier: Chosen,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
    /// List who may sign for what, or change that after showing the edit
    ///
    /// Exits like `tier`. A change counts once somebody who may change the list has signed it.
    Signer {
        #[command(subcommand)]
        step: Option<SignerCommand>,
    },
    /// Show whether the signers here are those this computer knows, and trust them
    ///
    /// Compare the number of the first signature with what a maintainer sees, by another way than the
    /// repository. Once trusted, every later change that the signers approve is trusted too.
    ///
    /// Exits 0 when they are trusted in the end, 1 when not, 2 when that is unknown.
    Trust {
        /// The number that a maintainer gave you, to trust it without a question
        number: Option<String>,
    },
    /// Write a starter config, with the manifests and lock files found here, and list your key as a signer
    Init {
        /// The key you will sign with, public or private half
        #[arg(long)]
        key: PathBuf,
        /// Your GitHub username, or another name to be known by
        #[arg(long)]
        user: String,
        /// The last day on which the key signs, in UTC, like 2027-03-31
        #[arg(long, value_name = "DATE")]
        until: Option<Date>,
    },
}

#[derive(Subcommand)]
enum SignerCommand {
    /// Give somebody a key, and put them on the list when they are not
    Add {
        name: String,
        /// A key file, public or private half, or what is in a `.pub` file
        key: String,
        /// The areas somebody new may sign for, instead of everything
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,
        /// The last day on which the key signs, in UTC, like 2027-03-31
        #[arg(long, value_name = "DATE")]
        until: Option<Date>,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
    /// Say which areas somebody may sign for
    Limit {
        name: String,
        #[arg(required_unless_present = "everything", conflicts_with = "everything")]
        areas: Vec<String>,
        #[arg(long)]
        everything: bool,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
    /// Say until when a key signs. After that day `check` exits 1 until it is retired or gets a later one
    Until {
        /// The fingerprint, or the name of somebody with one key
        who: String,
        /// The last day in UTC, like 2027-03-31, or `never`
        #[arg(value_name = "DATE", value_parser = last_day)]
        last: LastDay,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
    /// Let a key sign nothing new. What it signed before still counts
    Retire {
        /// The fingerprint, or the name of somebody with one key
        who: String,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
    /// Choose which records of a retired key still count, before the list that retires it is signed
    ///
    /// For a key that somebody else may have used. What only the other records approve needs review again. With
    /// nothing but the key, lists its records.
    ///
    /// Two things hold whatever you choose: what the key withdrew, and the changes of the list of signers that it
    /// signed. If a thief added a key, take it off the list as well.
    ///
    /// The choice stays in this checkout until the list is signed here. Whoever signs it elsewhere has to
    /// choose again.
    Keep {
        /// The fingerprint, or the name of somebody with one such key
        who: String,
        /// Keep these records, each by its ID or the start of it
        records: Vec<String>,
        /// Keep those that this commit has
        #[arg(long = "in", value_name = "COMMIT")]
        commit: Option<String>,
        /// Do not keep this one. Without anything else to keep, all others stay
        #[arg(long, value_name = "RECORD")]
        without: Vec<String>,
        /// Keep all there are now
        #[arg(long, conflicts_with_all = ["records", "commit"])]
        all: bool,
        /// Choose them without asking
        #[arg(long)]
        yes: bool,
    },
    /// List the records that a signature of the list of signers can vouch for
    ///
    /// Those are by kinds of key that end sooner than that of somebody else who may change the list. Once such
    /// a kind no longer counts by itself, only what somebody vouched for still counts.
    ///
    /// To vouch for them, audit signers.toml in the review, also when its content is audited already, and sign
    /// with the key that lasts longer.
    Vouch,
    /// Put another key in the place of the one you sign with
    ///
    /// The new key signs something first, to see that it works. Once the list is signed, which the old key can
    /// do, the review sets `git config countersign.key` to it. What the old key signed still counts, except on
    /// a branch that was not merged before the list was signed.
    Rotate {
        /// The file of the new key, public or private half
        key: PathBuf,
        /// The last day on which the new key signs, in UTC, like 2027-03-31
        #[arg(long, value_name = "DATE")]
        until: Option<Date>,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
    /// Take a key off the list, or somebody with all of theirs. What it signed counts no more
    Drop {
        /// The fingerprint, or the name
        who: String,
        /// Write the edit without asking
        #[arg(long)]
        yes: bool,
    },
}

/// What `signer until` takes: a day, or `None` for `never`.
#[derive(Clone, Copy)]
struct LastDay(Option<Date>);

fn last_day(text: &str) -> Result<LastDay, String> {
    match text {
        "never" => Ok(LastDay(None)),
        day => day
            .parse()
            .map(|day| LastDay(Some(day)))
            .map_err(|_| "expected a day like 2027-03-31, or `never`".to_owned()),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let forgiving = matches!(
        cli.command,
        Some(Command::Check { report: true, .. } | Command::Notice)
    );
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("countersign: {err:#}");
            if forgiving {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
    }
}

fn run(cli: Cli) -> Result<bool> {
    let repo = Repo::discover(Path::new("."))?;
    match cli.command {
        None => tui::run(repo, cli.rev.as_deref(), cli.key).map(|()| true),
        Some(Command::Check { rev, report, since }) => {
            let memory = Memory::here()?;
            let found = audit::report_since(&repo, &config(&repo)?, &rev, since.as_deref())?;
            let trust = memory.look(&repo, &found)?;
            print(&found, &trust);
            if let Err(err) = memory.keep_up(&repo, &found, &trust) {
                println!("countersign: {err:#}");
            }
            if trust.standing == Standing::Unknown {
                bail!("cannot tell whether these are the right signers. See `countersign trust`");
            }
            Ok(report || trust.holds() && !found.blocked())
        }
        Some(Command::Notice) => notice(&repo).map(|()| true),
        Some(Command::Notes) => notes::print(&repo).map(|()| true),
        Some(Command::Log { path }) => log(&repo, path.as_deref()),
        Some(Command::Diff { path, from, to }) => {
            diff(&repo, &path, from.as_deref(), to.as_deref())
        }
        Some(Command::Why { path }) => why(&repo, &path).map(|()| true),
        Some(Command::Outline { path, uses }) => {
            outline(&repo, &path, uses.as_deref()).map(|()| true)
        }
        Some(Command::Define { name }) => define(&repo, &name).map(|()| true),
        Some(Command::Tier { path, tier, yes }) => set_tier(&repo, &path, tier.into(), yes),
        Some(Command::Signer { step: None }) => list_signers(&repo).map(|()| true),
        Some(Command::Signer { step: Some(step) }) => {
            change_signers(&repo, step, cli.key.as_deref())
        }
        Some(Command::Trust { number }) => settle_trust(&repo, number.as_deref()),
        Some(Command::Init { key, user, until }) => init(&repo, &key, &user, until).map(|()| true),
    }
}

fn config(repo: &Repo) -> Result<Config> {
    Config::parse(&config_text(repo)?)
}

fn config_text(repo: &Repo) -> Result<String> {
    if !repo.root.join(CONFIG).is_file() {
        bail!("{CONFIG} is missing; run `countersign init`");
    }
    read(repo, CONFIG)
}

/// Says whether nothing is wrong with the records, or no longer.
fn log(repo: &Repo, path: Option<&Path>) -> Result<bool> {
    let path = path.map_or_else(|| Ok(String::new()), |path| in_repo(repo, path))?;
    let history = History::load(repo)?;
    let rows = history.rows(&path);
    for row in &rows {
        println!("{}", format!("{} {}", row.lanes, row.text).trim_end());
    }
    if !rows.iter().any(|row| row.version.is_some()) {
        let about = match path.as_str() {
            "" => "anything".to_owned(),
            path => visible_path(path),
        };
        println!("No record is about {about}.");
    }
    if history.unclear.is_some() {
        bail!("{}", history.verdict());
    }
    println!("countersign: {}", history.verdict());
    Ok(history.open() == 0)
}

/// Says whether both versions are the same.
fn diff(repo: &Repo, path: &Path, from: Option<&str>, to: Option<&str>) -> Result<bool> {
    let path = in_repo(repo, path)?;
    let shown = visible_path(&path);
    let versions = audit::versions(repo, &path)?;
    let named = |id: &str| -> Result<Side> {
        let mut found: Vec<&Version> = versions
            .iter()
            .filter(|version| version.id.starts_with(id))
            .collect();
        if found.iter().any(|version| version.id == id) {
            found.retain(|version| version.id == id);
        }
        match found[..] {
            [] => side_from_history(repo, &path, id),
            [version] => Side::signed(repo, version.label(), version.pin.as_ref()),
            _ => bail!(
                "{} is the start of more than one record about {shown}",
                visible_path(id)
            ),
        }
    };
    let old = match from {
        Some(id) => named(id)?,
        None => {
            let audits = |version: &&Version| version.counts && version.kind == Kind::Audit;
            let mut contents = versions.iter().rev().filter(audits);
            let Some(last) = contents.find(|version| version.pin.is_some()) else {
                bail!("no audit of {shown} counts, so there is nothing to compare with");
            };
            Side::signed(repo, last.label(), last.pin.as_ref())?
        }
    };
    let new = match to {
        Some(id) => named(id)?,
        None => Side::now(repo, &repo.commit("HEAD")?, &path)?,
    };
    for row in difference(&path, &old, &new) {
        println!("{row}");
    }
    if path == CONFIG && old.differs(&new) {
        println!();
        let entries = repo.entries("HEAD")?;
        let paths = entries.iter().map(|entry| &*entry.path);
        for (_, row) in new.effects_since(&old, paths) {
            println!("{row}");
        }
    }
    Ok(!old.differs(&new))
}

fn why(repo: &Repo, path: &Path) -> Result<()> {
    let path = in_repo(repo, path)?;
    if path.is_empty() || repo.root.join(&path).is_dir() {
        bail!("name a file. A folder can hold files of every tier");
    }
    let config = config(repo)?;
    println!("{}: {}", visible_path(&path), config.decided_by(&path));
    if let Some(area) = config.area(&path) {
        println!("area: {}", visible_line(area));
    }
    if config.tier(&path).reviewed() {
        let signers = Signers::parse(&read(repo, SIGNERS)?)?;
        let who = signers.who(&path, config.area(&path)).join(", ");
        println!("may sign: {}", visible_line(&who));
    }
    Ok(())
}

fn outline(repo: &Repo, path: &Path, used: Option<&str>) -> Result<()> {
    let path = in_repo(repo, path)?;
    let shown = visible_path(&path);
    let Some(content) = repo.on_disk(&path)? else {
        bail!("no file {shown} on disk");
    };
    if content.contains(&0) {
        bail!("{shown} is a binary file");
    }
    let Some(names) = code::outline(&path, &content) else {
        bail!("no outline of {shown}, as its language is not known here");
    };
    if let Some(used) = used {
        let name = visible_line(used);
        let mut same = names.iter().filter(|name| name.name == used).peekable();
        if same.peek().is_none() {
            bail!("{shown} defines no {name}");
        }
        if !same.any(code::Name::can_be_used) {
            bail!("code does not use {name} by its name");
        }
        let index = Index::on_disk(repo, Some(&path))?;
        for place in index.used(used) {
            let what = place.what();
            let (path, text) = (visible_path(&place.path), visible_line(place.text.trim()));
            println!("{path}:{}  {what}{text}", place.line);
        }
        warn_of_skipped(&index, "uses");
        return Ok(());
    }
    if names.is_empty() {
        println!("{shown} defines nothing.");
        return Ok(());
    }
    let index = Index::on_disk(repo, Some(&path))?;
    let has_color = std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|set| set.is_empty());
    let last = names.iter().map(|name| name.line).max().unwrap_or(0);
    let digits = last.to_string().len();
    let rows: Vec<Line> = names.iter().map(outlined).collect();
    let width = rows.iter().map(Line::width).max().unwrap_or(0);
    let uses = |name: &code::Name| index.uses(&name.name).filter(|_| name.can_be_used());
    let most = names.iter().filter_map(uses).max().unwrap_or(0);
    let most = most.to_string().len();
    for (name, row) in names.iter().zip(rows) {
        let text = if has_color {
            in_color(&row)
        } else {
            row.to_string()
        };
        let uses = uses(name).map_or(String::new(), |uses| {
            let gap = " ".repeat(width - row.width());
            format!("{gap}  {uses:>most$}")
        });
        println!("{:>digits$}  {text}{uses}", name.line);
    }
    warn_of_skipped(&index, "uses");
    Ok(())
}

fn define(repo: &Repo, said: &str) -> Result<()> {
    let (name, owner) = named(said);
    let here = in_repo(repo, Path::new("."))?;
    let index = Index::on_disk(repo, None)?;
    warn_of_skipped(&index, "definitions");
    let found = index.explained(name, owner, &here, usize::MAX);
    for (at, Definition { place, signature }) in
        found.map_err(anyhow::Error::msg)?.found.iter().enumerate()
    {
        if at > 0 {
            println!();
        }
        let path = visible_path(&place.path);
        println!("{path}:{}  {}", place.line, place.what().trim_end());
        for line in signature.doc.iter().chain(&signature.lines) {
            println!("{}", format!("  {}", visible_line(line)).trim_end());
        }
    }
    Ok(())
}

/// Say on stderr that there may be more `what` than were found.
fn warn_of_skipped(index: &Index, what: &str) {
    if index.skipped > 0 {
        let skipped = index.skipped;
        eprintln!(
            "countersign: files over 1 MiB are not searched for {what}, and there are {skipped}"
        );
    }
}

/// `line` for a terminal, with the colors it has.
fn in_color(line: &Line) -> String {
    let spans = line.spans.iter().map(|span| match span.style.fg {
        Some(Color::Rgb(r, g, b)) => (&*span.content).with(Ink::Rgb { r, g, b }).to_string(),
        _ => span.content.to_string(),
    });
    spans.collect()
}

/// What the record `named`, an ID or COMMIT:ID, said about `path` when the checkout has no such record.
fn side_from_history(repo: &Repo, path: &str, named: &str) -> Result<Side> {
    let (name, shown) = (visible_path(named), visible_path(path));
    let history = History::load(repo);
    let history =
        history.with_context(|| format!("no record {name} about {shown} in the checkout"))?;
    let (commit, id) = match named.split_once(':') {
        Some((commit, id)) => (Some(commit), id),
        None => (None, named),
    };
    let mut found = history.versions(path, id, commit);
    if found.iter().any(|version| version.id == id) {
        found.retain(|version| version.id == id);
    }
    match &found[..] {
        [] => {
            bail!(
                "no record {name} about {shown}; `countersign log {shown}` lists the ones there are"
            )
        }
        [version] => Side::signed(repo, version.label.clone(), version.pin),
        _ => bail!(
            "{name} is more than one version of {shown} in the history; name the commit that brought \
             the one you mean, as COMMIT:ID"
        ),
    }
}

/// Says whether the config has `path` in the tier `to` now.
fn set_tier(repo: &Repo, path: &Path, to: Tier, yes: bool) -> Result<bool> {
    let text = config_text(repo)?;
    let report = audit::report(repo, &Config::parse(&text)?, "HEAD")?;
    let paths = Paths::new(repo, report.paths())?;
    let path = in_repo(repo, path)?;
    let Some(found) = paths.find(&path) else {
        bail!(
            "no file or folder `{}` in this repository",
            visible_path(&path)
        );
    };
    let change = plan(&text, &paths, &found, to)?;
    write_after_asking(&change, yes, || change.write(repo))
}

fn list_signers(repo: &Repo) -> Result<()> {
    let signers = Signers::parse(&read(repo, SIGNERS)?)?;
    for (name, signer) in signers.people() {
        let only = signer.only.as_ref().map(|only| only.join(", "));
        let only = only.map_or("everything".to_owned(), |only| visible_line(&only));
        println!("{}: {only}", visible_line(name));
        for key in &signer.keys {
            let old = key.rule().is_some_and(|kind| kind.is_deprecated(today()));
            let old = if old { ", deprecated" } else { "" };
            let (key, kind) = (key.fingerprint(), key.kind());
            match signers.until(key) {
                Some(last) => println!("  {key}  {kind}  until {last}{old}"),
                None => println!("  {key}  {kind}"),
            }
        }
        for key in &signer.retired {
            println!("  {}  {}  retired", key.fingerprint(), key.kind());
        }
    }
    Ok(())
}

fn say(rows: &[(Row, String)]) {
    for (_, row) in rows {
        println!("{row}");
    }
}

/// Says whether the signers are trusted now.
fn settle_trust(repo: &Repo, number: Option<&str>) -> Result<bool> {
    let memory = Memory::here()?;
    let report = audit::report(repo, &config(repo)?, "HEAD")?;
    let trust = memory.look(repo, &report)?;
    say(&trust.rows(&report));
    let first = report.changes.first().map(|first| first.digest.as_str());
    match (number, &trust.standing) {
        (Some(number), _) if first != Some(number) => {
            bail!("the first signature here has another number. Nothing was changed");
        }
        (Some(_), _) => {}
        (None, Standing::Trusted(_)) => {
            memory.keep_up(repo, &report, &trust)?;
            return Ok(true);
        }
        (None, Standing::Unsigned) => return Ok(false),
        (None, Standing::Replaced | Standing::Behind(_)) => {
            if first.is_some() {
                println!(
                    "\nTo trust it anyway: `countersign trust NUMBER`, with the first number here."
                );
            }
            return Ok(false);
        }
        (None, Standing::Unknown) => {
            if !asks("Did a maintainer give you this number? Trust it?")? {
                println!("Nothing was changed.");
                return Ok(false);
            }
        }
    }
    memory.accept(repo, &report)?;
    println!("\nYou trust these signers now, on this computer.");
    Ok(true)
}

/// Whether somebody says yes.
fn asks(question: &str) -> Result<bool> {
    print!("\n{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// Says whether the records that were asked for are chosen now.
fn keep(
    repo: &Repo,
    who: &str,
    records: &[String],
    commit: Option<&str>,
    without: &[String],
    all: bool,
    yes: bool,
) -> Result<bool> {
    let report = audit::report(repo, &config(repo)?, "HEAD")?;
    let mut retiring = report.one_retiring(who)?.clone();
    let asked = all || commit.is_some() || !records.is_empty() || !without.is_empty();
    if asked {
        let digest = |id: &String| retiring.find(id).map(|record| record.digest.clone());
        let mut digests: BTreeSet<String> = records.iter().map(digest).collect::<Result<_>>()?;
        if let Some(commit) = commit {
            digests.extend(kept::records_in(repo, commit)?);
        } else if records.is_empty() {
            digests.extend(retiring.records.iter().map(|record| record.digest.clone()));
        }
        for id in without {
            digests.remove(&digest(id)?);
        }
        retiring.keep(&digests);
    }
    say(&retiring.rows());
    if !asked {
        return Ok(true);
    }
    if !yes && !asks("Choose this?")? {
        println!("Nothing was changed.");
        return Ok(false);
    }
    kept::choose(repo, &retiring.key, Some(&retiring.chosen()))?;
    println!(
        "\nRun `countersign` to review and sign {SIGNERS}. The choice is only in this checkout until then."
    );
    Ok(true)
}

/// Print what a signature of the list can vouch for.
fn list_vouching(repo: &Repo) -> Result<()> {
    let report = audit::report(repo, &config(repo)?, "HEAD")?;
    if report.vouching.is_empty() {
        println!("There is nothing to vouch for with the keys on the list.");
        return Ok(());
    }
    say(&report.vouching_rows());
    println!(
        "\nRun `countersign`, press `a` on {SIGNERS}, and sign with the key that lasts longer."
    );
    Ok(())
}

fn change_signers(repo: &Repo, step: SignerCommand, signing: Option<&Path>) -> Result<bool> {
    let (step, yes) = match step {
        SignerCommand::Vouch => return list_vouching(repo).map(|()| true),
        SignerCommand::Keep {
            who,
            records,
            commit,
            without,
            all,
            yes,
        } => {
            let commit = commit.as_deref();
            return keep(repo, &who, &records, commit, &without, all, yes);
        }
        SignerCommand::Add {
            name,
            key,
            only,
            until,
            yes,
        } => {
            let key = Key::named(&key)?;
            let step = Step::Add {
                name,
                key,
                only,
                until,
            };
            (step, yes)
        }
        SignerCommand::Until {
            who,
            last: LastDay(last),
            yes,
        } => (Step::Until { who, last }, yes),
        SignerCommand::Limit {
            name,
            areas,
            everything,
            yes,
        } => {
            let only = (!everything).then_some(areas);
            (Step::Limit { name, only }, yes)
        }
        SignerCommand::Retire { who, yes } => (Step::Retire(who), yes),
        SignerCommand::Rotate { key, until, yes } => {
            (signers::rotation(repo, signing, &key, until)?, yes)
        }
        SignerCommand::Drop { who, yes } => (Step::Drop(who), yes),
    };
    let change = signers::plan(repo, &step)?;
    write_after_asking(&change, yes, || signers::write(repo, &step, &change))
}

/// Says whether the file has it now.
fn write_after_asking(
    change: &Change,
    yes: bool,
    write: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let file = change.file();
    for (_, row) in change_rows(change) {
        println!("{row}");
    }
    if change.is_empty() {
        return Ok(true);
    }
    if !yes && !asks(&format!("Write this to {file}?"))? {
        println!("Nothing was written.");
        return Ok(false);
    }
    write()?;
    println!("\nWrote {file}. Run `countersign` to review and sign it before a release.");
    Ok(true)
}

/// `path`, which is relative to the current folder, as git names it. The root itself is empty.
fn in_repo(repo: &Repo, path: &Path) -> Result<String> {
    let here = std::env::current_dir()?.canonicalize()?;
    let mut full = PathBuf::new();
    for part in here.join(path).components() {
        match part {
            Component::ParentDir => {
                full.pop();
            }
            Component::CurDir => {}
            part => full.push(part),
        }
    }
    let shown = visible_path(&path.to_string_lossy());
    let inside = full.strip_prefix(repo.root.canonicalize()?);
    let inside = inside.with_context(|| format!("{shown} is outside this repository"))?;
    let inside = inside.to_str().context("the path is not UTF-8")?;
    Ok(inside.to_owned())
}

fn print(report: &Report, trust: &Trust) {
    let why = |by: &str, on: &str, reason: &str| {
        format!("{}, {on}: {}", visible_line(by), visible_line(reason))
    };
    for problem in &report.problems {
        println!("  problem  {problem}");
    }
    for (_, text) in report.endings.iter().filter(|(over, _)| !over) {
        println!("  ending   {text}");
    }
    if !report.vouching.is_empty() {
        let which = match report.vouching.len() {
            1 => "1 record is by a kind of key that ends".to_owned(),
            many => format!("{many} records are by kinds of key that end"),
        };
        println!("  vouch    {which} sooner than others here. See `countersign signer vouch`");
    }
    for file in &report.files {
        let path = visible_path(&file.entry.path);
        let label = if file.tier == Tier::Warn {
            "warning"
        } else {
            "changed"
        };
        if let (State::Audited { on, .. }, Some(newer)) = (&file.state, &file.newer) {
            println!("  older    {path}  (audited {on}, but another version was on {newer})");
        }
        match &file.state {
            State::Changed { on, .. } if file.gone && file.tier == Tier::Warn => {
                println!("  {label}  {path}  (removed, last audited {on})");
            }
            State::Changed { on, .. } if file.gone => {
                println!("  removed  {path}  (last audited {on})");
            }
            State::Changed { on, .. } => println!("  {label}  {path}  (last audited {on})"),
            State::Withdrawn { by, on, reason, .. } if file.tier == Tier::Warn => {
                println!("  {label}  {path}  (withdrawn; {})", why(by, on, reason));
            }
            State::Withdrawn { by, on, reason, .. } => {
                println!("  withdrawn  {path}  ({})", why(by, on, reason));
            }
            State::New if file.gone && file.tier == Tier::Warn => {
                println!("  {label}  {path}  (removed, no audit of it counts)");
            }
            State::New if file.gone => println!("  removed  {path}  (no audit of it counts)"),
            State::New if file.tier == Tier::Locked => println!("  new      {path}"),
            State::New => println!("  {label}  {path}  (never audited)"),
            State::Waived { by, on, reason } if file.gone => {
                println!("  waived   {path}  (removed; {})", why(by, on, reason));
            }
            State::Waived { by, on, reason } => {
                println!("  waived   {path}  ({})", why(by, on, reason));
            }
            _ => {}
        }
    }
    for (name, files) in report.undecided() {
        println!("  undecided  {}", shown_together(&name, files));
    }
    match &report.added {
        Ok(added) => {
            for (name, files) in report.those_added(added) {
                let since = &added.since[..added.since.len().min(9)];
                let name = shown_together(&name, files);
                println!("  open     {name}  (new since {since}, nobody has to read it)");
            }
        }
        Err(why) => println!("  Cannot tell which files are new in open folders: {why}."),
    }
    for key in &report.unused {
        println!("  unused   `{key}` in {CONFIG} covers no file");
    }
    for refused in &report.refused {
        println!("  refused  {refused}");
    }
    let count = |tier| report.files.iter().filter(|file| file.tier == tier).count();
    let locked = report.files.iter().filter(|file| file.tier == Tier::Locked);
    let waiting = locked.filter(|file| file.blocks()).count();
    // At the end, where nobody has to scroll to see it.
    if trust.standing != Standing::Unsigned && trust.standing != Standing::Trusted(0) {
        println!();
        say(&trust.rows(report));
        println!();
    }
    let verdict = if report.blocked() || !trust.holds() {
        "not ready"
    } else {
        "ready"
    };
    println!(
        "countersign: {verdict}. {waiting} of {} locked files need review; {} files are open.",
        count(Tier::Locked),
        count(Tier::Open),
    );
    let undecided = count(Tier::Undecided);
    if undecided > 0 {
        println!(
            "No entry covers {undecided} files. Lock or open them with `countersign tier PATH TIER`."
        );
    }
    let generated = count(Tier::Generated);
    if generated > 0 {
        println!(
            "Not covered: generated files ({generated}). Review the dependencies they pin with other tools."
        );
    }
}

fn notice(repo: &Repo) -> Result<()> {
    if !repo.root.join(CONFIG).is_file() {
        return Ok(());
    }
    let Some(touched) = audit::touched(repo, &config(repo)?)? else {
        return Ok(());
    };
    // `check` and the review remember what is new, as an agent may be the one who reads this.
    let trust = Memory::here()?.look(repo, &touched.now)?;
    let is_wrong = matches!(trust.standing, Standing::Replaced | Standing::Behind(_));
    if is_wrong || matches!(trust.standing, Standing::Trusted(new) if new > 0) {
        println!("countersign: look at this before anything else:");
        say(&trust.rows(&touched.now));
        println!();
    }
    if !touched.audited.is_empty() {
        println!("countersign: this commit changes code a person has audited:");
        for path in &touched.audited {
            println!("  {}", visible_path(path));
        }
        println!(
            "That is allowed and blocks no merge, but a person must review it again before the"
        );
        println!("next release. If you did not mean to change it, consider undoing that part.");
    }
    if !touched.undecided.is_empty() {
        println!("countersign: no entry of {CONFIG} covers what this commit adds:");
        for (name, files) in &touched.undecided {
            println!("  {}", shown_together(name, *files));
        }
        println!("That blocks the next release until a person locks or opens it.");
    }
    if !touched.open.is_empty() {
        println!("countersign: new in open folders, so nobody has to read it before a release:");
        for (name, files) in &touched.open {
            println!("  {}", shown_together(name, *files));
        }
    }
    Ok(())
}

fn init(repo: &Repo, key: &Path, user: &str, until: Option<Date>) -> Result<()> {
    let signer = key::try_out(repo, key)?;
    let notice = match signer.rule() {
        Some(kind) => kind.admit(today(), until)?,
        None => None,
    };
    let write = |path: &str, text: &str| -> Result<()> {
        let file = repo.root.join(path);
        if file.exists() {
            println!("kept     {path}");
            return Ok(());
        }
        std::fs::create_dir_all(file.parent().context("no parent folder")?)?;
        std::fs::write(&file, text)?;
        println!("created  {path}");
        Ok(())
    };
    write(ATTRIBUTES.0, ATTRIBUTES.1)?;
    write(CONFIG, &starter(&repo.files()?))?;
    write(SIGNERS, &Signers::starter(user, &signer, until)?)?;
    let key = std::path::absolute(key)?;
    let key = key.to_str().context("the key's path is not UTF-8")?;
    repo.run(&["config", "countersign.key", key])?;
    if let Some(notice) = notice {
        println!("\n{notice}");
    }
    println!(
        "\nEverything here is open now. Lock what a person must read with `countersign tier PATH locked`,\nthen run `countersign` to audit and sign."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_of_the_outline_has_its_colors() {
        // Also where `NO_COLOR` is set, which is asked before there is any.
        ratatui::crossterm::style::force_color_output(true);
        let names = code::outline("a.rs", b"pub fn one() {}\n").unwrap();
        let (plain, colored) = (
            outlined(&names[0]).to_string(),
            in_color(&outlined(&names[0])),
        );
        assert_eq!(plain, "■ fn one");
        assert!(colored.starts_with("\x1b[38;2;") && colored.contains("m■ fn \x1b["));
        assert!(colored.ends_with("one"), "{colored:?}");
    }
}
