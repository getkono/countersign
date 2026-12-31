//! `.countersign/config.toml` and `.countersign/signers`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use toml_edit::{Array, DocumentMut, Item, Table, TableLike, Value};

use crate::git::Repo;
use crate::preview::{visible_line, visible_path};

pub const CONFIG: &str = ".countersign/config.toml";
pub const SIGNERS: &str = ".countersign/signers";
pub const RECORDS: &str = ".countersign/records";

/// Names of data files in which people declare dependencies. One written in a programming language,
/// like `setup.py` or `Gemfile`, is code its tool runs, so it is left out, as is a name with other
/// common uses: what is not listed here stays locked inside a scope.
const MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "Chart.yaml",
    "Pipfile",
    "build.zig.zon",
    "composer.json",
    "deno.json",
    "deno.jsonc",
    "go.mod",
    "go.work",
    "package.json",
    "pnpm-workspace.yaml",
    "pom.xml",
    "pubspec.yaml",
    "pyproject.toml",
    "requirements.txt",
    "stack.yaml",
    "vcpkg.json",
];

/// Names of lock files, which a tool writes. A name with other common uses is left out here too.
const LOCK_FILES: &[&str] = &[
    ".terraform.lock.hcl",
    "Cargo.lock",
    "Chart.lock",
    "Gemfile.lock",
    "MODULE.bazel.lock",
    "Package.resolved",
    "Pipfile.lock",
    "Podfile.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "conan.lock",
    "deno.lock",
    "flake.lock",
    "go.sum",
    "go.work.sum",
    "gradle.lockfile",
    "mix.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "packages.lock.json",
    "pdm.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pubspec.lock",
    "pylock.toml",
    "stack.yaml.lock",
    "uv.lock",
    "yarn.lock",
];

/// The config `init` writes, with the manifests and lock files found among `paths` filled in.
pub fn starter(paths: &[String]) -> String {
    let present: BTreeSet<&str> = paths
        .iter()
        .filter_map(|path| path.rsplit('/').next())
        .collect();
    let list = |names: &[&str]| -> String {
        let found: String = names
            .iter()
            .filter(|name| present.contains(*name))
            .map(|name| format!("    \"**/{name}\",\n"))
            .collect();
        if found.is_empty() {
            "[]".to_owned()
        } else {
            format!("[\n{found}]")
        }
    };
    let (warn, generated) = (list(MANIFESTS), list(LOCK_FILES));
    format!(
        r#"# What a person must have read before a release. Changes here need a signature too.

# The branch audits are meant to land on. The review warns when the checkout is behind it.
base = "origin/master"

# Reported when they change, but never block a release, even inside a scope.
warn = {warn}

# Files a tool writes, like lock files. Nobody signs them: review the dependencies they pin instead.
generated = {generated}

# [scope.core]
# paths = ["crates/core/**"]
# ignore = ["**/CHANGELOG.md"]
"#
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(default = "default_base")]
    base: String,
    #[serde(default)]
    warn: Vec<String>,
    #[serde(default)]
    generated: Vec<String>,
    #[serde(default)]
    scope: BTreeMap<String, RawScope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    paths: Vec<String>,
    #[serde(default)]
    ignore: Vec<String>,
}

fn default_base() -> String {
    "origin/master".to_owned()
}

pub struct Scope {
    pub name: String,
    paths: GlobSet,
    ignore: GlobSet,
}

pub struct Config {
    pub base: String,
    pub scopes: Vec<Scope>,
    warn: GlobSet,
    generated: GlobSet,
}

/// How much a file matters to a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Tier {
    /// A person must audit it before a release
    Locked,
    /// Reported when it changes, but never blocks a release
    Warn,
    /// Written by a tool and reviewed by other means, even inside a scope
    Generated,
    /// Not reviewed here
    Outside,
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Locked => "locked",
            Self::Warn => "warn",
            Self::Generated => "generated",
            Self::Outside => "outside",
        })
    }
}

impl Tier {
    /// Whether a person reads and signs files like this one.
    pub fn reviewed(self) -> bool {
        matches!(self, Self::Locked | Self::Warn)
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let raw: Raw = from_toml(text).with_context(|| format!("invalid {CONFIG}"))?;
        let scopes = raw
            .scope
            .into_iter()
            .map(|(name, scope)| {
                Ok(Scope {
                    name,
                    paths: globs(&scope.paths)?,
                    ignore: globs(&scope.ignore)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            base: raw.base,
            scopes,
            warn: globs(&raw.warn)?,
            generated: globs(&raw.generated)?,
        })
    }

    pub fn tier(&self, path: &str) -> Tier {
        if path == CONFIG || path == SIGNERS {
            Tier::Locked
        } else if self.generated.is_match(path) {
            Tier::Generated
        } else if self.warn.is_match(path) {
            Tier::Warn
        } else if self.scopes.iter().any(|scope| scope.contains(path)) {
            Tier::Locked
        } else {
            Tier::Outside
        }
    }
}

impl Scope {
    pub fn contains(&self, path: &str) -> bool {
        self.paths.is_match(path) && !self.ignore.is_match(path)
    }
}

/// Parse `text`. An error is one line, with what a terminal hides spelled out in what it quotes.
pub fn from_toml<T: DeserializeOwned>(text: &str) -> Result<T> {
    toml::from_str(text).map_err(|err| {
        let said = visible_line(err.message());
        // The parser's own report starts with the place, then shows the line as it is.
        let report = err.to_string();
        match (err.span(), report.lines().next()) {
            (Some(_), Some(place)) => anyhow!("{place}: {said}"),
            _ => anyhow!(said),
        }
    })
}

fn globs(patterns: &[String]) -> Result<GlobSet> {
    let invalid = |err: globset::Error| {
        anyhow!(visible_line(&err.to_string())).context(format!("invalid pattern in {CONFIG}"))
    };
    let mut set = GlobSetBuilder::new();
    for pattern in patterns {
        set.add(
            GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()
                .map_err(invalid)?,
        );
    }
    set.build().map_err(invalid)
}

/// The paths a change of tier can be about.
pub struct Paths {
    there: BTreeSet<String>,
    /// Recorded once, and not there now.
    gone: BTreeSet<String>,
}

impl Paths {
    /// What git tracks or would add, and the paths in a report, each with whether it is gone.
    pub fn new<'a>(repo: &Repo, reported: impl Iterator<Item = (&'a str, bool)>) -> Result<Self> {
        let mut there: BTreeSet<String> = repo.files()?.into_iter().collect();
        let mut gone = BTreeSet::new();
        for (path, is_gone) in reported {
            let paths = if is_gone { &mut gone } else { &mut there };
            paths.insert(path.to_owned());
        }
        there.retain(|path| !path.starts_with(".countersign/"));
        gone.retain(|path| !there.contains(path));
        Ok(Self { there, gone })
    }

    fn all(&self) -> impl Iterator<Item = &str> {
        self.there.iter().chain(&self.gone).map(String::as_str)
    }

    /// `path` as `plan` takes it, with a `/` at its end when it is a folder.
    pub fn find(&self, path: &str) -> Option<String> {
        let folder = format!("{path}/");
        if folder.starts_with(".countersign/") {
            // `plan` says why these cannot change.
            return Some(folder);
        }
        if self.there.contains(path) {
            Some(path.to_owned())
        } else if self.all().any(|known| known.starts_with(&folder)) {
            Some(folder)
        } else {
            self.gone.get(path).cloned()
        }
    }
}

/// What a line about a change is, for its color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    Text,
    Heading,
    Added,
    Removed,
}

/// An edit of the config that gives a path another tier.
pub struct Change {
    old: String,
    new: String,
    path: String,
    to: Tier,
    /// Each file that gets another tier, with the one before and the one after.
    moved: Vec<(String, Tier, Tier)>,
    /// Each file in the folder that keeps another tier, and the pattern it has it from.
    kept: Vec<(String, Tier, String)>,
}

impl Change {
    /// Whether the config says so already.
    pub fn is_empty(&self) -> bool {
        self.old == self.new
    }

    /// The exact edit and what comes of it, with what a terminal hides spelled out.
    pub fn rows(&self) -> Vec<(Row, String)> {
        let path = visible_path(&self.path);
        if self.is_empty() {
            let mut rows = vec![(Row::Text, format!("{path} is {} already.", self.to))];
            rows.extend(self.kept_rows());
            return rows;
        }
        let mut rows = vec![
            (Row::Text, format!("Set {path} to {}.", self.to)),
            (Row::Text, String::new()),
            (Row::Heading, CONFIG.to_owned()),
        ];
        let diff = karet_diff::diff_text(&self.old, &self.new, &karet_diff::DiffOptions::default());
        for hunk in diff.hunks {
            let (old, new) = (hunk.old_start, hunk.new_start);
            let (olds, news) = (hunk.old_count, hunk.new_count);
            rows.push((Row::Text, format!("@@ -{old},{olds} +{new},{news} @@")));
            for line in hunk.lines {
                let (row, sign) = match line.kind {
                    karet_diff::LineKind::Context => (Row::Text, ' '),
                    karet_diff::LineKind::Add => (Row::Added, '+'),
                    karet_diff::LineKind::Remove => (Row::Removed, '-'),
                };
                rows.push((row, format!("{sign}{}", visible_line(&line.content))));
                if line.no_newline {
                    rows.push((Row::Text, "\\ No newline at end of file".to_owned()));
                }
            }
        }
        rows.push((Row::Text, String::new()));
        let heading = match self.moved.len() {
            0 => "No file changes tier now, but new ones here would.".to_owned(),
            1 => "1 file changes tier:".to_owned(),
            many => format!("{many} files change tier:"),
        };
        rows.push((Row::Heading, heading));
        for (path, from, to) in &self.moved {
            let path = visible_path(path);
            rows.push((Row::Text, format!("  {path}  {from} -> {to}")));
        }
        rows.extend(self.kept_rows());
        rows
    }

    fn kept_rows(&self) -> Vec<(Row, String)> {
        let mut rows = Vec::new();
        if !self.kept.is_empty() {
            let heading = match self.kept.len() {
                1 => "1 file here keeps another tier:".to_owned(),
                many => format!("{many} files here keep another tier:"),
            };
            rows.push((Row::Heading, heading));
        }
        for (path, tier, holder) in &self.kept {
            let path = visible_path(path);
            rows.push((Row::Text, format!("  {path}  {tier}, by {holder}")));
        }
        rows
    }

    /// Write the edit, unless the config is no longer the one it was made for.
    pub fn write(&self, repo: &Repo) -> Result<()> {
        let file = repo.root.join(CONFIG);
        let now = std::fs::read_to_string(&file);
        if now.with_context(|| format!("could not read {CONFIG}"))? != self.old {
            bail!("{CONFIG} changed in the meantime; nothing was written");
        }
        std::fs::write(&file, &self.new).with_context(|| format!("could not write {CONFIG}"))
    }
}

/// Stands for any file a folder may get later.
const ANY_NAME: &str = "any new file";

/// The edit of the config `text` that puts `path` in the tier `to`.
///
/// `path` is one that `Paths::find` returned. Only patterns for exactly this path are added or taken
/// out. An error names the pattern that stands in the way. In a folder, files that a narrower pattern
/// is about keep their tier.
pub fn plan(text: &str, paths: &Paths, path: &str, to: Tier) -> Result<Change> {
    if path.starts_with(".countersign/") {
        bail!("{CONFIG} and {SIGNERS} are always locked");
    }
    let shown = visible_path(path);
    let before = Config::parse(text)?;
    let mut edit = Edit::new(text)?;
    let is_folder = path.ends_with('/');
    let inside = |known: &&str| {
        if is_folder {
            known.starts_with(path)
        } else {
            *known == path
        }
    };
    let files: Vec<&str> = paths.all().filter(inside).collect();
    let later = if is_folder {
        let near = format!("{path}{ANY_NAME}");
        vec![format!("{near}/{ANY_NAME}"), near]
    } else {
        Vec::new()
    };
    let later: Vec<&str> = later.iter().map(String::as_str).collect();
    edit.set(path, &[&files[..], &later].concat(), to)?;

    let new = if edit.changed {
        edit.text()
    } else {
        text.to_owned()
    };
    let after = Config::parse(&new)?;
    let raw: Raw = from_toml(&new)?;
    let keeps = |file: &&&str| after.tier(file) != to;
    if let Some(file) = later.iter().find(keeps) {
        let holder = raw.holder(file, to)?;
        bail!("cannot set {shown} to {to}: {holder} covers it. Edit {CONFIG} by hand");
    }
    let kept = files.iter().filter(keeps);
    let kept = kept.map(|file| {
        let holder = raw.holder(file, to)?;
        Ok(((*file).to_owned(), after.tier(file), holder))
    });
    let kept = kept.collect::<Result<Vec<_>>>()?;
    if let Some((_, _, holder)) = kept.first().filter(|_| kept.len() == files.len()) {
        bail!("cannot set {shown} to {to}: {holder} covers it. Edit {CONFIG} by hand");
    }
    let used = |scope: &Scope| paths.there.iter().any(|path| scope.contains(path));
    for is in after.scopes.iter().filter(|scope| !used(scope)) {
        let name = visible_line(&is.name);
        match before.scopes.iter().find(|was| was.name == is.name) {
            None => bail!(
                "cannot set {shown} to {to}: the new scope `{name}` would match no file. \
                 Add it to another scope in {CONFIG} by hand"
            ),
            Some(was) if used(was) => {
                bail!("scope `{name}` would match no file. Take it out of {CONFIG} by hand")
            }
            // It matched none before either.
            Some(_) => {}
        }
    }
    let moved = paths.all().filter_map(|file| {
        let (was, is) = (before.tier(file), after.tier(file));
        (was != is).then(|| (file.to_owned(), was, is))
    });
    Ok(Change {
        old: text.to_owned(),
        path: path.to_owned(),
        to,
        moved: moved.collect(),
        kept,
        new,
    })
}

impl Raw {
    /// What keeps `file` out of the tier `to`, for a person.
    fn holder(&self, file: &str, to: Tier) -> Result<String> {
        let find = |patterns: &[String]| -> Result<Option<String>> {
            for pattern in patterns {
                if globs(std::slice::from_ref(pattern))?.is_match(file) {
                    return Ok(Some(visible_line(pattern)));
                }
            }
            Ok(None)
        };
        if let Some(pattern) = find(&self.generated)? {
            return Ok(format!("`{pattern}` under `generated`"));
        }
        if to != Tier::Warn
            && let Some(pattern) = find(&self.warn)?
        {
            return Ok(format!("`{pattern}` under `warn`"));
        }
        for (name, scope) in &self.scope {
            if find(&scope.paths)?.is_some()
                && let Some(pattern) = find(&scope.ignore)?
            {
                let name = visible_line(name);
                return Ok(format!("`{pattern}` under `ignore` of scope `{name}`"));
            }
        }
        bail!("{CONFIG} gives {} another tier", visible_path(file))
    }
}

/// The config while patterns are added and taken out. Everything else in it stays as it is.
struct Edit {
    doc: DocumentMut,
    crlf: bool,
    changed: bool,
}

impl Edit {
    fn new(text: &str) -> Result<Self> {
        let doc = text.replace("\r\n", "\n").parse();
        let edit = Self {
            doc: doc.with_context(|| format!("invalid {CONFIG}"))?,
            crlf: text.contains("\r\n"),
            changed: false,
        };
        // Whatever the editor cannot keep would be a change that nobody asked for.
        if edit.text().trim_end() != text.trim_end() {
            bail!("{CONFIG} has a byte order mark or mixed line ends. Edit it by hand");
        }
        Ok(edit)
    }

    fn text(&self) -> String {
        let text = self.doc.to_string();
        if self.crlf {
            text.replace('\n', "\r\n")
        } else {
            text
        }
    }

    /// Put `path` in the tier `to` as far as patterns for exactly `path` can. `files` are the ones it
    /// stands for.
    fn set(&mut self, path: &str, files: &[&str], to: Tier) -> Result<()> {
        // `escape` leaves a backslash as it is, which would escape what follows it.
        let mut pattern = globset::escape(path).replace('\\', r"\\");
        if path.ends_with('/') {
            pattern.push_str("**");
        }
        let pattern = pattern.as_str();
        if to != Tier::Generated {
            self.remove(None, "generated", pattern);
        }
        if to != Tier::Warn {
            self.remove(None, "warn", pattern);
        }
        let config = self.config()?;
        let names = config.scopes.iter().map(|scope| scope.name.clone());
        let names: Vec<String> = names.collect();
        let any = |tier| files.iter().any(|file| config.tier(file) == tier);
        match to {
            Tier::Generated => {
                if any(Tier::Locked) || any(Tier::Warn) || any(Tier::Outside) {
                    self.add(None, "generated", pattern);
                }
            }
            Tier::Warn => {
                if any(Tier::Locked) || any(Tier::Outside) {
                    self.add(None, "warn", pattern);
                }
            }
            Tier::Locked => {
                for name in &names {
                    self.remove(Some(name), "ignore", pattern);
                }
                let config = self.config()?;
                let outside = |file: &&str| config.tier(file) == Tier::Outside;
                // Where a scope lists all of it, only an `ignore` can keep some of it out.
                let listed = config
                    .scopes
                    .iter()
                    .any(|scope| files.iter().all(|file| scope.paths.is_match(file)));
                if !listed && files.iter().any(outside) {
                    self.add(Some(scope_name(path)), "paths", pattern);
                }
            }
            Tier::Outside => {
                for name in &names {
                    self.remove(Some(name), "paths", pattern);
                }
                for scope in self.config()?.scopes {
                    if files.iter().any(|file| scope.contains(file)) {
                        self.add(Some(&scope.name), "ignore", pattern);
                    }
                }
            }
        }
        Ok(())
    }

    fn config(&self) -> Result<Config> {
        Config::parse(&self.doc.to_string())
    }

    /// The table with the settings of `scope`, or with those outside every scope.
    fn table(&mut self, scope: Option<&str>) -> Option<&mut dyn TableLike> {
        match scope {
            None => Some(self.doc.as_table_mut()),
            Some(name) => {
                let scopes = self.doc.get_mut("scope")?.as_table_like_mut()?;
                scopes.get_mut(name)?.as_table_like_mut()
            }
        }
    }

    fn add(&mut self, scope: Option<&str>, key: &str, pattern: &str) {
        self.changed = true;
        if let Some(name) = scope
            && self.table(scope).is_none()
        {
            self.add_scope(name);
        }
        let Some(table) = self.table(scope) else {
            return;
        };
        match table.get_mut(key).and_then(Item::as_array_mut) {
            Some(patterns) => push(patterns, pattern),
            None => {
                let mut patterns = Array::new();
                push(&mut patterns, pattern);
                table.insert(key, toml_edit::value(patterns));
            }
        }
    }

    fn add_scope(&mut self, name: &str) {
        let mut new = Table::new();
        // What ends the file stays above the new table, so that the edit only adds lines.
        let end = self.doc.trailing().as_str().unwrap_or_default().to_owned();
        let scopes = self.doc.entry("scope").or_insert_with(|| {
            let mut scopes = Table::new();
            scopes.set_implicit(true);
            Item::Table(scopes)
        });
        if let Some(scopes) = scopes.as_table_mut() {
            let gap = if end.is_empty() || end.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            };
            new.decor_mut().set_prefix(end + gap);
            scopes.insert(name, Item::Table(new));
            self.doc.set_trailing("");
        } else if let Some(scopes) = scopes.as_table_like_mut() {
            let new = toml_edit::InlineTable::new();
            scopes.insert(name, toml_edit::value(new));
        }
    }

    fn remove(&mut self, scope: Option<&str>, key: &str, pattern: &str) {
        let patterns = self.table(scope).and_then(|table| table.get_mut(key));
        let Some(patterns) = patterns.and_then(Item::as_array_mut) else {
            return;
        };
        let before = patterns.len();
        for at in (0..before).rev() {
            if patterns.get(at).and_then(Value::as_str) == Some(pattern) {
                take(patterns, at);
            }
        }
        self.changed |= patterns.len() < before;
    }
}

/// The scope a path goes to when none lists it: the one named like its folder, or `root` for a file
/// that is in none.
fn scope_name(path: &str) -> &str {
    let folder = match path.strip_suffix('/') {
        Some(folder) => folder,
        None => path.rsplit_once('/').map_or("root", |(folder, _)| folder),
    };
    folder.rsplit('/').next().unwrap_or(folder)
}

/// The space and the comments before and after a value.
fn around(value: &Value) -> (String, String) {
    let text = |raw: Option<&toml_edit::RawString>| {
        let text = raw.and_then(toml_edit::RawString::as_str);
        text.unwrap_or_default().to_owned()
    };
    let decor = value.decor();
    (text(decor.prefix()), text(decor.suffix()))
}

/// Add a pattern at the end, on a line of its own when the others have one.
fn push(patterns: &mut Array, pattern: &str) {
    let last = patterns.len().checked_sub(1);
    let last = last.and_then(|last| patterns.get_mut(last));
    let (before, after) = last.as_deref().map_or_else(Default::default, around);
    let trailing = patterns_end(patterns);
    let lines = before.contains('\n') || after.contains('\n') || trailing.contains('\n');
    let mut value = Value::from(pattern);
    if lines {
        let indent = before
            .rsplit_once('\n')
            .map_or("    ", |(_, indent)| indent);
        // A comment after the last pattern belongs to that one, so it stays beside it.
        let comments = [after.trim_end(), trailing.trim_end()].concat();
        value
            .decor_mut()
            .set_prefix(format!("{comments}\n{indent}"));
        if let Some(last) = patterns.iter_mut().last() {
            last.decor_mut().set_suffix("");
        }
        patterns.set_trailing("\n");
        patterns.set_trailing_comma(true);
    } else if !patterns.is_empty() {
        value.decor_mut().set_prefix(" ");
    }
    patterns.push_formatted(value);
}

fn patterns_end(patterns: &Array) -> String {
    patterns.trailing().as_str().unwrap_or_default().to_owned()
}

/// Take out the pattern at `at`, but leave the comments around it.
fn take(patterns: &mut Array, at: usize) {
    let (before, after) = around(&patterns.remove(at));
    let left = format!("{before}{after}");
    let next = patterns.get(at).map(around);
    let old = match &next {
        Some((before, _)) => before.clone(),
        None => patterns_end(patterns),
    };
    let new = if left.contains('#') {
        // A comment goes on to the end of its line.
        let gap = if old.trim_start_matches([' ', '\t']).starts_with('\n') {
            ""
        } else {
            "\n"
        };
        format!("{}{gap}{old}", left.trim_end())
    } else if at == 0 && next.is_some() && !old.contains('\n') {
        // The next one is the first now, without the space after a comma.
        left
    } else if next.is_none() && !patterns.is_empty() && old.is_empty() {
        // Without a comma at the end, what is before the `]` came with the last pattern.
        after
    } else {
        return;
    };
    match patterns.get_mut(at) {
        Some(next) => next.decor_mut().set_prefix(new),
        None => patterns.set_trailing(new),
    }
}

/// Key fingerprint to the name beside it.
pub type Signers = BTreeMap<String, String>;

pub fn parse_signers(text: &str) -> Result<Signers> {
    let mut signers = Signers::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, name) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if !key.starts_with("SHA256:") {
            let line = visible_line(line);
            bail!("{SIGNERS}: expected `SHA256:<fingerprint>  <name>`, found `{line}`");
        }
        signers.insert(key.to_owned(), name.trim().to_owned());
    }
    Ok(signers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: &[&str] = &[
        "a/Cargo.toml",
        "a/one.rs",
        "a/sub/two.rs",
        "b/one.rs",
        r"b/w\z.rs",
        "b/{x}*.rs",
        "top.rs",
    ];

    fn change(text: &str, path: &str, to: Tier) -> Result<Change> {
        let paths = Paths {
            there: FILES.iter().map(|path| (*path).to_owned()).collect(),
            gone: BTreeSet::from(["a/gone.rs".to_owned()]),
        };
        plan(text, &paths, path, to)
    }

    fn changed(text: &str, path: &str, to: Tier) -> String {
        change(text, path, to).unwrap().new
    }

    fn refused(text: &str, path: &str, to: Tier) -> String {
        change(text, path, to).err().unwrap().to_string()
    }

    #[test]
    fn every_tier_is_reached_from_every_other() {
        let tiers = [Tier::Locked, Tier::Warn, Tier::Generated, Tier::Outside];
        // The other path keeps the scope from running empty.
        let start = "[scope.a]\npaths = ['a/**']\n[scope.b]\npaths = ['b/one.rs']\n";
        let paths = [
            "a/one.rs",
            "a/sub/",
            "b/",
            r"b/w\z.rs",
            "b/{x}*.rs",
            "top.rs",
        ];
        for path in paths {
            for from in tiers {
                for to in tiers {
                    // `b/` outside would leave its scope empty.
                    if path == "b/" && (from == Tier::Outside || to == Tier::Outside) {
                        continue;
                    }
                    if path == "top.rs" && from == Tier::Locked && to == Tier::Outside {
                        continue;
                    }
                    let text = changed(start, path, from);
                    let result = change(&text, path, to).unwrap();
                    let config = Config::parse(&result.new).unwrap();
                    let inside = |file: &&&str| {
                        **file == path || path.ends_with('/') && file.starts_with(path)
                    };
                    for file in FILES.iter().filter(inside) {
                        assert_eq!(config.tier(file), to, "{path} {from} {to}: {}", result.new);
                    }
                    assert_eq!(result.is_empty(), from == to, "{path}: {}", result.new);
                    assert!(result.kept.is_empty());
                    // Nothing else moves.
                    let others = result.moved.iter().map(|(file, ..)| file.as_str());
                    assert_eq!(others.filter(|file| !inside(&file)).count(), 0);
                }
            }
        }
    }

    #[test]
    fn an_edit_keeps_comments_and_layout() {
        let text = "\
# Top.
warn = [
    # why one
    'a/one.rs', # about one
    \"b/one.rs\"   # about b
]
generated = []  # none

[scope.a] # the core
paths   = [ 'a/**' ]
# the end
";
        let edited = changed(text, "top.rs", Tier::Warn);
        let expected = text.replace(
            "\"b/one.rs\"   # about b\n",
            "\"b/one.rs\",   # about b\n    \"top.rs\",\n",
        );
        assert_eq!(edited, expected);
        // Going back leaves the comments, and the comma that was added.
        let back = changed(&edited, "top.rs", Tier::Outside);
        assert_eq!(back, expected.replace("    \"top.rs\",\n", ""));

        let moved = changed(text, "a/one.rs", Tier::Generated);
        for comment in [
            "# why one\n",
            "# about one\n",
            "# about b\n",
            "[scope.a] # the core\n",
        ] {
            assert!(moved.contains(comment), "{moved}");
        }
        assert!(
            moved.contains("generated = [\"a/one.rs\"]  # none\n"),
            "{moved}"
        );
        assert!(!moved.contains("'a/one.rs'"), "{moved}");

        let locked = changed(text, "b/", Tier::Locked);
        assert_eq!(locked, format!("{text}\n[scope.b]\npaths = [\"b/**\"]\n"));

        let crlf = text.replace('\n', "\r\n");
        let edited = changed(&crlf, "b/", Tier::Locked);
        assert_eq!(edited, locked.replace('\n', "\r\n"));
        assert!(
            refused(
                &format!("{text}\r\n[scope.x]\r\npaths = []"),
                "b/",
                Tier::Warn
            )
            .contains("line ends")
        );
    }

    #[test]
    fn patterns_on_one_line_stay_on_it() {
        let text = "warn = ['a/one.rs', 'b/one.rs']\n";
        assert_eq!(
            changed(text, "a/one.rs", Tier::Outside),
            "warn = ['b/one.rs']\n"
        );
        assert_eq!(
            changed(text, "b/one.rs", Tier::Outside),
            "warn = ['a/one.rs']\n"
        );
        assert_eq!(
            changed(text, "top.rs", Tier::Warn),
            "warn = ['a/one.rs', 'b/one.rs', \"top.rs\"]\n"
        );
        // Without a comma at the end, the bracket keeps its own line.
        let text = "warn = [\n    'a/one.rs',\n    'b/one.rs'\n]\n";
        let edited = changed(text, "b/one.rs", Tier::Outside);
        assert_eq!(
            edited,
            "warn = [\n    'a/one.rs',\n]\n".replace(",\n]", "\n]")
        );
    }

    #[test]
    fn scopes_can_be_written_in_any_way() {
        for text in [
            "scope = { a = { paths = ['a/**'] } }\n",
            "scope.a.paths = ['a/**']\n",
            "[scope]\na = { paths = ['a/**'] }\n",
            "[scope.a]\npaths = ['a/**']",
        ] {
            let edited = changed(text, "a/one.rs", Tier::Outside);
            let config = Config::parse(&edited).unwrap();
            assert_eq!(config.tier("a/one.rs"), Tier::Outside, "{edited}");
            let edited = changed(&edited, "b/one.rs", Tier::Locked);
            let config = Config::parse(&edited).unwrap();
            assert_eq!(config.tier("b/one.rs"), Tier::Locked, "{edited}");
            assert_eq!(config.tier("a/sub/two.rs"), Tier::Locked, "{edited}");
        }
    }

    #[test]
    fn a_pattern_somebody_wrote_is_named_and_not_changed() {
        let text = "warn = ['a/*.rs']\ngenerated = ['**/two.rs']\n[scope.a]\npaths = ['a/**']\nignore = ['a/*.toml']";
        let said = refused(text, "a/one.rs", Tier::Locked);
        assert!(said.contains("`a/*.rs` under `warn`"), "{said}");
        let said = refused(text, "a/one.rs", Tier::Outside);
        assert!(said.contains("`a/*.rs` under `warn`"), "{said}");
        let said = refused(text, "a/sub/two.rs", Tier::Warn);
        assert!(said.contains("`**/two.rs` under `generated`"), "{said}");
        // The only file in the folder is held.
        assert!(change(text, "a/sub/", Tier::Warn).is_err());
        let said = refused(text, "a/Cargo.toml", Tier::Locked);
        assert!(
            said.contains("`a/*.toml` under `ignore` of scope `a`"),
            "{said}"
        );
        // One that covers all of a folder stands in the way of any new file there.
        let said = refused("warn = ['a/**/*']", "a/", Tier::Locked);
        assert!(said.contains("`a/**/*` under `warn`"), "{said}");
    }

    #[test]
    fn a_folder_leaves_narrower_patterns_alone_and_says_so() {
        let change = change("warn = ['**/Cargo.toml']", "a/", Tier::Locked).unwrap();
        let moved: Vec<&str> = change
            .moved
            .iter()
            .map(|(file, ..)| file.as_str())
            .collect();
        assert_eq!(moved, ["a/one.rs", "a/sub/two.rs", "a/gone.rs"]);
        let holder = "`**/Cargo.toml` under `warn`".to_owned();
        assert_eq!(
            change.kept,
            [("a/Cargo.toml".to_owned(), Tier::Warn, holder)]
        );
        let rows: Vec<String> = change.rows().into_iter().map(|(_, row)| row).collect();
        let rows = rows.join("\n");
        assert!(rows.contains("+paths = [\"a/**\"]"), "{rows}");
        assert!(rows.contains("  a/one.rs  outside -> locked"), "{rows}");
    }

    #[test]
    fn a_scope_is_not_left_without_a_file() {
        let text = "[scope.a]\npaths = ['a/one.rs']";
        let said = refused(text, "a/one.rs", Tier::Outside);
        assert!(said.contains("scope `a` would match no file"), "{said}");
        // Nor is one made for a file that is gone.
        let text = "warn = ['a/gone.rs']";
        let said = refused(text, "a/gone.rs", Tier::Locked);
        assert!(said.contains("new scope `a` would match no file"), "{said}");
        // One that has other files can take it.
        let text = format!("{text}\n[scope.a]\npaths = ['a/one.rs']");
        let edited = changed(&text, "a/gone.rs", Tier::Locked);
        assert!(edited.contains("['a/one.rs', \"a/gone.rs\"]"), "{edited}");
        // The same scope without a file before is not this edit's doing.
        let text = "[scope.x]\npaths = ['x/**']";
        assert!(change(text, "b/one.rs", Tier::Warn).is_ok());
        assert!(refused(text, CONFIG, Tier::Warn).contains("always locked"));
    }

    #[test]
    fn tiers() {
        let config = Config::parse(
            "warn = ['**/Cargo.*', '.countersign/*']\ngenerated = ['**/*.lock', '.countersign/*']\n[scope.a]\npaths = ['a/**']\nignore = ['a/*.md']",
        )
        .unwrap();
        assert_eq!(config.tier("a/src/new.rs"), Tier::Locked);
        assert_eq!(config.tier("a/README.md"), Tier::Outside);
        assert_eq!(config.tier("a/docs/README.md"), Tier::Locked);
        assert_eq!(config.tier("a/Cargo.toml"), Tier::Warn);
        assert_eq!(config.tier("a/Cargo.lock"), Tier::Generated);
        assert_eq!(config.tier("b/src/lib.rs"), Tier::Outside);
        assert_eq!(config.tier(SIGNERS), Tier::Locked);
    }

    #[test]
    fn starter_parses_and_typos_do_not() {
        assert!(Config::parse(&starter(&[])).is_ok());
        assert!(Config::parse("[scope.a]\npath = ['a/**']").is_err());
    }

    #[test]
    fn starter_lists_only_what_is_present() {
        let none = starter(&["src/lib.rs".to_owned(), "notCargo.lock".to_owned()]);
        assert!(none.contains("\nwarn = []\n") && none.contains("\ngenerated = []\n"));

        let paths = ["go.mod", "go.sum", "web/package.json", "web/pnpm-lock.yaml"];
        let text = starter(&paths.map(str::to_owned));
        assert!(!text.contains("Cargo"), "{text}");
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.tier("go.mod"), Tier::Warn);
        assert_eq!(config.tier("go.sum"), Tier::Generated);
        assert_eq!(config.tier("web/package.json"), Tier::Warn);
        assert_eq!(config.tier("other/pnpm-lock.yaml"), Tier::Generated);
        assert_eq!(config.tier("web/index.js"), Tier::Outside);
    }

    #[test]
    fn manifests_that_are_programs_are_not_listed() {
        let programs = [
            "Gemfile",
            "MODULE.bazel",
            "Package.swift",
            "Podfile",
            "build.gradle",
            "mix.exs",
            "setup.py",
        ];
        assert_eq!(starter(&programs.map(str::to_owned)), starter(&[]));
    }

    #[test]
    fn every_known_name_gets_its_tier() {
        let names = [MANIFESTS, LOCK_FILES].concat();
        let paths: Vec<String> = names.iter().map(|name| format!("a/{name}")).collect();
        let config = Config::parse(&starter(&paths)).unwrap();
        for name in MANIFESTS {
            assert_eq!(config.tier(name), Tier::Warn, "{name}");
        }
        for name in LOCK_FILES {
            assert_eq!(config.tier(name), Tier::Generated, "{name}");
        }
    }

    #[test]
    fn signers_ignore_comments_and_refuse_whole_keys() {
        let signers = parse_signers("# who\nSHA256:abc  octocat\n\n").unwrap();
        assert_eq!(signers["SHA256:abc"], "octocat");
        assert!(parse_signers("ssh-ed25519 AAAA octocat").is_err());
    }
}
