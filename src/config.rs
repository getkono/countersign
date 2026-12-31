//! `.countersign/config.toml` and `.countersign/signers`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::preview::{visible_line, visible_path};

mod edit;

pub use edit::{Change, Paths, Row, effects, plan};

pub const CONFIG: &str = ".countersign/config.toml";
pub const SIGNERS: &str = ".countersign/signers";
pub const RECORDS: &str = ".countersign/records";

/// The config format read and written here.
const VERSION: i64 = 1;

/// Names of data files in which people declare dependencies. One written in a programming language,
/// like `setup.py` or `Gemfile`, is code its tool runs, so it is left out, as is a name with other
/// common uses: what is not listed here has the tier of its folder.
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

/// The config `init` writes: what is at the top of the repository now is open, and the manifests and lock
/// files among `paths` are listed by name. Whatever comes to the top later is not decided, so it blocks.
pub fn starter(paths: &[String]) -> String {
    let present: BTreeSet<&str> = paths
        .iter()
        .filter_map(|path| path.rsplit('/').next())
        .collect();
    let mut text = r#"# What a person must have read before a release. Changes here need a signature too.
#
# The nearest entry decides, whatever the order: a file itself, then `**/name`, then the deepest folder.
#   locked     a person must audit it before a release
#   warn       reported when it changes, never blocks
#   generated  written by a tool, never signed: review the dependencies it pins instead
#   open       nobody has to read it
# A file that no entry covers blocks a release until somebody decides.
version = 1

[files]
"#
    .to_owned();
    let mut add = |key: &str, tier: Tier| {
        let line = format!("{} = \"{tier}\"\n", edit::quoted(key));
        // A name that means something else as an entry is left for a person to decide.
        if Rule::new(key, tier).is_ok() {
            text.push_str(&line);
        }
    };
    for (names, tier) in [(MANIFESTS, Tier::Warn), (LOCK_FILES, Tier::Generated)] {
        for name in names.iter().filter(|name| present.contains(*name)) {
            add(&format!("**/{name}"), tier);
        }
    }
    let known = |path: &str| MANIFESTS.contains(&path) || LOCK_FILES.contains(&path);
    let top: BTreeSet<&str> = paths
        .iter()
        .map(|path| path.split_inclusive('/').next().unwrap_or(path))
        .filter(|top| *top != ".countersign/" && !known(top))
        .collect();
    for key in top {
        add(key, Tier::Open);
    }
    text
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(rename = "version")]
    _version: i64,
    #[serde(default)]
    files: BTreeMap<String, Tier>,
    #[serde(default)]
    areas: BTreeMap<String, Vec<String>>,
}

/// How much a file matters to a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// A person must audit it before a release
    Locked,
    /// Reported when it changes, but never blocks a release
    Warn,
    /// Written by a tool and reviewed by other means
    Generated,
    /// Nobody has to read it
    Open,
    /// No entry covers it, which blocks a release until somebody decides
    #[value(skip)]
    #[serde(skip)]
    Undecided,
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Locked => "locked",
            Self::Warn => "warn",
            Self::Generated => "generated",
            Self::Open => "open",
            Self::Undecided => "undecided",
        })
    }
}

impl Tier {
    /// Whether a person reads and signs files like this one.
    pub fn reviewed(self) -> bool {
        matches!(self, Self::Locked | Self::Warn)
    }
}

/// What an entry is about.
#[derive(Clone, Debug, PartialEq, Eq)]
enum About {
    File,
    /// Everything below a folder, which ends with `/` or, for the whole repository, is empty.
    Folder(String),
    /// Every file with this name, or with a name that ends like this, below a folder.
    Name {
        folder: String,
        name: String,
        is_end: bool,
    },
}

/// An entry of `[files]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub key: String,
    pub tier: Tier,
    about: About,
}

impl Rule {
    fn new(key: &str, tier: Tier) -> Result<Self> {
        Ok(Self {
            key: key.to_owned(),
            tier,
            about: about(key)?,
        })
    }

    fn covers(&self, path: &str) -> bool {
        match &self.about {
            About::File => self.key == path,
            About::Folder(folder) => path.starts_with(folder.as_str()),
            About::Name {
                folder,
                name,
                is_end,
            } => {
                let file = path.rsplit('/').next().unwrap_or(path);
                path.starts_with(folder.as_str())
                    && if *is_end {
                        file.ends_with(name.as_str())
                    } else {
                        file == name
                    }
            }
        }
    }

    /// The greatest of those that cover a path decides. No two of them are equal.
    fn weight(&self) -> (u8, usize, bool, usize) {
        match &self.about {
            About::File => (2, 0, false, 0),
            About::Name {
                folder,
                name,
                is_end,
            } => (1, folder.len(), !is_end, name.len()),
            About::Folder(folder) => (0, folder.len(), false, 0),
        }
    }
}

/// What a key says, which must be in the one form there is for it.
fn about(key: &str) -> Result<About> {
    let shown = visible_line(key);
    if key == "/" {
        return Ok(About::Folder(String::new()));
    }
    let path = key.strip_suffix('/').unwrap_or(key);
    if path.split('/').any(|part| ["", ".", ".."].contains(&part)) {
        bail!("`{shown}` is not a path from the top of the repository, like `src/` or `src/a.rs`");
    }
    if format!("{path}/").starts_with(".countersign/") {
        bail!("`{shown}`: {CONFIG} and {SIGNERS} are always locked");
    }
    let parts: Vec<&str> = path.split('/').collect();
    let Some(at) = parts.iter().position(|part| *part == "**") else {
        return Ok(if key.ends_with('/') {
            About::Folder(key.to_owned())
        } else {
            About::File
        });
    };
    let folder: String = parts[..at].iter().map(|part| format!("{part}/")).collect();
    let [name] = parts[at + 1..] else {
        let better = if folder.is_empty() { "/" } else { &folder };
        bail!(
            "`{shown}`: only the name of a file can follow `**/`. Write `{}` for a whole folder",
            visible_line(better)
        );
    };
    if key.ends_with('/') {
        bail!("`{shown}`: only the name of a file can follow `**/`, not a folder");
    }
    let end = name.strip_prefix('*');
    if end.unwrap_or(name).contains('*') || end.is_some_and(|end| !end.starts_with('.')) {
        bail!("`{shown}`: after `**/` comes a whole name, or `*.` and how it ends");
    }
    Ok(About::Name {
        folder,
        name: end.unwrap_or(name).to_owned(),
        is_end: end.is_some(),
    })
}

/// Which files matter how much, and which area each belongs to.
#[derive(Default)]
pub struct Config {
    /// The one that decides comes first.
    rules: Vec<Rule>,
    /// Each path with the name of its area, the nearest first.
    areas: Vec<(String, About, String)>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        Self::read(text).with_context(|| format!("invalid {CONFIG}"))
    }

    fn read(text: &str) -> Result<Self> {
        let table: toml::Table = from_toml(text)?;
        match table.get("version").map(toml::Value::as_integer) {
            Some(Some(VERSION)) => {}
            Some(Some(version)) => {
                bail!("format {version}; this countersign is too old to read it")
            }
            _ => bail!(
                "it has no `version = {VERSION}`. Since 0.1.0-rc.5 it says that, and has one table \
                 `[files]` with entries like `\"src/\" = \"locked\"` in place of `base`, `warn`, \
                 `generated` and `[scope]`. The README shows how to write yours again"
            ),
        }
        let raw: Raw = from_toml(text)?;
        let rules = raw.files.iter();
        let rules = rules.map(|(key, tier)| Rule::new(key, *tier));
        let mut rules = rules.collect::<Result<Vec<_>>>()?;
        rules.sort_by_key(|rule| std::cmp::Reverse(rule.weight()));
        let mut areas: Vec<(String, About, String)> = Vec::new();
        for (name, keys) in raw.areas {
            for key in keys {
                let about = about(&key)?;
                let shown = visible_line(&key);
                if matches!(about, About::Name { .. }) {
                    bail!("`{shown}`: an area has folders and files, not names");
                }
                if let Some((_, _, other)) = areas.iter().find(|(had, ..)| *had == key) {
                    let (one, two) = (visible_line(other), visible_line(&name));
                    bail!("`{shown}` is in area `{one}` and again in area `{two}`");
                }
                areas.push((key, about, name.clone()));
            }
        }
        // A file is longer than every folder it is in.
        areas.sort_by_key(|(key, about, _)| {
            std::cmp::Reverse(match about {
                About::Folder(folder) => folder.len(),
                _ => key.len(),
            })
        });
        Ok(Self { rules, areas })
    }

    /// The entry that decides about `path`.
    pub fn rule(&self, path: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.covers(path))
    }

    pub fn tier(&self, path: &str) -> Tier {
        if path == CONFIG || path == SIGNERS {
            return Tier::Locked;
        }
        self.rule(path).map_or(Tier::Undecided, |rule| rule.tier)
    }

    /// The name of the area that `path` belongs to: the one that lists the nearest folder.
    pub fn area(&self, path: &str) -> Option<&str> {
        let covers = |(key, about, _): &&(String, About, String)| match about {
            About::Folder(folder) => path.starts_with(folder.as_str()),
            _ => key == path,
        };
        let control = path.starts_with(".countersign/");
        let found = self.areas.iter().find(covers).filter(|_| !control);
        found.map(|(.., name)| name.as_str())
    }

    /// The entries that cover none of `paths`.
    pub fn unused(&self, paths: &BTreeSet<&str>) -> Vec<&Rule> {
        let unused = |rule: &&Rule| !paths.iter().any(|path| rule.covers(path));
        let mut found: Vec<&Rule> = self.rules.iter().filter(unused).collect();
        found.sort_by(|a, b| a.key.cmp(&b.key));
        found
    }

    /// Who or what decides the tier of `path`, for a person.
    pub fn decided_by(&self, path: &str) -> String {
        if path.starts_with(".countersign/") {
            return "locked, always".to_owned();
        }
        match self.rule(path) {
            Some(rule) => format!("{} by `{}`", rule.tier, visible_line(&rule.key)),
            None => "undecided: no entry covers it".to_owned(),
        }
    }
}

/// Name whole folders where every file has the same thing said about it, and other files one by one.
///
/// `all` is every file, in any order, and what is said about it if anything. Beside each name is how many
/// files it stands for.
pub fn together<L: PartialEq + Clone>(all: &[(&str, Option<L>)]) -> Vec<(String, usize, L)> {
    let mut folders: BTreeMap<&str, (Option<&Option<L>>, usize)> = BTreeMap::new();
    let ends = |path: &str| -> Vec<usize> {
        let ends = path.match_indices('/').map(|(at, _)| at + 1);
        std::iter::once(0).chain(ends).collect()
    };
    for (path, said) in all {
        for end in ends(path) {
            let (same, count) = folders.entry(&path[..end]).or_insert((Some(said), 0));
            *count += 1;
            *same = same.filter(|same| *same == said);
        }
    }
    let mut found: BTreeMap<String, (usize, L)> = BTreeMap::new();
    for (path, said) in all {
        let Some(said) = said else { continue };
        let ends = ends(path).into_iter();
        let folder = ends
            .map(|end| &path[..end])
            .find(|folder| folders[folder].0.is_some());
        let (name, count) = match folder {
            Some("") => ("/", folders[""].1),
            Some(folder) => (folder, folders[folder].1),
            None => (*path, 1),
        };
        found.insert(name.to_owned(), (count, said.clone()));
    }
    let found = found.into_iter();
    found
        .map(|(name, (count, said))| (name, count, said))
        .collect()
}

/// A name that `together` gave, for a person.
pub fn shown_together(name: &str, count: usize) -> String {
    let shown = visible_path(name);
    match (name.ends_with('/'), count) {
        (false, _) => shown,
        (true, 1) => format!("{shown} (1 file)"),
        (true, _) => format!("{shown} ({count} files)"),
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

    fn config(files: &str) -> Config {
        Config::parse(&format!("version = 1\n[files]\n{files}")).unwrap()
    }

    fn refused(text: &str) -> String {
        let err = Config::parse(text).err().unwrap();
        format!("{err:#}")
    }

    #[test]
    fn the_nearest_entry_decides() {
        let config = config(
            r#"
"/" = "open"
"a/" = "locked"
"a/gen/" = "generated"
"a/gen/keep.rs" = "locked"
"**/Cargo.toml" = "warn"
"a/**/Cargo.toml" = "locked"
"**/*.rs" = "warn"
"**/*.pb.rs" = "generated"
"x*.md" = "locked"
"#,
        );
        for (path, tier) in [
            ("top.txt", Tier::Open),
            ("a/one.txt", Tier::Locked),
            ("ab/one.txt", Tier::Open),
            ("a/gen/two.txt", Tier::Generated),
            ("a/gen/keep.rs", Tier::Locked),
            ("Cargo.toml", Tier::Warn),
            ("b/Cargo.toml", Tier::Warn),
            ("a/gen/Cargo.toml", Tier::Locked),
            ("notCargo.toml", Tier::Open),
            ("a/one.rs", Tier::Warn),
            ("a/one.pb.rs", Tier::Generated),
            // Anywhere else a star is only a star.
            ("xy.md", Tier::Open),
            ("x*.md", Tier::Locked),
            (CONFIG, Tier::Locked),
            (SIGNERS, Tier::Locked),
        ] {
            assert_eq!(config.tier(path), tier, "{path}");
        }
    }

    #[test]
    fn what_no_entry_covers_is_undecided() {
        let config = config("'a/' = 'open'");
        assert_eq!(config.tier("a/x"), Tier::Open);
        assert_eq!(config.tier("b/x"), Tier::Undecided);
        assert_eq!(config.tier("a"), Tier::Undecided);
        assert_eq!(config.decided_by("a/x"), "open by `a/`");
        // It is not a word for the config.
        assert!(refused("version = 1\n[files]\n'a/' = 'undecided'").contains("unknown variant"));
    }

    #[test]
    fn exactly_one_entry_decides_in_any_order() {
        // Always the same numbers, so that a failure can be looked at again.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |end: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % end as u64) as usize
        };
        let folders = ["", "a/", "a/b/", "b/", "a/b/a/"];
        let names = ["a", "b", "a.x", "b.y.x", ".x", "*.x", "*.y.x"];
        let tiers = [Tier::Locked, Tier::Warn, Tier::Generated, Tier::Open];
        for _ in 0..3000 {
            let mut entries: BTreeMap<String, Tier> = BTreeMap::new();
            for _ in 0..1 + below(8) {
                let (folder, name) = (folders[below(5)], names[below(7)]);
                let key = match below(3) {
                    0 if folder.is_empty() => "/".to_owned(),
                    0 => folder.to_owned(),
                    1 => format!("{folder}{name}"),
                    _ => format!("{folder}**/{name}"),
                };
                entries.insert(key, tiers[below(4)]);
            }
            let line = |(key, tier): (&String, &Tier)| format!("'{key}' = '{tier}'\n");
            let forward: String = entries.iter().map(line).collect();
            let backward: String = entries.iter().rev().map(line).collect();
            let (one, two) = (config(&forward), config(&backward));
            for folder in folders {
                for name in &names[..5] {
                    let path = format!("{folder}{name}");
                    assert_eq!(one.rule(&path), two.rule(&path), "{path}\n{forward}");
                    let covering = one.rules.iter().filter(|rule| rule.covers(&path));
                    let mut weights: Vec<_> = covering.map(Rule::weight).collect();
                    let all = weights.len();
                    weights.dedup();
                    assert_eq!(weights.len(), all, "{path}\n{forward}");
                }
            }
        }
    }

    #[test]
    fn an_entry_with_no_clear_meaning_is_refused() {
        for (key, why) in [
            ("", "not a path"),
            ("/a/", "not a path"),
            ("./a", "not a path"),
            ("a/../b", "not a path"),
            ("a//b", "not a path"),
            ("a/**", "Write `a/`"),
            ("**", "Write `/`"),
            ("a/**/b/c", "Write `a/`"),
            ("a/**/b/", "not a folder"),
            ("**/a*b", "a whole name"),
            ("**/*", "a whole name"),
            ("**/*x", "a whole name"),
            (".countersign/", "always locked"),
            (SIGNERS, "always locked"),
        ] {
            let said = refused(&format!("version = 1\n[files]\n'{key}' = 'open'"));
            assert!(said.contains(why), "{key}: {said}");
        }
        assert!(refused("version = 1\n[file]\n").contains("unknown field"));
        assert!(refused("version = 2\n").contains("too old"));
        // What 0.1.0-rc.4 wrote.
        let said = refused("base = 'origin/master'\nwarn = []\n[scope.a]\npaths = ['a/**']\n");
        assert!(said.contains(r#"`"src/" = "locked"`"#), "{said}");
    }

    #[test]
    fn a_file_belongs_to_the_nearest_area() {
        let text = "version = 1\n[areas]\nall = ['/']\nnet = ['a/net/', 'b/one.rs']\ndeep = ['a/net/x/']\n";
        let config = Config::parse(text).unwrap();
        assert_eq!(config.area("top"), Some("all"));
        assert_eq!(config.area("a/net/one.rs"), Some("net"));
        assert_eq!(config.area("a/net/x/one.rs"), Some("deep"));
        assert_eq!(config.area("b/one.rs"), Some("net"));
        assert_eq!(config.area(CONFIG), None);
        let said = refused("version = 1\n[areas]\na = ['x/']\nb = ['x/']\n");
        assert!(said.contains("in area `a` and again in area `b`"), "{said}");
        let said = refused("version = 1\n[areas]\na = ['**/x']\n");
        assert!(said.contains("not names"), "{said}");
    }

    #[test]
    fn a_folder_stands_for_its_files_when_they_are_all_the_same() {
        let all = [
            ("a/b/1", Some('x')),
            ("a/b/2", Some('x')),
            ("a/c", Some('y')),
            ("d/e", None),
            ("f/g/1", Some('x')),
        ];
        let found = together(&all);
        let found: Vec<_> = found.iter().map(|(n, c, l)| (&n[..], *c, *l)).collect();
        assert_eq!(found, [("a/b/", 2, 'x'), ("a/c", 1, 'y'), ("f/", 1, 'x')]);
        assert_eq!(
            together(&[("a", Some(1)), ("b/c", Some(1))]),
            [("/".to_owned(), 2, 1)]
        );
    }

    #[test]
    fn starter_opens_what_is_there_and_lists_what_it_knows() {
        let paths = [
            "go.mod",
            "go.sum",
            "web/package.json",
            "web/index.js",
            "main.go",
            "odd\"name",
            "**/x",
            ".countersign/config.toml",
        ];
        let text = starter(&paths.map(str::to_owned));
        let config = Config::parse(&text).unwrap();
        for (path, tier) in [
            ("go.mod", Tier::Warn),
            ("go.sum", Tier::Generated),
            ("web/package.json", Tier::Warn),
            ("web/index.js", Tier::Open),
            ("main.go", Tier::Open),
            ("odd\"name", Tier::Open),
            ("new.go", Tier::Undecided),
            ("other/x", Tier::Undecided),
        ] {
            assert_eq!(config.tier(path), tier, "{path}\n{text}");
        }
        assert!(!text.contains("Cargo"), "{text}");
        assert!(Config::parse(&starter(&[])).is_ok());
    }

    #[test]
    fn manifests_that_are_programs_are_not_listed() {
        for name in [
            "Gemfile",
            "MODULE.bazel",
            "Package.swift",
            "build.gradle",
            "setup.py",
        ] {
            let config = Config::parse(&starter(&[format!("a/{name}")])).unwrap();
            assert_eq!(config.tier(&format!("b/{name}")), Tier::Undecided);
        }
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
