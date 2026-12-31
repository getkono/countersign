//! `.countersign/config.toml` and `.countersign/signers`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::preview::visible_line;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    Locked,
    Warn,
    /// Written by a tool and reviewed by other means, even inside a scope.
    Generated,
    Outside,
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
