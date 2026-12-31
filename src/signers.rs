//! `.countersign/signers.toml`: who may sign, and for what.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::Deserialize;

use crate::config::{CONFIG, SIGNERS, from_toml, quoted};
use crate::preview::visible_line;
use crate::record::{Frozen, Record};

/// One person, by the name of their table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    #[serde(default)]
    pub keys: Vec<String>,
    /// Keys that sign nothing new.
    #[serde(default)]
    pub retired: Vec<String>,
    /// The areas they may sign for, instead of everything.
    pub only: Option<Vec<String>>,
}

/// Everybody on the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signers {
    people: BTreeMap<String, Signer>,
    /// Whose each key is, and whether it is retired.
    keys: BTreeMap<String, (String, bool)>,
}

impl Signers {
    pub fn parse(text: &str) -> Result<Self> {
        Self::read(text).map_err(|err| err.context(format!("invalid {SIGNERS}")))
    }

    /// The list `init` writes.
    pub fn starter(user: &str, key: &str) -> String {
        format!(
            "\
# Who may sign. A change here counts once somebody without `only` who was on the list signed it.
#   keys     fingerprints, from `ssh-keygen -lf KEY`
#   retired  keys that sign nothing new; what they signed before still counts
#   only     areas from config.toml they may sign for, instead of everything
[{}]
keys = [\"{key}\"]
",
            quoted(user)
        )
    }

    fn read(text: &str) -> Result<Self> {
        Self::new(from_toml(text)?)
    }

    pub(crate) fn new(people: BTreeMap<String, Signer>) -> Result<Self> {
        let mut keys = BTreeMap::new();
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
                if !key.starts_with("SHA256:") {
                    let key = visible_line(key);
                    bail!("`{shown}`: expected a key like `SHA256:<fingerprint>`, found `{key}`");
                }
                if keys.insert(key.clone(), (name.clone(), retired)).is_some() {
                    bail!("the key {} is on the list twice", visible_line(key));
                }
            }
        }
        let new = Self { people, keys };
        if !new.keys.keys().any(|key| new.governs(key)) {
            bail!(
                "nobody could change it again: somebody needs a key in `keys`, and no `only` beside it"
            );
        }
        Ok(new)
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
}

impl Roll {
    /// The first list, or one that nobody has approved yet.
    pub fn new(signers: Signers, frozen: &[Frozen]) -> Self {
        Self::default().then(signers, frozen)
    }

    /// The list that comes after this one, with what the record that approved it says.
    pub fn then(&self, signers: Signers, said: &[Frozen]) -> Self {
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
        }
    }

    /// Whether `record` can approve anything.
    pub fn counts(&self, record: &Record) -> bool {
        self.refusal(record).is_none()
    }

    /// Why `record` can approve nothing, if so.
    pub fn refusal(&self, record: &Record) -> Option<String> {
        let key = &record.key;
        if !record.is_strong() {
            let algorithm = visible_line(&record.algorithm);
            return Some(format!("signed with {algorithm}, which is not accepted"));
        }
        if self.signers.is_active(key) {
            return None;
        }
        let Some(frozen) = self.frozen.get(key) else {
            return Some(format!("{key} may not sign"));
        };
        let kept = frozen.contains(&record.digest);
        (!kept).then(|| format!("{key} is retired, and this was not there when it was"))
    }

    /// Whether `record` can approve `path`, which is in `area`.
    pub fn approves(&self, record: &Record, path: &str, area: Option<&str>) -> bool {
        self.counts(record) && self.signers.reaches(&record.key, path, area)
    }

    /// What to say in a record that approves `next`: for each key it retires, the ones of `records` that
    /// count now.
    pub fn freeze(&self, next: &Signers, records: &[Record]) -> Vec<Frozen> {
        let retired = next.keys.iter().filter(|(_, (_, retired))| *retired);
        retired
            .filter(|(key, _)| !self.frozen.contains_key(*key))
            .map(|(key, _)| {
                let theirs = records.iter().filter(|record| record.key == *key);
                let theirs = theirs.filter(|record| self.counts(record));
                Frozen {
                    key: key.clone(),
                    records: theirs.map(|record| record.digest.clone()).collect(),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> String {
        format!("{:#}", Signers::parse(text).unwrap_err())
    }

    #[test]
    fn a_list_says_who_may_sign_for_what() {
        let text = "[ann]\nkeys = ['SHA256:a']\nretired = ['SHA256:old']\n\
                    [ben]\nkeys = ['SHA256:b']\nonly = ['net']\n[cat]\nretired = ['SHA256:c']\n";
        let list = Signers::parse(text).unwrap();
        assert!(list.governs("SHA256:a") && !list.governs("SHA256:old"));
        assert!(list.is_active("SHA256:b") && !list.governs("SHA256:b"));
        assert_eq!(list.name("SHA256:old"), Some("ann"));
        assert!(list.reaches("SHA256:b", "x", Some("net")));
        assert!(!list.reaches("SHA256:b", "x", None) && !list.reaches("SHA256:b", "x", Some("a")));
        assert!(!list.reaches("SHA256:b", CONFIG, Some("net")));
        assert!(!list.reaches("SHA256:none", "x", Some("net")));
        assert_eq!(list.who("x", Some("net")), ["ann", "ben"]);
        assert_eq!(list.who(SIGNERS, None), ["ann"]);
    }

    #[test]
    fn a_list_that_makes_no_sense_is_refused() {
        for (text, why) in [
            ("", "nobody could change it"),
            (
                "[a]\nkeys = ['SHA256:a']\nonly = ['x']\n",
                "nobody could change it",
            ),
            ("[a]\nretired = ['SHA256:a']\n", "nobody could change it"),
            ("[a]\nkeys = ['ssh-ed25519 AAAA']\n", "expected a key like"),
            (
                "[a]\nkeys = ['SHA256:a']\n[b]\nretired = ['SHA256:a']\n",
                "twice",
            ),
            ("[a]\nkeys = ['SHA256:a']\nonly = []\n", "names no area"),
            ("[a]\nkey = ['SHA256:a']\n", "unknown field"),
            ("SHA256:abc  octocat\n", "TOML parse error"),
        ] {
            let said = refused(text);
            assert!(said.contains(why), "{text}: {said}");
        }
    }
}
