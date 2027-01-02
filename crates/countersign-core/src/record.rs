//! Signed records: one TOML file per review, with an SSH signature beside it.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::config::{LISTS, RECORDS, SIGNERS, from_toml};
use crate::git::{Entry, Repo, SUBMODULE, differ_in_kind, sha256};
use crate::key::{self, Checked, Signer};
use crate::parallel;
use crate::visible::{visible_line, visible_path};

/// Keeps a signature made for anything else from counting here.
const NAMESPACE: &str = "countersign";

/// The record format written here. Format 1, of 0.1.0-rc.4 and older, is read too.
const VERSION: u32 = 2;

/// The format of a record that vouches for others, or that names the SHA-256 of the list of signers before.
/// Nothing else needs it, so older versions still read the rest.
const ABOUT_SIGNERS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Audit,
    Waive,
    /// Takes back every audit and waiver of the content it names.
    Withdraw,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Audit => "audited",
            Self::Waive => "waived",
            Self::Withdraw => "withdrawn",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub path: String,
    pub mode: String,
    pub blob: String,
    /// Of the content, because a blob ID may be only a SHA-1. A submodule has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The audited blob this was compared with, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// The SHA-256 of that, only for the list of signers, where each change rests on the one before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha256: Option<String>,
}

impl Pin {
    /// Whether it says enough about the content to approve it.
    ///
    /// Records from 0.1.0-rc.2 do so only for a submodule, whose pin has not changed since.
    pub fn is_whole(&self) -> bool {
        self.sha256.is_some() || self.mode == SUBMODULE
    }

    /// Whether `entry` has the content this names, under any mode.
    pub fn holds(&self, entry: &Entry) -> bool {
        self.is_content(&entry.blob, entry.sha256.as_deref())
    }

    /// Whether the content this names is the one with this blob ID and SHA-256.
    ///
    /// Both must match. Where the repository moved to another kind of blob ID since, only the SHA-256 can. A
    /// submodule has none, so nothing tells whether it is the same one.
    pub(crate) fn is_content(&self, blob: &str, sha256: Option<&str>) -> bool {
        let same = self.sha256.as_deref() == sha256;
        if differ_in_kind(&self.blob, blob) {
            same && sha256.is_some()
        } else {
            same && self.blob == blob
        }
    }

    /// Whether this is what `later` says it was compared with.
    pub(crate) fn is_base_of(&self, later: &Self) -> bool {
        let Some(base) = &later.base else {
            return false;
        };
        match &later.base_sha256 {
            Some(sha256) => self.is_content(base, Some(sha256)),
            // Older records have only the blob ID.
            None => self.blob == *base,
        }
    }

    /// The content this names, as this clone has it under whatever ID. Nothing checks that it is what was signed.
    pub fn content(&self, repo: &Repo) -> Result<Vec<u8>> {
        let named = self.sha256.as_deref();
        if let Some(named) = named.filter(|_| self.path == SIGNERS) {
            if let Ok(bytes) = repo.blob(&self.blob) {
                return Ok(bytes);
            }
            // The copy has the same content, and to read it is much faster than to search the history.
            let copy = repo.on_disk(&copy_of_list(named)).ok().flatten();
            if let Some(bytes) = copy.filter(|bytes| sha256(bytes) == named) {
                return Ok(bytes);
            }
        }
        repo.content(&self.path, &self.blob, named)
    }
}

/// A path the signer saw was gone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    pub path: String,
    /// The recorded blob that was there, as the signer was shown it.
    pub base: String,
}

/// The records of a key that still count after the list of signers retired it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frozen {
    pub key: String,
    /// The SHA-256 of each.
    pub records: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub version: u32,
    /// The ID in the list of signers of the repository it is for. Format 1 has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    pub kind: Kind,
    pub created: jiff::Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "file", default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Pin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<Removal>,
    /// Only where the list of signers is approved, for each key it retires.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frozen: Vec<Frozen>,
    /// Only where the list of signers is approved: the SHA-256 of earlier records, by kinds of key that end
    /// sooner than that of this one. They go on counting when such a kind no longer counts by itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vouched: Vec<String>,
}

impl Body {
    pub fn new(
        repository: &str,
        kind: Kind,
        reason: Option<String>,
        files: Vec<Pin>,
        removed: Vec<Removal>,
    ) -> Self {
        let names_base = files.iter().any(|pin| pin.base_sha256.is_some());
        Self {
            version: if names_base { ABOUT_SIGNERS } else { VERSION },
            repository: Some(repository.to_owned()),
            kind,
            created: jiff::Timestamp::now(),
            reason,
            files,
            removed,
            frozen: Vec::new(),
            vouched: Vec::new(),
        }
    }

    /// The same, vouching for the records with these SHA-256.
    pub fn vouching(mut self, records: Vec<String>) -> Self {
        if !records.is_empty() {
            self.version = ABOUT_SIGNERS;
            self.vouched = records;
        }
        self
    }

    /// Whether it approves the list of signers.
    pub fn is_about_signers(&self) -> bool {
        self.kind == Kind::Audit && self.files.iter().any(|pin| pin.path == SIGNERS)
    }

    /// What is signed, which is the file as it is.
    fn text(&self) -> Result<String> {
        Ok(toml::to_string(self)?)
    }

    /// The SHA-256 of what is signed.
    pub fn digest(&self) -> Result<String> {
        Ok(sha256(self.text()?.as_bytes()))
    }

    /// Dated later than `earlier`, however far behind this clock runs.
    pub fn after(mut self, earlier: Option<jiff::Timestamp>) -> Self {
        if let Some(earlier) = earlier {
            // Nothing is later than the last timestamp there is. `load` settles that tie.
            let next = earlier.checked_add(jiff::SignedDuration::from_nanos(1));
            self.created = self.created.max(next.unwrap_or(earlier));
        }
        self
    }
}

/// A record whose signature is valid. Whether its key is allowed is decided later.
#[derive(Clone, Debug)]
pub struct Record {
    pub id: String,
    /// The fingerprint of the key that signed it.
    pub key: String,
    /// The last day on which keys of that kind sign.
    pub lasts: Date,
    /// Whether it counts only when a signature of another kind vouches for it.
    pub needs_vouching: bool,
    /// The SHA-256 of what was signed.
    pub digest: String,
    pub body: Body,
}

/// Every validly signed record, oldest first, and a line for each one that cannot be read or believed.
pub fn load(repo: &Repo) -> Result<(Vec<Record>, Vec<String>)> {
    let dir = repo.root.join(RECORDS);
    let (mut records, mut broken) = (Vec::new(), Vec::new());
    if !dir.is_dir() {
        return Ok((records, broken));
    }
    let mut paths = Vec::new();
    for file in fs::read_dir(&dir)? {
        let path = file?.path();
        if path.extension().is_some_and(|ext| ext == "toml") {
            paths.push(path);
        }
    }
    // Checking signatures is nearly all of the time this takes.
    for read in parallel::map(&paths, || (), |(), path| read(path))? {
        match read {
            Ok(record) => records.push(record),
            Err(why) => broken.push(why),
        }
    }
    records.sort_by_cached_key(order);
    Ok((records, broken))
}

/// What to sort records by to have the oldest first.
pub(crate) fn order(record: &Record) -> (jiff::Timestamp, bool, String) {
    // At the same instant a withdrawal is last, so that a tie blocks.
    let withdraws = record.body.kind == Kind::Withdraw;
    (record.body.created, withdraws, record.id.clone())
}

/// The record at `path`, or a line that says why it cannot be read or believed.
fn read(path: &Path) -> Result<std::result::Result<Record, String>> {
    let id = path.file_stem().unwrap_or_default().to_string_lossy();
    let sig = path.with_extension("toml.sig");
    let sig = match fs::read(&sig) {
        Ok(sig) => Some(sig),
        Err(_) if !sig.is_file() => None,
        Err(err) => return Err(err).with_context(|| format!("could not read {}", sig.display())),
    };
    judge(&id, &fs::read(path)?, sig.as_deref())
}

/// The record `id` with the content `bytes` and the signature `sig`, or a line that says why it cannot be read
/// or believed.
///
/// An error when that is unknown, because a later version may know more.
pub(crate) fn judge(
    id: &str,
    bytes: &[u8],
    sig: Option<&[u8]>,
) -> Result<std::result::Result<Record, String>> {
    let shown = visible_path(id);
    let key = match sig.map(|sig| key::check(NAMESPACE, bytes, sig)) {
        Some(Checked::Good(key)) => key,
        Some(Checked::Unknown(kind)) => bail!(
            "record {shown} is signed with {}, which countersign {} cannot verify. A newer version may. If \
             there is none, nobody can, so delete the record",
            visible_line(&kind),
            env!("CARGO_PKG_VERSION")
        ),
        Some(Checked::Wrong) | None => {
            return Ok(Err(format!("record {shown}: missing or invalid signature")));
        }
    };
    match parse(bytes) {
        Ok(Parsed::Body(body)) => Ok(Ok(Record {
            id: id.to_owned(),
            key: key.fingerprint().to_owned(),
            lasts: key.rule().map_or(Date::MIN, |kind| kind.last),
            needs_vouching: !key.counts_alone(),
            digest: sha256(bytes),
            body,
        })),
        Ok(Parsed::Newer(version)) => {
            bail!("record {shown} is format {version}; this countersign is too old to read it")
        }
        Err(err) => Ok(Err(format!("record {shown}: {err}"))),
    }
}

enum Parsed {
    Body(Body),
    /// Written in this other format, so nothing else in it can be understood.
    Newer(u32),
}

/// The format comes first: a later one may hold fields and kinds that do not parse here.
fn parse(bytes: &[u8]) -> Result<Parsed> {
    #[derive(Deserialize)]
    struct Format {
        version: u32,
    }
    let text = std::str::from_utf8(bytes)?;
    let Format { version } = from_toml(text)?;
    if !(1..=ABOUT_SIGNERS).contains(&version) {
        return Ok(Parsed::Newer(version));
    }
    let body: Body = from_toml(text)?;
    if body.repository.is_some() != (version > 1) {
        bail!("a record names its repository from format {VERSION} on, and not before");
    }
    if body.kind == Kind::Withdraw {
        let says_why = body
            .reason
            .as_ref()
            .is_some_and(|why| !why.trim().is_empty());
        if body.files.is_empty() || !body.removed.is_empty() || !says_why {
            bail!("a withdrawal must name the content it takes back, and only that, with a reason");
        }
    }
    if !body.frozen.is_empty() && !body.is_about_signers() {
        bail!("only an audit of {SIGNERS} can say what still counts of a retired key");
    }
    if !body.vouched.is_empty() && !(body.is_about_signers() && version == ABOUT_SIGNERS) {
        bail!("only an audit of {SIGNERS} of format {ABOUT_SIGNERS} can vouch for other records");
    }
    let mut named = body.files.iter().filter(|pin| pin.base_sha256.is_some());
    if named.any(|pin| pin.path != SIGNERS || pin.base.is_none() || version != ABOUT_SIGNERS) {
        bail!(
            "only {SIGNERS} in format {ABOUT_SIGNERS} names the SHA-256 of what was before, beside its blob ID"
        );
    }
    Ok(Parsed::Body(body))
}

/// Write `body` and sign it with `key`. Returns the record's id.
///
/// Somebody may be asked for a passphrase or a touch, so the terminal must be in its normal state.
pub fn sign(
    repo: &Repo,
    key: &Path,
    body: &Body,
    allowed: impl Fn(&str) -> bool,
) -> Result<String> {
    // Before anything is written, as a record without a signature blocks.
    let mut signer = Signer::find(repo, key)?;
    let dir = repo.root.join(RECORDS);
    fs::create_dir_all(&dir)?;
    let text = body.text()?;
    let digest = fnv(text.as_bytes());
    let id = format!("{}-{digest:016x}", body.created.strftime("%Y%m%dT%H%M%SZ"));
    let path = dir.join(format!("{id}.toml"));
    let sig = dir.join(format!("{id}.toml.sig"));
    let kept = keep_list(repo, body)?;
    fs::write(&path, &text)?;

    let signed = signer.sign(NAMESPACE, &path).and_then(|signer| {
        if !allowed(signer.fingerprint()) {
            bail!("{} may not sign this, by {SIGNERS}", signer.fingerprint());
        }
        Ok(())
    });
    if let Err(err) = signed {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&sig);
        if let Some(kept) = kept {
            let _ = fs::remove_file(kept);
        }
        return Err(err);
    }
    Ok(id)
}

/// Keep a copy of the list of signers that `body` approves, as every later change is checked against it.
///
/// Once committed the copy has the same blob ID as the list, so git finds it by that even when the commit with the
/// list is gone. Where blob IDs are of another kind since, it is found by its name. Returns where it is, when it is
/// new.
fn keep_list(repo: &Repo, body: &Body) -> Result<Option<PathBuf>> {
    let mut pins = body.files.iter().filter(|_| body.kind == Kind::Audit);
    let Some(pin) = pins.find(|pin| pin.path == SIGNERS) else {
        return Ok(None);
    };
    let bytes = fs::read(repo.root.join(SIGNERS))?;
    let digest = sha256(&bytes);
    if pin.sha256.as_ref() != Some(&digest) {
        bail!("{SIGNERS} changed in the meantime; nothing was signed");
    }
    let path = repo.root.join(copy_of_list(&digest));
    if path.exists() {
        return Ok(None);
    }
    fs::create_dir_all(repo.root.join(LISTS))?;
    fs::write(&path, bytes)?;
    Ok(Some(path))
}

/// Where the copy of the list of signers with this SHA-256 is.
fn copy_of_list(sha256: &str) -> String {
    format!("{LISTS}/{sha256}.toml")
}

/// FNV-1a. Only keeps two file names apart; the signature is what protects a record.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}
