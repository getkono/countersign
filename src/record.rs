//! Signed records: one TOML file per review, with an SSH signature beside it.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::{LISTS, RECORDS, SIGNERS, from_toml};
use crate::git::{Entry, Repo, SUBMODULE, sha256};
use crate::parallel;
use crate::preview::{visible_line, visible_path};

/// Keeps a signature made for anything else from counting here.
const NAMESPACE: &str = "countersign";

/// The record format written here. Format 1, of 0.1.0-rc.4 and older, is read too.
const VERSION: u32 = 2;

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
        self.blob == entry.blob && self.sha256 == entry.sha256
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
}

impl Body {
    pub fn new(
        repository: &str,
        kind: Kind,
        reason: Option<String>,
        files: Vec<Pin>,
        removed: Vec<Removal>,
    ) -> Self {
        Self {
            version: VERSION,
            repository: Some(repository.to_owned()),
            kind,
            created: jiff::Timestamp::now(),
            reason,
            files,
            removed,
            frozen: Vec::new(),
        }
    }

    /// What is signed, which is the file as it is.
    fn text(&self) -> Result<String> {
        Ok(toml::to_string(self)?)
    }

    /// The SHA-256 of what is signed.
    pub(crate) fn digest(&self) -> Result<String> {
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
    pub key: String,
    /// The kind of the key, as OpenSSH names it.
    pub algorithm: String,
    /// The SHA-256 of what was signed.
    pub digest: String,
    pub body: Body,
}

/// Whether keys of this kind are too old to count. Any other kind that `ssh-keygen` verifies does, so a new one
/// needs no change here. A certificate is named after the key in it, like `RSA-CERT`.
fn is_old(algorithm: &str) -> bool {
    matches!(algorithm.split('-').next(), Some("RSA" | "DSA"))
}

impl Record {
    /// Whether its key is of a kind that counts here.
    pub fn is_strong(&self) -> bool {
        !is_old(&self.algorithm)
    }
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
    // Checking a signature runs a program, which is nearly all of the time this takes.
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
    judge(&id, &fs::read(path)?, &path.with_extension("toml.sig"))
}

/// The record `id` with the content `bytes` and the signature in the file `sig`, or a line that says why
/// it cannot be read or believed.
pub(crate) fn judge(
    id: &str,
    bytes: &[u8],
    sig: &Path,
) -> Result<std::result::Result<Record, String>> {
    let shown = visible_path(id);
    let Some(Key { algorithm, key }) = verify(bytes, sig)? else {
        return Ok(Err(format!("record {shown}: missing or invalid signature")));
    };
    match parse(bytes) {
        Ok(Parsed::Body(body)) => Ok(Ok(Record {
            id: id.to_owned(),
            key,
            algorithm,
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
    if !(1..=VERSION).contains(&version) {
        return Ok(Parsed::Newer(version));
    }
    let body: Body = from_toml(text)?;
    if body.repository.is_some() != (version > 1) {
        bail!("a record of format {VERSION} names its repository, and one of format 1 does not");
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
    let is_about_signers =
        body.kind == Kind::Audit && body.files.iter().any(|pin| pin.path == SIGNERS);
    if !body.frozen.is_empty() && !is_about_signers {
        bail!("only an audit of {SIGNERS} can say what still counts of a retired key");
    }
    Ok(Parsed::Body(body))
}

/// Write `body` and sign it with `key`. Returns the record's id.
///
/// `ssh-keygen` may ask for a passphrase or a touch, so the terminal must be in its normal state.
pub fn sign(
    repo: &Repo,
    key: &Path,
    body: &Body,
    allowed: impl Fn(&str) -> bool,
) -> Result<String> {
    let dir = repo.root.join(RECORDS);
    fs::create_dir_all(&dir)?;
    let text = body.text()?;
    let digest = fnv(text.as_bytes());
    let id = format!("{}-{digest:016x}", body.created.strftime("%Y%m%dT%H%M%SZ"));
    let path = dir.join(format!("{id}.toml"));
    let sig = dir.join(format!("{id}.toml.sig"));
    let kept = keep_list(repo, body)?;
    fs::write(&path, &text)?;

    let signed = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"])
        .arg(key)
        .arg(&path)
        .status()
        .context("could not run ssh-keygen")
        .and_then(|status| {
            if !status.success() {
                bail!("ssh-keygen did not sign the record");
            }
            match verify(text.as_bytes(), &sig)? {
                Some(Key { key, .. }) if allowed(&key) => Ok(()),
                Some(Key { key, .. }) => bail!("{key} may not sign this, by {SIGNERS}"),
                None => bail!("ssh-keygen wrote a signature that does not verify"),
            }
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
/// Nothing reads the copy. Once committed it has the same blob ID as the list, so git finds it by that even when
/// the commit with the list is gone. Returns where it is, when it is new.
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
    let path = repo.root.join(LISTS).join(format!("{digest}.toml"));
    if path.exists() {
        return Ok(None);
    }
    fs::create_dir_all(repo.root.join(LISTS))?;
    fs::write(&path, bytes)?;
    Ok(Some(path))
}

/// A public key, by its fingerprint.
#[derive(Clone)]
pub struct Key {
    /// As OpenSSH names it, like `ED25519`.
    pub algorithm: String,
    pub key: String,
}

/// The key that signed `bytes`, or `None` when the signature is missing or wrong.
fn verify(bytes: &[u8], sig: &Path) -> Result<Option<Key>> {
    /// Good signatures by the SHA-256 of what was signed and of the signature. The review reads the same
    /// records over and over.
    static GOOD: Mutex<BTreeMap<[String; 2], Key>> = Mutex::new(BTreeMap::new());
    let good = || GOOD.lock().unwrap_or_else(PoisonError::into_inner);

    if !sig.is_file() {
        return Ok(None);
    }
    let read = || fs::read(sig).with_context(|| format!("could not read {}", sig.display()));
    let checked = [sha256(bytes), sha256(&read()?)];
    if let Some(key) = good().get(&checked) {
        return Ok(Some(key.clone()));
    }
    let found = run_verify(bytes, sig)?;
    // ssh-keygen reads the file itself, so it may have seen another one.
    if let Some(key) = &found
        && sha256(&read()?) == checked[1]
    {
        good().insert(checked, key.clone());
    }
    Ok(found)
}

fn run_verify(bytes: &[u8], sig: &Path) -> Result<Option<Key>> {
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "check-novalidate", "-n", NAMESPACE, "-s"])
        .arg(sig)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("could not run ssh-keygen")?;
    // A malformed signature makes ssh-keygen exit before it reads the message.
    let _ = child.stdin.take().context("no stdin")?.write_all(bytes);
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let said = String::from_utf8_lossy(&out.stdout);
    // Good "countersign" signature with ED25519 key SHA256:…
    let mut words = said.trim().rsplit(' ');
    let (key, is_key, algorithm) = (words.next(), words.next(), words.next());
    let found = key.zip(algorithm).filter(|(key, _)| {
        said.starts_with("Good ") && is_key == Some("key") && key.starts_with("SHA256:")
    });
    let (key, algorithm) =
        found.with_context(|| format!("unexpected ssh-keygen output: {}", said.trim()))?;
    Ok(Some(Key {
        algorithm: algorithm.to_owned(),
        key: key.to_owned(),
    }))
}

/// The fingerprint of a key file, public or private, which must be of a kind that counts here.
pub fn signing_key(file: &Path) -> Result<String> {
    let Key { algorithm, key } = fingerprint(file)?;
    if is_old(&algorithm) {
        bail!(
            "{} is of the kind {algorithm}, which is not accepted. Make another with `ssh-keygen -t ed25519`, \
             or `-t ed25519-sk` on a security key",
            file.display()
        );
    }
    Ok(key)
}

/// Whether `text` is a whole fingerprint, as OpenSSH writes the SHA-256 of a key.
pub(crate) fn is_fingerprint(text: &str) -> bool {
    let Some(code) = text.strip_prefix("SHA256:") else {
        return false;
    };
    let is_digit = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    // Of the last digit only four bits belong to the 256.
    code.len() == 43
        && code.bytes().all(is_digit)
        && code.ends_with(|c| "AEIMQUYcgkosw048".contains(c))
}

/// The fingerprint that `named` is, or that of the key file it names.
pub fn key_named(named: &str) -> Result<String> {
    if named.starts_with("SHA256:") {
        if !is_fingerprint(named) {
            bail!(
                "`{}` is not a whole fingerprint. Name the key file, or take it from `ssh-keygen -lf KEY`",
                visible_line(named)
            );
        }
        return Ok(named.to_owned());
    }
    signing_key(Path::new(named))
}

/// The fingerprint of a key file, public or private.
pub fn fingerprint(key: &Path) -> Result<Key> {
    let out = Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(key)
        .output()
        .context("could not run ssh-keygen")?;
    let said = String::from_utf8_lossy(&out.stdout);
    // 256 SHA256:… a comment (ED25519)
    let algorithm = said.trim().rsplit(' ').next();
    let algorithm = algorithm.and_then(|word| word.strip_prefix('(')?.strip_suffix(')'));
    match said.split(' ').nth(1).zip(algorithm) {
        Some((key, algorithm)) if out.status.success() && key.starts_with("SHA256:") => Ok(Key {
            algorithm: algorithm.to_owned(),
            key: key.to_owned(),
        }),
        _ => bail!(
            "{} is not an SSH key: {}",
            key.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// FNV-1a. Only keeps two file names apart; the signature is what protects a record.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}
