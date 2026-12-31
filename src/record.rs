//! Signed records: one TOML file per review, with an SSH signature beside it.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::{RECORDS, from_toml};
use crate::git::{Entry, Repo, SUBMODULE};
use crate::parallel;
use crate::preview::visible_path;

/// Keeps a signature made for anything else from counting here.
const NAMESPACE: &str = "countersign";

/// The record format written and read here.
const VERSION: u32 = 1;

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub version: u32,
    pub kind: Kind,
    pub created: jiff::Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "file", default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Pin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<Removal>,
}

impl Body {
    pub fn new(kind: Kind, reason: Option<String>, files: Vec<Pin>, removed: Vec<Removal>) -> Self {
        Self {
            version: VERSION,
            kind,
            created: jiff::Timestamp::now(),
            reason,
            files,
            removed,
        }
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
    let Some(key) = verify(bytes, sig)? else {
        return Ok(Err(format!("record {shown}: missing or invalid signature")));
    };
    match parse(bytes) {
        Ok(Parsed::Body(body)) => Ok(Ok(Record {
            id: id.to_owned(),
            key,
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
    if version != VERSION {
        return Ok(Parsed::Newer(version));
    }
    let body: Body = from_toml(text)?;
    if body.kind == Kind::Withdraw {
        let says_why = body
            .reason
            .as_ref()
            .is_some_and(|why| !why.trim().is_empty());
        if body.files.is_empty() || !body.removed.is_empty() || !says_why {
            bail!("a withdrawal must name the content it takes back, and only that, with a reason");
        }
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
    let text = toml::to_string(body)?;
    let digest = fnv(text.as_bytes());
    let id = format!("{}-{digest:016x}", body.created.strftime("%Y%m%dT%H%M%SZ"));
    let path = dir.join(format!("{id}.toml"));
    let sig = dir.join(format!("{id}.toml.sig"));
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
                Some(key) if allowed(&key) => Ok(()),
                Some(key) => bail!("{key} is not in {}", crate::config::SIGNERS),
                None => bail!("ssh-keygen wrote a signature that does not verify"),
            }
        });
    if let Err(err) = signed {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&sig);
        return Err(err);
    }
    Ok(id)
}

/// The fingerprint that signed `bytes`, or `None` when the signature is missing or wrong.
fn verify(bytes: &[u8], sig: &Path) -> Result<Option<String>> {
    if !sig.is_file() {
        return Ok(None);
    }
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
    let key = said
        .trim()
        .rsplit(' ')
        .next()
        .filter(|key| said.starts_with("Good ") && key.starts_with("SHA256:"))
        .with_context(|| format!("unexpected ssh-keygen output: {}", said.trim()))?;
    Ok(Some(key.to_owned()))
}

/// The fingerprint of a key file, public or private.
pub fn fingerprint(key: &Path) -> Result<String> {
    let out = Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(key)
        .output()
        .context("could not run ssh-keygen")?;
    let said = String::from_utf8_lossy(&out.stdout);
    match said.split(' ').nth(1) {
        Some(key) if out.status.success() && key.starts_with("SHA256:") => Ok(key.to_owned()),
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
