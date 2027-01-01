//! Public keys and what they signed. All of it is checked here, so that it does not depend on which OpenSSH
//! somebody has. `ssh-keygen` only signs.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use ssh_encoding::pem::PemLabel;
use ssh_encoding::{Decode, DecodePem, Reader};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, PrivateKey, PublicKey, SshSig};

use crate::preview::visible_line;

/// Every kind of key that may sign, as OpenSSH writes it in a public key.
///
/// What is here must be verified from now on, by every later version: records are kept for years. A new kind needs
/// no new format of the list of signers, because an older countersign exits 2 over a kind that it does not know,
/// and says to update. Any OpenSSH from 8.2 on signs with these.
pub const KINDS: [&str; 7] = [
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
];

/// How many bits an RSA key may have. Shorter ones are weak, and the library here takes no longer ones.
const RSA_BITS: RangeInclusive<usize> = 2048..=4096;

/// What a security key calls its keys, unless somebody chose another name.
const APPLICATION: &str = "ssh:";

/// A public key of a kind in `KINDS`.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// As the list of signers has it: the kind and the key, without the comment.
    line: String,
    fingerprint: String,
    /// The name a security key has for it, when that is not the usual one.
    application: Option<String>,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.fingerprint)
    }
}

impl Key {
    /// The key in a line like those of `.pub` files. What follows the key, often the name of a computer, is left
    /// out.
    pub fn parse(text: &str) -> Result<Self> {
        let mut words = text.split_ascii_whitespace();
        let kind = words.next().unwrap_or_default();
        if !KINDS.contains(&kind) {
            bail!(unknown(kind));
        }
        let code = words.next().unwrap_or_default();
        let key = PublicKey::from_openssh(&format!("{kind} {code}"));
        if let Some(what) = key.as_ref().ok().and_then(|key| misfit(key.key_data())) {
            bail!(unfit(&what));
        }
        let key = key.ok().and_then(|key| Self::new(key.key_data()));
        let key = key.filter(|key| key.line.split(' ').nth(1) == Some(code));
        key.with_context(|| format!("`{}` is not a whole public key", visible_line(text)))
    }

    /// A key of which a list of format 1 has only the fingerprint, as OpenSSH writes it.
    pub(crate) fn printed(fingerprint: &str) -> Result<Self> {
        let code = fingerprint.strip_prefix("SHA256:").unwrap_or_default();
        let is_digit = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
        // Of the last digit only four bits belong to the 256.
        let is_whole = code.len() == 43
            && code.bytes().all(is_digit)
            && code.ends_with(|c| "AEIMQUYcgkosw048".contains(c));
        if !is_whole {
            let shown = visible_line(fingerprint);
            bail!("expected a key like `SHA256:<fingerprint>`, found `{shown}`");
        }
        Ok(Self {
            line: fingerprint.to_owned(),
            fingerprint: fingerprint.to_owned(),
            application: None,
        })
    }

    fn new(data: &KeyData) -> Option<Self> {
        if misfit(data).is_some() {
            return None;
        }
        let key = PublicKey::from(data.clone());
        let application = match data {
            KeyData::SkEd25519(key) => Some(key.application()),
            KeyData::SkEcdsaSha2NistP256(key) => Some(key.application()),
            _ => None,
        };
        let line = key.to_openssh().ok()?.trim_end().to_owned();
        KINDS.contains(&line.split(' ').next()?).then(|| Self {
            line,
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            application: application
                .filter(|name| *name != APPLICATION)
                .map(str::to_owned),
        })
    }

    /// The key in a file, which may be the public or the private half.
    pub fn read(file: &Path) -> Result<Self> {
        let text = fs::read(file).with_context(|| format!("could not read {}", file.display()))?;
        let text = String::from_utf8_lossy(&text);
        let named = || format!("{} cannot sign here", file.display());
        if !text.starts_with("-----BEGIN ") && !text.starts_with("PuTTY") {
            return Self::parse(&text).with_context(named);
        }
        // The public half is not encrypted.
        if let Ok(key) = PrivateKey::from_openssh(text.as_bytes()) {
            let (kind, data) = (key.algorithm().to_string(), key.public_key().key_data());
            return Self::new(data)
                .with_context(|| misfit(data).map_or_else(|| unknown(&kind), |what| unfit(&what)))
                .with_context(named);
        }
        // Another format, as of a TPM, or a kind that is not known here.
        let mut public = OsString::from(file);
        public.push(".pub");
        let text = fs::read_to_string(&public).with_context(|| {
            let public = PathBuf::from(&public);
            format!("could not read the public half in {}", public.display())
        })?;
        Self::parse(&text).with_context(named)
    }

    /// The key that `named` is or, when it is none, the one in the file it names.
    pub fn named(named: &str) -> Result<Self> {
        let named = named.trim();
        if named.starts_with("SHA256:") {
            bail!(
                "a fingerprint does not say which key it is of. Name the `.pub` file, or paste what is in it"
            );
        }
        let file = Path::new(named);
        if named.contains(' ') && !file.exists() {
            return Self::parse(named);
        }
        Self::read(file)
    }

    pub fn line(&self) -> &str {
        &self.line
    }

    pub fn kind(&self) -> &str {
        match self.line.split_once(' ') {
            Some((kind, _)) => kind,
            None => "only its fingerprint is known",
        }
    }

    /// The SHA-256 of the key, as OpenSSH writes it.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// A name in the key itself that says more than it has to. Everybody who has the key can read it.
    pub fn application(&self) -> Option<&str> {
        self.application.as_deref()
    }

    /// A key that nobody has, for tests about lists.
    #[cfg(test)]
    pub(crate) fn fake(name: &str) -> Self {
        let mut bytes = [0; 32];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Self::new(&KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(bytes))).unwrap()
    }
}

/// What a key is whose kind is accepted, but not with its size.
fn misfit(data: &KeyData) -> Option<String> {
    let modulus = data.rsa()?.n.as_positive_bytes().unwrap_or_default();
    let zeros = modulus.first().map_or(0, |first| first.leading_zeros());
    let bits = modulus.len() * 8 - zeros as usize;
    (!RSA_BITS.contains(&bits)).then(|| format!("an RSA key of {bits} bits"))
}

/// What to say about such a key.
fn unfit(what: &str) -> String {
    let (least, most) = (RSA_BITS.start(), RSA_BITS.end());
    format!("it is {what}, and countersign accepts those from {least} to {most} bits")
}

/// What to say about a kind that is not in `KINDS`.
fn unknown(kind: &str) -> String {
    format!(
        "countersign {} does not accept keys of the kind `{}`, only {}. If the kind is new, update \
         countersign: when the newest version does not know it either, others could not verify what it signs. \
         `ssh-keygen -t ed25519` makes a key that works, and `-t ed25519-sk` one on a security key",
        env!("CARGO_PKG_VERSION"),
        visible_line(kind),
        KINDS.join(", ")
    )
}

/// What a signature says about some bytes.
pub enum Checked {
    /// This key signed them.
    Good(Key),
    /// No key did, or for another purpose.
    Wrong,
    /// It is of this kind, which only a later version may be able to check.
    Unknown(String),
}

/// Check the signature `sig`, as `ssh-keygen -Y sign` writes it for `namespace`.
pub fn check(namespace: &str, bytes: &[u8], sig: &[u8]) -> Checked {
    let Ok(Start { version, kind }) = Start::from_pem(sig) else {
        return Checked::Wrong;
    };
    if version != SshSig::VERSION {
        return Checked::Unknown(format!("a signature of format {version}"));
    }
    if !KINDS.contains(&kind.as_str()) {
        return Checked::Unknown(format!("a key of the kind {kind}"));
    }
    let Ok(sig) = SshSig::from_pem(sig) else {
        return Checked::Wrong;
    };
    let data = sig.public_key();
    if let Some(what) = misfit(data) {
        return Checked::Unknown(what);
    }
    match PublicKey::from(data.clone()).verify(namespace, bytes, &sig) {
        Ok(()) => Key::new(data).map_or(Checked::Wrong, Checked::Good),
        Err(_) => Checked::Wrong,
    }
}

/// The start of a signature, which has the same form for every kind of key.
struct Start {
    version: u32,
    kind: String,
}

impl Start {
    fn from_pem(sig: &[u8]) -> ssh_key::Result<Self> {
        Self::decode_pem(sig)
    }
}

impl PemLabel for Start {
    const PEM_LABEL: &'static str = "SSH SIGNATURE";
}

impl Decode for Start {
    type Error = ssh_key::Error;

    fn decode(reader: &mut impl Reader) -> ssh_key::Result<Self> {
        let mut magic = [0; 6];
        reader.read(&mut magic)?;
        if magic != *b"SSHSIG" {
            return Err(ssh_key::Error::FormatEncoding);
        }
        let version = u32::decode(reader)?;
        let kind = if version == SshSig::VERSION {
            reader.read_prefixed(|key| -> ssh_key::Result<String> {
                let kind = String::decode(key)?;
                key.drain(key.remaining_len())?;
                Ok(kind)
            })?
        } else {
            String::new()
        };
        reader.drain(reader.remaining_len())?;
        Ok(Self { version, kind })
    }
}

/// Sign `file` with the key in the file `key`, beside it with `.sig` at the end, and return the key that did.
///
/// `ssh-keygen` may ask for a passphrase or a touch, so the terminal must be in its normal state.
pub fn sign(key: &Path, namespace: &str, file: &Path) -> Result<Key> {
    let status = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
        .arg(key)
        .arg(file)
        .status()
        .context("could not run ssh-keygen")?;
    if !status.success() {
        bail!("ssh-keygen did not sign with {}", key.display());
    }
    let mut sig = OsString::from(file);
    sig.push(".sig");
    match check(namespace, &fs::read(file)?, &fs::read(sig)?) {
        Checked::Good(key) => Ok(key),
        Checked::Unknown(what) => bail!(
            "ssh-keygen signed with {what}, which countersign {} cannot verify. Update countersign. When the \
             newest version cannot either, sign with another key",
            env!("CARGO_PKG_VERSION")
        ),
        Checked::Wrong => bail!("ssh-keygen wrote a signature that does not verify"),
    }
}

/// The key in the file `key`, after it signed something here that this countersign could verify.
pub fn try_out(key: &Path) -> Result<Key> {
    let known = Key::read(key)?;
    let folder = tempfile::tempdir().context("could not make a temporary folder")?;
    let file = folder.path().join("test");
    let mut random = [0; 32];
    getrandom::fill(&mut random).context("could not make something to sign")?;
    fs::write(&file, random)?;
    // For nothing else, so it can never count as a record.
    let signer = sign(key, "countersign-test", &file)
        .with_context(|| format!("{} cannot sign here, so nothing was written", key.display()))?;
    if signer != known {
        bail!(
            "{} signs with {}, but its public half is {}",
            key.display(),
            signer.fingerprint,
            known.fingerprint
        );
    }
    Ok(known)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = include_bytes!("../tests/signatures/message");

    /// OpenSSH made these, or agreed with them. None may ever stop being good, unless its kind is banned.
    const GOOD: [(&str, &str, &[u8]); 7] = [
        (
            "ssh-ed25519",
            "SHA256:VkxgkNgIBHMNYJ99OUpllX33VB2hEkJhO80nHSpKjPM",
            include_bytes!("../tests/signatures/ed25519.sig"),
        ),
        (
            "sk-ssh-ed25519@openssh.com",
            "SHA256:svhOpUij17dhRiC/h4q5797ff107QzQlewK6VlBUMEI",
            include_bytes!("../tests/signatures/sk-ed25519.sig"),
        ),
        (
            "ecdsa-sha2-nistp256",
            "SHA256:/tfuKAN/MwkQZFyU6vlIPmrcPj9U2dHtjEIId+zdXtE",
            include_bytes!("../tests/signatures/ecdsa.sig"),
        ),
        (
            "ecdsa-sha2-nistp384",
            "SHA256:Ix2QlQKpnIdjwj7ilsmkdgLawYfdpy5bOyLcw0Ba5/I",
            include_bytes!("../tests/signatures/ecdsa-nistp384.sig"),
        ),
        (
            "ecdsa-sha2-nistp521",
            "SHA256:BA3SKsDKJnTP0ilFh385Z/G7jPxpVS051n9h94KP2iw",
            include_bytes!("../tests/signatures/ecdsa-nistp521.sig"),
        ),
        (
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "SHA256:IfcnHJv2TrasIHrkhhhYXA68GsVpZapVKI3gYjOaAJQ",
            include_bytes!("../tests/signatures/sk-ecdsa.sig"),
        ),
        (
            "ssh-rsa",
            "SHA256:9ai3qMopiD/ExiI4nHC2/y5IP9SJ5FUDkK2exL5xdN8",
            include_bytes!("../tests/signatures/rsa.sig"),
        ),
    ];

    #[test]
    fn what_was_signed_once_is_good_forever() {
        assert_eq!(GOOD.map(|(kind, ..)| kind), KINDS);
        for (kind, fingerprint, sig) in GOOD {
            let Checked::Good(key) = check("countersign", MESSAGE, sig) else {
                panic!("{kind}");
            };
            assert_eq!((key.kind(), key.fingerprint()), (kind, fingerprint));
            assert_eq!(
                Key::parse(&format!("{} me@laptop\n", key.line())).unwrap(),
                key
            );
            assert_eq!(key.application(), None);

            let wrong = |namespace: &str, bytes: &[u8], sig: &[u8]| {
                matches!(check(namespace, bytes, sig), Checked::Wrong)
            };
            assert!(wrong("file", MESSAGE, sig), "{kind}");
            assert!(wrong("countersign", &MESSAGE[1..], sig), "{kind}");
            assert!(
                wrong("countersign", MESSAGE, &sig[..sig.len() / 2]),
                "{kind}"
            );
            assert!(wrong("countersign", MESSAGE, b""), "{kind}");
        }
    }

    #[test]
    fn a_signature_of_another_kind_is_not_called_wrong() {
        let sig = include_bytes!("../tests/signatures/mldsa44-ed25519.sig");
        let Checked::Unknown(what) = check("countersign", MESSAGE, sig) else {
            panic!();
        };
        assert_eq!(what, "a key of the kind ssh-mldsa44-ed25519");
    }

    /// The numbers in such a signature come in different lengths.
    #[test]
    fn every_signature_of_this_openssh_is_good() {
        for (kind, name, bits) in [
            ("ecdsa", "ecdsa-sha2-nistp256", "256"),
            ("ecdsa", "ecdsa-sha2-nistp384", "384"),
            ("ecdsa", "ecdsa-sha2-nistp521", "521"),
            ("rsa", "ssh-rsa", "2048"),
            ("rsa", "ssh-rsa", "4096"),
        ] {
            let folder = tempfile::tempdir().unwrap();
            let (key, file) = (folder.path().join("key"), folder.path().join("file"));
            let made = Command::new("ssh-keygen")
                .args(["-q", "-t", kind, "-b", bits, "-N", "", "-C", "", "-f"])
                .arg(&key)
                .status()
                .unwrap();
            assert!(made.success());
            let known = try_out(&key).unwrap();
            assert_eq!(known.kind(), name);
            for round in 0..40 {
                fs::write(&file, [round]).unwrap();
                let signer = sign(&key, "countersign", &file).unwrap();
                assert_eq!(signer, known, "{name}, {bits}, {round}");
                fs::remove_file(folder.path().join("file.sig")).unwrap();
            }
        }
    }

    #[test]
    fn an_rsa_key_has_to_have_a_size_that_is_accepted() {
        let of = |bits: usize| {
            let mut modulus = vec![0xff; bits.div_ceil(8)];
            modulus[0] >>= modulus.len() * 8 - bits;
            KeyData::Rsa(ssh_key::public::RsaPublicKey {
                e: ssh_key::Mpint::from_positive_bytes(&[1, 0, 1]).unwrap(),
                n: ssh_key::Mpint::from_positive_bytes(&modulus).unwrap(),
            })
        };
        for bits in [1024, 2047, 4097, 8192] {
            assert!(Key::new(&of(bits)).is_none(), "{bits}");
            let line = PublicKey::from(of(bits)).to_openssh().unwrap();
            let said = Key::parse(&line).unwrap_err().to_string();
            let why = format!("an RSA key of {bits} bits, and countersign accepts those from 2048");
            assert!(said.contains(&why), "{said}");
        }
        for bits in [2048, 3000, 4096] {
            assert!(Key::new(&of(bits)).is_some(), "{bits}");
        }
    }

    #[test]
    fn a_name_that_somebody_gave_a_security_key_is_noticed() {
        let data = ssh_key::public::Ed25519PublicKey([7; 32]);
        let data = ssh_key::public::SkEd25519::new(data, "ssh:laptop".to_owned());
        let key = Key::new(&KeyData::SkEd25519(data)).unwrap();
        assert_eq!(key.application(), Some("ssh:laptop"));
    }
}
