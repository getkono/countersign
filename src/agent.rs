//! The SSH agent that `$SSH_AUTH_SOCK` names, whichever program that is.
//!
//! It is asked here and not by way of `ssh-keygen`, which not everybody has, and which says that a private key is
//! missing when it is the agent that lacks it. The messages are those of
//! <https://datatracker.ietf.org/doc/html/draft-ietf-sshm-ssh-agent>.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use ssh_encoding::pem::{LineEnding, PemLabel};
use ssh_encoding::{Decode, Encode, EncodePem, Writer};
use ssh_key::{HashAlg, SshSig};

const LIST: u8 = 11;
const LISTED: u8 = 12;
const SIGN: u8 = 13;
const SIGNED: u8 = 14;

/// Sign with SHA-512 when the key is an RSA key. Without it that would be SHA-1.
const RSA_SHA2_512: u32 = 4;

/// Longer than any answer that makes sense. OpenSSH has the same limit.
const LONGEST: u32 = 256 * 1024;

pub struct Agent {
    at: PathBuf,
    stream: UnixStream,
}

impl Agent {
    /// The one to ask here, or `None` when the environment names none.
    pub fn here() -> Result<Option<Self>> {
        let Some(at) = std::env::var_os("SSH_AUTH_SOCK").filter(|at| !at.is_empty()) else {
            return Ok(None);
        };
        let at = PathBuf::from(at);
        let stream = UnixStream::connect(&at)
            .with_context(|| format!("could not reach the SSH agent at {}", at.display()))?;
        Ok(Some(Self { at, stream }))
    }

    /// Where it listens.
    pub fn place(&self) -> String {
        self.at.display().to_string()
    }

    /// The public keys it has, in the form that is signed with.
    pub fn keys(&mut self) -> Result<Vec<Vec<u8>>> {
        let answer = self.ask(LIST, &[])?;
        let Some((&LISTED, mut rest)) = answer.split_first() else {
            bail!("the SSH agent at {} does not list its keys", self.place());
        };
        let mut read = || -> ssh_encoding::Result<Vec<Vec<u8>>> {
            let mut keys = Vec::new();
            for _ in 0..u32::decode(&mut rest)? {
                keys.push(Vec::decode(&mut rest)?);
                let _comment = Vec::<u8>::decode(&mut rest)?;
            }
            Ok(keys)
        };
        read().with_context(|| format!("the SSH agent at {} makes no sense", self.place()))
    }

    /// Sign `bytes` with `key`, and return the same as `ssh-keygen -Y sign` would write for `namespace`.
    ///
    /// The agent may wait for a touch or an approval first.
    pub fn sign(&mut self, key: &[u8], namespace: &str, bytes: &[u8]) -> Result<String> {
        let mut asked = Vec::new();
        key.encode(&mut asked)?;
        SshSig::signed_data(namespace, HashAlg::Sha512, bytes)?.encode(&mut asked)?;
        RSA_SHA2_512.encode(&mut asked)?;
        let answer = self.ask(SIGN, &asked)?;
        let Some((&SIGNED, mut rest)) = answer.split_first() else {
            bail!("the SSH agent at {} refused to sign", self.place());
        };
        let signature = Vec::<u8>::decode(&mut rest)?;

        // Put together here, because `SshSig` writes those of an ECDSA security key wrong.
        let mut whole = b"SSHSIG".to_vec();
        SshSig::VERSION.encode(&mut whole)?;
        key.encode(&mut whole)?;
        namespace.encode(&mut whole)?;
        "".encode(&mut whole)?;
        "sha512".encode(&mut whole)?;
        signature.encode(&mut whole)?;
        Ok(Armored(whole).encode_pem_string(LineEnding::LF)?)
    }

    fn ask(&mut self, kind: u8, rest: &[u8]) -> Result<Vec<u8>> {
        let mut talk = || -> std::io::Result<Vec<u8>> {
            let length = u32::try_from(rest.len() + 1).map_err(std::io::Error::other)?;
            let asked = [&length.to_be_bytes()[..], &[kind], rest].concat();
            self.stream.write_all(&asked)?;
            let mut length = [0; 4];
            self.stream.read_exact(&mut length)?;
            let length = u32::from_be_bytes(length);
            if length > LONGEST {
                return Err(std::io::Error::other("its answer is too long"));
            }
            let mut answer = vec![0; length as usize];
            self.stream.read_exact(&mut answer)?;
            Ok(answer)
        };
        talk().with_context(|| format!("the SSH agent at {} did not answer", self.at.display()))
    }
}

/// A signature, to put in its lines of text.
struct Armored(Vec<u8>);

impl PemLabel for Armored {
    const PEM_LABEL: &'static str = "SSH SIGNATURE";
}

impl Encode for Armored {
    fn encoded_len(&self) -> ssh_encoding::Result<usize> {
        Ok(self.0.len())
    }

    fn encode(&self, writer: &mut impl Writer) -> ssh_encoding::Result<()> {
        writer.write(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use ssh_encoding::{DecodePem, Reader};

    use super::*;

    /// An agent that has one answer.
    fn answering(kind: u8, rest: &[u8]) -> Agent {
        let (stream, mut other) = UnixStream::pair().unwrap();
        let length = u32::try_from(rest.len() + 1).unwrap();
        let answer = [&length.to_be_bytes()[..], &[kind], rest].concat();
        other.write_all(&answer).unwrap();
        // It stays open until the question is read.
        std::thread::spawn(move || std::io::copy(&mut other, &mut std::io::sink()));
        let at = PathBuf::from("/agent");
        Agent { at, stream }
    }

    /// The key and the bare signature in one that OpenSSH wrote.
    struct Parts(Vec<u8>, Vec<u8>);

    impl PemLabel for Parts {
        const PEM_LABEL: &'static str = "SSH SIGNATURE";
    }

    impl Decode for Parts {
        type Error = ssh_encoding::Error;

        fn decode(reader: &mut impl Reader) -> ssh_encoding::Result<Self> {
            reader.drain(6 + 4)?;
            let key = Vec::decode(reader)?;
            for _ in 0..3 {
                Vec::<u8>::decode(reader)?;
            }
            Ok(Self(key, Vec::decode(reader)?))
        }
    }

    #[test]
    fn a_signature_is_written_as_openssh_writes_it() {
        for sig in [
            include_str!("../tests/signatures/ed25519.sig"),
            include_str!("../tests/signatures/sk-ed25519.sig"),
            include_str!("../tests/signatures/ecdsa.sig"),
            include_str!("../tests/signatures/ecdsa-nistp384.sig"),
            include_str!("../tests/signatures/ecdsa-nistp521.sig"),
            include_str!("../tests/signatures/sk-ecdsa.sig"),
            include_str!("../tests/signatures/rsa.sig"),
        ] {
            let Parts(key, bare) = Parts::decode_pem(sig).unwrap();
            let mut rest = Vec::new();
            bare.encode(&mut rest).unwrap();
            let message = include_bytes!("../tests/signatures/message");
            let signed = answering(SIGNED, &rest).sign(&key, "countersign", message);
            assert_eq!(signed.unwrap().trim_end(), sig.trim_end());
        }
    }

    #[test]
    fn an_agent_that_refuses_or_makes_no_sense_is_an_error() {
        let said = answering(5, &[]).sign(b"key", "countersign", b"");
        let said = said.unwrap_err().to_string();
        assert_eq!(said, "the SSH agent at /agent refused to sign");
        assert!(answering(5, &[]).keys().is_err());
        assert!(answering(LISTED, &[0, 0, 0, 2, 0]).keys().is_err());
        assert!(
            answering(SIGNED, &[0, 0, 0, 9])
                .sign(b"", "a", b"")
                .is_err()
        );
    }
}
