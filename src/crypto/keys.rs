//! X25519 key pairs, in a text form that is easy to copy and catches typing mistakes.
use super::random;
use crate::{
    error::{KapsError, Result},
    fsutil::printable,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const PUBLIC_PREFIX: &str = "kaps-pub-";
const SECRET_PREFIX: &str = "kaps-secret-";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipient(pub [u8; 32]);

#[derive(Clone)]
pub struct Identity(pub StaticSecret);

impl Identity {
    pub fn generate() -> Self {
        Self(StaticSecret::from(random::<32>()))
    }

    pub fn recipient(&self) -> Recipient {
        Recipient(PublicKey::from(&self.0).to_bytes())
    }

    /// The content of a key file.
    pub fn to_file(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "# kaps secret key: keep this file private and backed up\n# public key: {}\n{}\n",
            self.recipient(),
            encode(SECRET_PREFIX, self.0.as_bytes())
        ))
    }

    /// Reads every key in a key file.
    pub fn parse_file(text: &str) -> Result<Vec<Self>> {
        let keys = lines(text)
            .map(|line| decode(SECRET_PREFIX, line).map(|k| Self(StaticSecret::from(k))))
            .collect::<Option<Vec<_>>>()
            .filter(|keys| !keys.is_empty());
        keys.ok_or_else(|| KapsError::usage("this is not a kaps key file (see `kaps keygen`)"))
    }
}

impl Recipient {
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        decode(PUBLIC_PREFIX, text).map(Self).ok_or_else(|| {
            // Only repeat what looks public: it could be a secret given by mistake.
            KapsError::usage(if text.starts_with(SECRET_PREFIX) {
                format!("this is a secret key; use its public key, which starts with {PUBLIC_PREFIX}")
            } else if text.starts_with(PUBLIC_PREFIX) {
                format!("'{}' is not a valid public key", printable(text))
            } else {
                format!("this is not a public key; they start with {PUBLIC_PREFIX}")
            })
        })
    }

    pub fn parse_file(text: &str) -> Result<Vec<Self>> {
        lines(text).map(Self::parse).collect()
    }
}

impl std::fmt::Display for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&encode(PUBLIC_PREFIX, &self.0))
    }
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
}

fn checksum(prefix: &str, key: &[u8; 32]) -> [u8; 4] {
    let hash = Sha256::new().chain_update(prefix).chain_update(key).finalize();
    [hash[0], hash[1], hash[2], hash[3]]
}

fn encode(prefix: &str, key: &[u8; 32]) -> String {
    let raw = Zeroizing::new([key.as_slice(), &checksum(prefix, key)].concat());
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&*raw))
}

fn decode(prefix: &str, text: &str) -> Option<[u8; 32]> {
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(text.strip_prefix(prefix)?).ok()?);
    let (key, sum) = raw.split_first_chunk::<32>()?;
    (checksum(prefix, key) == sum).then_some(*key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_and_public_keys_round_trip() {
        let id = Identity::generate();
        let parsed = Identity::parse_file(&id.to_file()).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].recipient(), id.recipient());
        assert_eq!(Recipient::parse(&id.recipient().to_string()).unwrap(), id.recipient());
    }

    #[test]
    fn a_secret_key_is_not_accepted_as_a_public_key() {
        let file = Identity::generate().to_file();
        let secret = lines(&file).next().unwrap().to_owned();
        assert!(Recipient::parse(&secret).is_err());
        assert!(Recipient::parse(&secret.replace(SECRET_PREFIX, PUBLIC_PREFIX)).is_err());
    }

    #[test]
    fn empty_key_files_are_rejected() {
        assert!(Identity::parse_file("# nothing here\n").is_err());
    }
}
