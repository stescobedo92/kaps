//! The header holds the random master key of a vault or file, wrapped once per "slot".
//! A slot is a way in: a password or somebody's public key. Changing slots never
//! requires touching the encrypted data.
use super::{
    b64, derive,
    keys::{Identity, Recipient},
    random, seal,
    stream::VERSION,
    unb64, unseal, Key,
};
use crate::error::{KapsError, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

// RFC 9106, second recommended option.
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_PASSES: u32 = 3;
const ARGON2_LANES: u32 = 4;

// A header is read before it can be authenticated, so its cost has to be bounded.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_PASSES: u32 = 10;
const MAX_LANES: u32 = 64;
const MAX_PASSWORD_SLOTS: usize = 1;
const MAX_SLOTS: usize = 256;
/// Longest header that is worth reading.
pub const MAX_LEN: u64 = 1024 * 1024;

const MIN_PASSWORD_CHARS: usize = 12;

/// What the user presents to open something.
pub enum Unlock {
    Password(Zeroizing<String>),
    Identities(Vec<Identity>),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    format: String,
    version: u8,
    id: String,
    slots: Vec<Slot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    meta: Option<String>,
    mac: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Slot {
    Password { memory_kib: u32, passes: u32, lanes: u32, salt: String, key: String },
    X25519 { recipient: String, ephemeral: String, key: String },
}

impl Header {
    pub fn create(password: Option<&str>, recipients: &[Recipient]) -> Result<(Self, Key)> {
        let key = Zeroizing::new(random::<32>());
        let mut header = Self {
            format: "kaps".into(),
            version: VERSION,
            id: b64(&random::<16>()),
            slots: Vec::new(),
            meta: None,
            mac: String::new(),
        };
        if let Some(password) = password {
            header.set_password(&key, password)?;
        }
        for r in recipients {
            header.add_recipient(&key, r)?;
        }
        header.sign(&key);
        Ok((header, key))
    }

    pub fn parse(json: &[u8]) -> Result<Self> {
        // Look at the version first: newer headers may not match this structure.
        #[derive(Deserialize)]
        struct Probe {
            format: String,
            version: u32,
        }
        let bad = || KapsError::format("the kaps header is damaged or is not a kaps header");
        let probe: Probe = serde_json::from_slice(json).map_err(|_| bad())?;
        if probe.format != "kaps" {
            return Err(bad());
        }
        if probe.version != u32::from(VERSION) {
            return Err(KapsError::format(format!(
                "format version {} is not supported by this kaps; please update it",
                probe.version
            )));
        }
        let header: Self = serde_json::from_slice(json).map_err(|_| bad())?;
        let passwords = header.slots.iter().filter(|s| matches!(s, Slot::Password { .. })).count();
        if header.slots.len() > MAX_SLOTS || passwords > MAX_PASSWORD_SLOTS {
            return Err(bad());
        }
        Ok(header)
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut json = serde_json::to_vec_pretty(self).expect("header is always serializable");
        json.push(b'\n');
        json
    }

    pub fn has_password(&self) -> bool {
        self.slots.iter().any(|s| matches!(s, Slot::Password { .. }))
    }

    pub fn recipients(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|s| match s {
                Slot::X25519 { recipient, .. } => Some(recipient.clone()),
                Slot::Password { .. } => None,
            })
            .collect()
    }

    /// Recovers the master key and checks that nobody altered the header.
    pub fn unlock(&self, unlock: &Unlock) -> Result<Key> {
        let mut found = None;
        for slot in &self.slots {
            found = match (slot, unlock) {
                (Slot::Password { .. }, Unlock::Password(p)) => self.open_password(slot, p)?,
                (Slot::X25519 { .. }, Unlock::Identities(ids)) => {
                    ids.iter().find_map(|id| self.open_x25519(slot, id))
                }
                _ => None,
            };
            if found.is_some() {
                break;
            }
        }
        let key = found.ok_or_else(|| self.locked_out(unlock))?;
        self.authenticate(&key)?;
        Ok(key)
    }

    pub fn authenticate(&self, key: &Key) -> Result<()> {
        unb64::<32>(&self.mac)
            .filter(|mac| self.mac(key).verify_slice(mac).is_ok())
            .map(drop)
            .ok_or_else(|| KapsError::integrity("the header was modified: its signature does not match"))
    }

    fn locked_out(&self, unlock: &Unlock) -> KapsError {
        KapsError::Credentials(match unlock {
            Unlock::Password(_) if !self.has_password() => {
                "there is no password here; open it with --identity <key file>".into()
            }
            Unlock::Password(_) => "wrong password".into(),
            Unlock::Identities(_) => "none of your keys can open this".into(),
        })
    }

    /// Replaces any existing password.
    pub fn set_password(&mut self, key: &Key, password: &str) -> Result<()> {
        validate_password(password)?;
        if !self.has_password() {
            self.check_room()?;
        }
        let salt = random::<16>();
        let (memory_kib, passes, lanes) = (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES);
        let kek = argon2id(password, &salt, memory_kib, passes, lanes)?;
        let sealed = seal(&kek, &self.context("password"), key.as_slice());
        self.slots.retain(|s| !matches!(s, Slot::Password { .. }));
        let slot = Slot::Password { memory_kib, passes, lanes, salt: b64(&salt), key: sealed };
        self.slots.insert(0, slot);
        self.sign(key);
        Ok(())
    }

    pub fn add_recipient(&mut self, key: &Key, recipient: &Recipient) -> Result<()> {
        if self.recipients().contains(&recipient.to_string()) {
            return Ok(());
        }
        self.check_room()?;
        let secret = StaticSecret::from(random::<32>());
        let ephemeral = PublicKey::from(&secret).to_bytes();
        let kek = agree(secret.diffie_hellman(&PublicKey::from(recipient.0)), &ephemeral, &recipient.0)
            .ok_or_else(|| KapsError::usage(format!("{recipient} is not a usable public key")))?;
        self.slots.push(Slot::X25519 {
            recipient: recipient.to_string(),
            ephemeral: b64(&ephemeral),
            key: seal(&kek, &self.context("x25519"), key.as_slice()),
        });
        self.sign(key);
        Ok(())
    }

    fn check_room(&self) -> Result<()> {
        if self.slots.len() < MAX_SLOTS {
            return Ok(());
        }
        Err(KapsError::usage(format!("there is room for {MAX_SLOTS} keys and passwords, and it is full")))
    }

    pub fn remove_recipient(&mut self, key: &Key, target: &Recipient) -> Result<()> {
        let target = target.to_string();
        let keep = |s: &Slot| !matches!(s, Slot::X25519 { recipient, .. } if *recipient == target);
        let left = self.slots.iter().filter(|s| keep(s)).count();
        if left == self.slots.len() {
            return Err(KapsError::usage(format!("{target} is not a recipient")));
        }
        if left == 0 {
            return Err(KapsError::usage("this is the only way to open it; add another one first"));
        }
        self.slots.retain(keep);
        self.sign(key);
        Ok(())
    }

    /// Stores private metadata, readable only with the master key.
    pub fn set_meta(&mut self, key: &Key, meta: &[u8]) {
        self.meta = Some(seal(&self.meta_key(key), &self.context("meta"), meta));
        self.sign(key);
    }

    pub fn meta(&self, key: &Key) -> Option<Zeroizing<Vec<u8>>> {
        unseal(&self.meta_key(key), &self.context("meta"), self.meta.as_deref()?)
    }

    fn meta_key(&self, key: &Key) -> Key {
        derive(key.as_slice(), self.id.as_bytes(), "kaps/v2/meta")
    }

    fn context(&self, what: &str) -> String {
        format!("kaps/v2/{what}/{}", self.id)
    }

    fn mac(&self, key: &Key) -> Hmac<Sha256> {
        let mut unsigned = self.clone();
        unsigned.mac.clear();
        let mac_key: Key = derive(key.as_slice(), self.id.as_bytes(), "kaps/v2/header-mac");
        let mut mac = Hmac::<Sha256>::new_from_slice(mac_key.as_slice()).expect("any key length works");
        mac.update(&serde_json::to_vec(&unsigned).expect("header is always serializable"));
        mac
    }

    fn sign(&mut self, key: &Key) {
        self.mac = b64(&self.mac(key).finalize().into_bytes());
    }

    fn open_password(&self, slot: &Slot, password: &str) -> Result<Option<Key>> {
        let Slot::Password { memory_kib, passes, lanes, salt, key } = slot else { return Ok(None) };
        let salt = unb64::<16>(salt).ok_or_else(|| KapsError::format("damaged password slot"))?;
        let kek = argon2id(password, &salt, *memory_kib, *passes, *lanes)?;
        Ok(unseal(&kek, &self.context("password"), key).and_then(to_key))
    }

    fn open_x25519(&self, slot: &Slot, identity: &Identity) -> Option<Key> {
        let Slot::X25519 { recipient, ephemeral, key } = slot else { return None };
        let own = identity.recipient();
        if *recipient != own.to_string() {
            return None;
        }
        let ephemeral = unb64::<32>(ephemeral)?;
        let kek = agree(identity.0.diffie_hellman(&PublicKey::from(ephemeral)), &ephemeral, &own.0)?;
        unseal(&kek, &self.context("x25519"), key).and_then(to_key)
    }
}

fn to_key(raw: Zeroizing<Vec<u8>>) -> Option<Key> {
    Some(Zeroizing::new(raw.as_slice().try_into().ok()?))
}

/// Turns a Diffie-Hellman result into a wrapping key bound to both public keys.
fn agree(shared: SharedSecret, ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Option<Key> {
    let salt = [ephemeral.as_slice(), recipient].concat();
    shared.was_contributory().then(|| derive(shared.as_bytes(), &salt, "kaps/v2/x25519"))
}

fn argon2id(password: &str, salt: &[u8], memory_kib: u32, passes: u32, lanes: u32) -> Result<Key> {
    let params = Params::new(memory_kib, passes, lanes, Some(32))
        .ok()
        .filter(|_| memory_kib <= MAX_MEMORY_KIB && passes <= MAX_PASSES && lanes <= MAX_LANES)
        .ok_or_else(|| KapsError::format("the header asks for unreasonable Argon2 settings"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut_slice())
        .map_err(|e| KapsError::format(format!("Argon2 failed: {e}")))?;
    Ok(key)
}

/// Minimum strength for new passwords. Existing ones are never checked when opening.
pub fn validate_password(password: &str) -> Result<()> {
    let problem = if password.chars().count() < MIN_PASSWORD_CHARS {
        "the password must have at least 12 characters"
    } else if !password.chars().any(char::is_uppercase) {
        "the password must contain an uppercase letter"
    } else if !password.chars().any(|c| c.is_ascii_digit() || !c.is_alphanumeric()) {
        "the password must contain a number or a special character"
    } else {
        return Ok(());
    };
    Err(KapsError::usage(problem))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "Str0ngP@ssword!";

    #[test]
    fn password_rules() {
        for (password, problem) in [
            ("Short1!", "12 characters"),
            ("nouppercase123!", "uppercase"),
            ("NoDigitsOrSpecials", "number or a special"),
        ] {
            let err = validate_password(password).unwrap_err().to_string();
            assert!(err.contains(problem), "{password}: {err}");
        }
        for good in ["ValidPass123!", "Correct horse battery"] {
            validate_password(good).unwrap();
        }
    }

    #[test]
    fn survives_serialization_and_keeps_its_metadata() {
        let id = Identity::generate();
        let (mut header, key) = Header::create(None, &[id.recipient()]).unwrap();
        header.set_meta(&key, b"private");
        let parsed = Header::parse(&header.to_json()).unwrap();
        let opened = parsed.unlock(&Unlock::Identities(vec![id])).unwrap();
        assert_eq!(*opened, *key);
        assert_eq!(parsed.meta(&opened).unwrap().as_slice(), b"private");
    }

    #[test]
    fn refuses_headers_that_would_exhaust_memory_or_time() {
        let (header, _) = Header::create(Some(PASS), &[]).unwrap();
        for (field, value) in [("memory_kib", u32::MAX), ("passes", 1_000_000), ("lanes", 100_000)] {
            let mut json: serde_json::Value = serde_json::from_slice(&header.to_json()).unwrap();
            json["slots"][0][field] = value.into();
            let parsed = Header::parse(json.to_string().as_bytes()).unwrap();
            let err = parsed.unlock(&Unlock::Password(PASS.to_owned().into())).unwrap_err();
            assert!(matches!(err, KapsError::Format(_)), "{field}: {err}");
        }
    }

    #[test]
    fn newer_versions_ask_for_an_update() {
        let err = Header::parse(br#"{"format":"kaps","version":3,"new":true}"#).err().unwrap();
        assert!(err.to_string().contains("update"), "{err}");
    }

    #[test]
    fn a_full_header_can_always_be_read_back() {
        let people: Vec<_> = (0..MAX_SLOTS).map(|_| Identity::generate().recipient()).collect();
        let (mut header, key) = Header::create(None, &people).unwrap();
        assert!(header.set_password(&key, PASS).is_err());
        Header::parse(&header.to_json()).unwrap();
    }
}
