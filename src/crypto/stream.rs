//! Streaming authenticated encryption: XChaCha20-Poly1305 in the STREAM construction,
//! with 64 KiB chunks and a fresh key per stream derived from the master key and a salt.
//!
//! Layout: `"KAPS" | version | role | salt (32) | chunk | chunk | ... | last chunk`
use super::{derive, random, Key};
use crate::error::{IoContext, KapsError, Result};
use aead_stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const VERSION: u8 = 2;
const MAGIC: &[u8; 4] = b"KAPS";
const PREFIX_LEN: u64 = 6;
const SALT_LEN: u64 = 32;
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

pub type Salt = [u8; 32];

/// What a stream is for. It is part of the key derivation, so an index can never be
/// passed off as a data file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Data = b'D' as isize,
    Index = b'I' as isize,
    Blob = b'B' as isize,
}

pub struct Summary {
    pub salt: Salt,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

pub fn write_prefix(out: &mut impl Write, role: Role) -> Result<()> {
    out.write_all(MAGIC).during("writing")?;
    out.write_all(&[VERSION, role as u8]).during("writing")
}

pub fn read_prefix(input: &mut impl Read, role: Role) -> Result<()> {
    let mut prefix = [0u8; PREFIX_LEN as usize];
    let n = read_full(input, &mut prefix)?;
    if n < prefix.len() || prefix[..4] != *MAGIC {
        return Err(KapsError::format("this is not a kaps file"));
    }
    if prefix[4] != VERSION {
        return Err(KapsError::format(format!(
            "format version {} is not supported by this kaps; please update it",
            prefix[4]
        )));
    }
    if prefix[5] != role as u8 {
        return Err(KapsError::format(
            "this file is one piece of a vault; use the whole vault folder as input",
        ));
    }
    Ok(())
}

/// Size on disk of a `Role::Data` file holding `plain` bytes.
pub fn sealed_len(plain: u64) -> u64 {
    let tags = plain.div_ceil(CHUNK as u64).max(1) * TAG as u64;
    plain.saturating_add(PREFIX_LEN + SALT_LEN + tags)
}

/// Encrypts everything in `input`. `tick` receives the size of each chunk read.
pub fn encrypt(
    key: &Key, role: Role, input: &mut impl Read, out: &mut impl Write, tick: impl Fn(u64),
) -> Result<Summary> {
    let salt: Salt = random();
    out.write_all(&salt).during("writing")?;
    let (cipher, nonce) = stream_key(key, role, &salt);
    let mut sealer = EncryptorBE32::from_aead(cipher, &nonce.into());
    let (mut hash, mut bytes) = (Sha256::new(), 0);

    // The last chunk is sealed differently, so always look one chunk ahead.
    // The two buffers are reused because wiping them is slow; they are wiped once at the end.
    let (mut chunk, mut next) = (buffer(), buffer());
    fill(input, &mut chunk, CHUNK)?;
    loop {
        let more = if chunk.len() == CHUNK { CHUNK } else { 0 };
        fill(input, &mut next, more)?;
        hash.update(&*chunk);
        bytes += chunk.len() as u64;
        tick(chunk.len() as u64);
        if next.is_empty() {
            sealer.encrypt_last_in_place(b"", &mut *chunk).map_err(|_| too_big())?;
            out.write_all(&chunk).during("writing")?;
            return Ok(Summary { salt, bytes, sha256: hash.finalize().into() });
        }
        sealer.encrypt_next_in_place(b"", &mut *chunk).map_err(|_| too_big())?;
        out.write_all(&chunk).during("writing")?;
        std::mem::swap(&mut chunk, &mut next);
    }
}

/// Decrypts a stream. Only authenticated chunks reach `out`; a stream that was cut short
/// fails at the end, so callers must not trust the output until this returns `Ok`.
pub fn decrypt(
    key: &Key, role: Role, expected: Option<&Salt>, input: &mut impl Read, out: &mut impl Write,
    tick: impl Fn(u64),
) -> Result<Summary> {
    let damaged = || KapsError::integrity("the data was modified or is damaged");
    let mut salt: Salt = [0; 32];
    if read_full(input, &mut salt)? < salt.len() || expected.is_some_and(|e| *e != salt) {
        return Err(damaged());
    }
    let (cipher, nonce) = stream_key(key, role, &salt);
    let mut opener = DecryptorBE32::from_aead(cipher, &nonce.into());
    let (mut hash, mut bytes) = (Sha256::new(), 0);

    let mut emit = |chunk: &[u8]| {
        hash.update(chunk);
        bytes += chunk.len() as u64;
        tick(chunk.len() as u64);
        out.write_all(chunk).during("writing")
    };
    let (mut chunk, mut next) = (buffer(), buffer());
    fill(input, &mut chunk, CHUNK + TAG)?;
    loop {
        let more = if chunk.len() == CHUNK + TAG { CHUNK + TAG } else { 0 };
        fill(input, &mut next, more)?;
        if next.is_empty() {
            opener.decrypt_last_in_place(b"", &mut *chunk).map_err(|_| damaged())?;
            emit(&chunk)?;
            return Ok(Summary { salt, bytes, sha256: hash.finalize().into() });
        }
        opener.decrypt_next_in_place(b"", &mut *chunk).map_err(|_| damaged())?;
        emit(&chunk)?;
        std::mem::swap(&mut chunk, &mut next);
    }
}

fn stream_key(key: &Key, role: Role, salt: &Salt) -> (XChaCha20Poly1305, [u8; 19]) {
    let okm = derive::<51>(key.as_slice(), salt, &format!("kaps/v2/stream/{role:?}"));
    let (cipher_key, nonce) = okm.split_first_chunk::<32>().expect("51 > 32");
    (XChaCha20Poly1305::new(cipher_key.into()), nonce.try_into().expect("51 - 32 = 19"))
}

fn too_big() -> KapsError {
    KapsError::usage("the file is too big (the limit is 256 TiB)")
}

fn buffer() -> Zeroizing<Vec<u8>> {
    // Room for the tag, so sealing in place never reallocates and leaves copies behind.
    Zeroizing::new(Vec::with_capacity(CHUNK + TAG))
}

/// Reads up to `size` bytes; fewer means the end of the input.
fn fill(input: &mut impl Read, buf: &mut Vec<u8>, size: usize) -> Result<()> {
    buf.resize(size, 0);
    let n = read_full(input, buf)?;
    buf.truncate(n);
    Ok(())
}

fn read_full(input: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match input.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).during("reading"),
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(key: &Key, role: Role, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt(key, role, &mut &data[..], &mut out, |_| ()).unwrap();
        out
    }

    fn open(key: &Key, role: Role, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        decrypt(key, role, None, &mut &data[..], &mut out, |_| ())?;
        Ok(out)
    }

    #[test]
    fn round_trips_and_has_the_predicted_size() {
        let key = Zeroizing::new(random());
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let data = vec![5u8; n];
            let sealed = seal(&key, Role::Data, &data);
            assert_eq!(sealed.len() as u64 + PREFIX_LEN, sealed_len(n as u64), "{n}");
            assert!(open(&key, Role::Data, &sealed).unwrap() == data, "{n}");
        }
    }

    #[test]
    fn rejects_changes_reordering_and_truncation() {
        let key = Zeroizing::new(random());
        let sealed = seal(&key, Role::Data, &vec![5u8; 3 * CHUNK]);
        let block = CHUNK + TAG;
        let mut swapped = sealed.clone();
        swapped[32..32 + block].copy_from_slice(&sealed[32 + block..32 + 2 * block]);
        swapped[32 + block..32 + 2 * block].copy_from_slice(&sealed[32..32 + block]);
        let extended = [sealed.as_slice(), b"x"].concat();
        for bad in [&swapped[..], &sealed[..32 + 2 * block], &sealed[..32], &sealed[..10], b"", &extended] {
            assert!(matches!(open(&key, Role::Data, bad), Err(KapsError::Integrity { .. })));
        }
    }

    #[test]
    fn streams_cannot_be_used_in_another_role() {
        let key = Zeroizing::new(random());
        assert!(open(&key, Role::Index, &seal(&key, Role::Data, b"x")).is_err());
    }
}
