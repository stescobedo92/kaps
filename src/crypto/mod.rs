pub mod header;
pub mod keys;
pub mod legacy;
pub mod stream;

use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

const NONCE_LEN: usize = 24;

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("the operating system random source is unavailable");
    out
}

/// HKDF-SHA256. `info` separates every use of a key from all others.
pub fn derive<const N: usize>(key: &[u8], salt: &[u8], info: &str) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    Hkdf::<Sha256>::new(Some(salt), key)
        .expand(info.as_bytes(), out.as_mut_slice())
        .expect("output length is a small constant");
    out
}

/// Encrypts a small value with a random nonce, returning `nonce || ciphertext` in base64.
pub fn seal(key: &[u8; 32], context: &str, plain: &[u8]) -> String {
    let nonce = random::<NONCE_LEN>();
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(&nonce.into(), Payload { msg: plain, aad: context.as_bytes() })
        .expect("in-memory encryption cannot fail");
    b64(&[nonce.as_slice(), &sealed].concat())
}

/// Reverses [`seal`]. `None` means a wrong key, a wrong context or modified data.
pub fn unseal(key: &[u8; 32], context: &str, sealed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let raw = STANDARD.decode(sealed).ok()?;
    let (nonce, body) = raw.split_first_chunk::<NONCE_LEN>()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: body, aad: context.as_bytes() })
        .ok()
        .map(Zeroizing::new)
}

pub fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn unb64<const N: usize>(text: &str) -> Option<[u8; N]> {
    STANDARD.decode(text).ok()?.try_into().ok()
}
