//! Read-only support for the 0.1.0 format: a `.salt` file next to files stored as
//! `IV || AES-256-CBC(PKCS#7)`. It has no integrity protection.
use crate::{
    error::{IoContext, KapsError, Result},
    fsutil::{self, Restorer},
};
use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const SALT_FILE: &str = ".salt";
const PBKDF2_ITERATIONS: u32 = 100_000;
const PASSWORD_CHECK_FILES: usize = 8;

pub fn is_vault(dir: &Path) -> bool {
    fs::metadata(dir.join(SALT_FILE)).is_ok_and(|m| m.is_file() && m.len() == 16)
}

pub struct Restored {
    pub files: u64,
    pub bytes: u64,
    /// Files that are damaged or did not come from kaps.
    pub failed: Vec<String>,
    /// Files that needed another name.
    pub renamed: Vec<String>,
}

/// Restores a 0.1.0 vault. Files that cannot be decrypted are skipped and reported.
pub fn decrypt(vault: &Path, output: &Path, password: &str, force: bool) -> Result<Restored> {
    if fsutil::is_inside(output, vault) {
        return Err(KapsError::usage("the output folder cannot be inside the vault"));
    }
    let salt = fs::read(vault.join(SALT_FILE)).at(&vault.join(SALT_FILE))?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, key.as_mut_slice());

    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    collect(vault, Path::new(""), &mut dirs, &mut files)?;
    files.retain(|(rel, _)| rel != Path::new(SALT_FILE));
    let open = |rel: &Path| -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = vault.join(rel);
        Ok(open_file(&key, &fs::read(&path).at(&path)?))
    };

    // Bad padding is the only sign of a wrong password, and one in 256 goes unnoticed on a
    // single file. So ask several files that have the right shape before writing anything.
    let right_shape = |len: &Option<u64>| len.is_some_and(|len| len >= 32 && len % 16 == 0);
    let sample: Vec<_> =
        files.iter().filter(|(_, len)| right_shape(len)).take(PASSWORD_CHECK_FILES).collect();
    let mut good = 0;
    for (rel, _) in &sample {
        good += usize::from(open(rel)?.is_some());
    }
    if good * 2 < sample.len() {
        return Err(KapsError::Credentials("wrong password".into()));
    }
    if !force {
        fsutil::refuse_overwrite(files.iter().map(|(rel, _)| output.join(rel)))?;
    }

    let target = Restorer::new(force);
    target.dir(output)?;
    for rel in &dirs {
        target.dir(&output.join(rel))?;
    }
    let mut restored = Restored { files: 0, bytes: 0, failed: Vec::new(), renamed: Vec::new() };
    for (rel, len) in &files {
        let name = rel.iter().map(|part| part.to_string_lossy()).collect::<Vec<_>>().join("/");
        // Links have no length here: 0.1.0 never created them.
        let Some(plain) = len.map_or(Ok(None), |_| open(rel))? else {
            restored.failed.push(name);
            continue;
        };
        target.file(&output.join(rel), &name, |out| out.write_all(&plain).during("writing"))?;
        restored.files += 1;
        restored.bytes += plain.len() as u64;
    }
    restored.renamed = target.into_renamed();
    Ok(restored)
}

fn open_file(key: &[u8; 32], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (iv, body) = data.split_first_chunk::<16>()?;
    cbc::Decryptor::<aes::Aes256>::new(key.into(), iv.into())
        .decrypt_padded_vec::<Pkcs7>(body)
        .ok()
        .map(Zeroizing::new)
}

fn collect(
    root: &Path, rel: &Path, dirs: &mut Vec<PathBuf>, files: &mut Vec<(PathBuf, Option<u64>)>,
) -> Result<()> {
    let dir = root.join(rel);
    for entry in fs::read_dir(&dir).at(&dir)? {
        let entry = entry.at(&dir)?;
        let rel = rel.join(entry.file_name());
        let kind = entry.file_type().at(&dir)?;
        if kind.is_dir() {
            dirs.push(rel.clone());
            collect(root, &rel, dirs, files)?;
        } else {
            let len = if kind.is_file() { Some(entry.metadata().at(&dir)?.len()) } else { None };
            files.push((rel, len));
        }
    }
    Ok(())
}
