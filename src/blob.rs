//! A single encrypted file or stream: `prefix | header length | header | data`.
use crate::{
    crypto::{
        header::{Header, Unlock, MAX_LEN},
        stream::{self, Role},
        Key,
    },
    error::{IoContext, KapsError, Result},
    fsutil::{self, FileMeta, WriteOptions},
};
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    path::Path,
};

pub fn encrypt(
    mut header: Header, key: &Key, meta: Option<FileMeta>, input: &mut impl Read, out: &mut impl Write,
    tick: impl Fn(u64),
) -> Result<u64> {
    if let Some(meta) = meta {
        header.set_meta(key, &serde_json::to_vec(&meta).expect("metadata is always serializable"));
    }
    write_header(&header, out)?;
    Ok(stream::encrypt(key, Role::Blob, input, out, tick)?.bytes)
}

/// Decrypts and returns the size and the metadata stored with the file.
pub fn decrypt(
    header: &Header, key: &Key, input: &mut impl Read, out: &mut impl Write, tick: impl Fn(u64),
) -> Result<(u64, Option<FileMeta>)> {
    let bytes = stream::decrypt(key, Role::Blob, None, input, out, tick)?.bytes;
    Ok((bytes, header.meta(key).and_then(|m| serde_json::from_slice(&m).ok())))
}

pub fn read_header(input: &mut impl Read) -> Result<Header> {
    stream::read_prefix(input, Role::Blob)?;
    let mut len = [0u8; 4];
    input.read_exact(&mut len).during("reading the header")?;
    let len = u64::from(u32::from_be_bytes(len));
    if len > MAX_LEN {
        return Err(KapsError::format("the kaps header is damaged"));
    }
    let mut json = Vec::new();
    input.take(len).read_to_end(&mut json).during("reading the header")?;
    Header::parse(&json)
}

/// Rewrites only the header, copying the encrypted data as it is.
pub fn edit_header(
    path: &Path, unlock: impl FnOnce(&Header) -> Result<Unlock>,
    edit: impl FnOnce(&mut Header, &Key) -> Result<()>,
) -> Result<()> {
    let mut input = BufReader::new(File::open(path).at(path)?);
    let mut header = read_header(&mut input)?;
    let key = header.unlock(&unlock(&header)?)?;
    edit(&mut header, &key)?;
    let permissions = std::fs::metadata(path).at(path)?.permissions();
    fsutil::write_atomic(path, WriteOptions { private: true, replace: true }, |out| {
        write_header(&header, out)?;
        std::io::copy(&mut input, out).at(path)?;
        drop(input); // Windows cannot replace a file that is still open
        Ok(())
    })?;
    std::fs::set_permissions(path, permissions).at(path)
}

fn write_header(header: &Header, out: &mut impl Write) -> Result<()> {
    let json = header.to_json();
    stream::write_prefix(out, Role::Blob)?;
    out.write_all(&(json.len() as u32).to_be_bytes()).during("writing")?;
    out.write_all(&json).during("writing")
}
