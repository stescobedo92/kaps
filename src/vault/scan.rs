//! Finds the files to encrypt, honouring `.kapsignore` and `--exclude`.
use crate::{
    error::{IoContext, KapsError, Result},
    fsutil::FileMeta,
};
use ignore::{overrides::OverrideBuilder, WalkBuilder};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub const IGNORE_FILE: &str = ".kapsignore";

#[derive(Default)]
pub struct ScanOptions {
    pub exclude: Vec<String>,
    pub follow_links: bool,
}

pub struct Found {
    pub path: PathBuf,
    pub size: u64,
    pub meta: FileMeta,
}

/// Paths are relative to the source and always use `/`.
#[derive(Default)]
pub struct Scan {
    pub root: PathBuf,
    pub files: BTreeMap<String, Found>,
    pub dirs: BTreeSet<String>,
    /// Symbolic links and special files, which are not encrypted.
    pub skipped: Vec<String>,
}

impl Scan {
    pub fn bytes(&self) -> u64 {
        self.files.values().map(|f| f.size).sum()
    }
}

pub fn scan(source: &Path, vault: &Path, options: &ScanOptions) -> Result<Scan> {
    let source = fs::canonicalize(source).at(source)?;
    let vault = fs::canonicalize(vault).ok();
    if vault.as_ref() == Some(&source) {
        return Err(KapsError::usage("input and output are the same folder"));
    }

    let mut overrides = OverrideBuilder::new(&source);
    for glob in &options.exclude {
        overrides
            .add(&format!("!{glob}"))
            .ok()
            .filter(|_| !glob.is_empty() && !glob.starts_with('!'))
            .ok_or_else(|| KapsError::usage(format!("invalid --exclude pattern: {glob}")))?;
    }
    let overrides = overrides.build().map_err(|e| KapsError::usage(format!("invalid --exclude: {e}")))?;

    let walk = WalkBuilder::new(&source)
        .standard_filters(false)
        .add_custom_ignore_filename(IGNORE_FILE)
        .overrides(overrides)
        .follow_links(options.follow_links)
        .filter_entry(move |entry| Some(entry.path()) != vault.as_deref())
        .build();

    let mut found = Scan::default();
    for entry in walk {
        let entry =
            entry.map_err(|e| KapsError::Io("reading the source".into(), std::io::Error::other(e)))?;
        if let Some(problem) = entry.error() {
            return Err(KapsError::usage(format!("problem in {IGNORE_FILE}: {problem}")));
        }
        let rel = relative(&source, entry.path())?;
        if rel.is_empty() {
            continue;
        }
        match entry.file_type() {
            Some(t) if t.is_dir() => {
                found.dirs.insert(rel);
            }
            Some(t) if t.is_file() => {
                let meta = fs::metadata(entry.path()).at(entry.path())?;
                let file = Found { path: entry.into_path(), size: meta.len(), meta: FileMeta::of(&meta) };
                found.files.insert(rel, file);
            }
            _ => found.skipped.push(rel),
        }
    }
    found.skipped.sort();
    found.root = source;
    Ok(found)
}

fn relative(source: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(source).expect("walked paths are inside the source");
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    parts
        .map(|p| p.join("/"))
        .ok_or_else(|| KapsError::usage(format!("file name is not valid Unicode: {}", path.display())))
}
