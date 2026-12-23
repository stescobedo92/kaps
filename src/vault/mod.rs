//! A vault is a folder:
//!
//! - `kaps.vault`: the header with the wrapped master key.
//! - `kaps.index`: the encrypted list of files (names, dates, hashes, versions).
//! - `*.kaps`: one encrypted file per source file.
//!
//! Updates are crash-safe. New data is written next to the old one as `*.kaps.tmp`, then
//! `kaps.index.next` is written: from that moment the update is decided, and whoever opens
//! the vault next finishes it.
pub mod scan;

use crate::{
    crypto::{
        b64,
        header::{Header, Unlock, MAX_LEN},
        legacy, random,
        stream::{self, Role},
        unb64, Key,
    },
    error::{IoContext, KapsError, Result},
    fsutil::{self, file_id, printable, safe_join, FileMeta, Restorer, WriteOptions},
};
use rayon::prelude::*;
use scan::{Found, Scan};
use serde::{Deserialize, Serialize};
use std::{
    cell::LazyCell,
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File, TryLockError},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const HEADER: &str = "kaps.vault";
const INDEX: &str = "kaps.index";
const NEXT_INDEX: &str = "kaps.index.next";
const LOCK: &str = "kaps.lock";
const EXT: &str = ".kaps";
const STAGED: &str = ".tmp";
/// Folder for files stored under a random name.
const OBJECTS: &str = "kaps-objects";
const MAX_NAME: usize = 240;
/// What is inside a vault can be read by whoever may read its folder.
const SHARED: WriteOptions = WriteOptions { private: false, replace: true };

#[derive(Clone, Default, Serialize, Deserialize)]
struct Index {
    /// False until the first encryption finishes.
    complete: bool,
    hide_names: bool,
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Entry>,
    /// Stored files this version no longer needs.
    trash: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    stored: String,
    pub size: u64,
    pub meta: FileMeta,
    /// Identifies this exact version of the stored file.
    salt: String,
    sha256: String,
}

pub struct Vault {
    root: PathBuf,
    header: Header,
    key: Key,
    index: Index,
    _lock: Option<File>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

#[derive(Default, Clone, Copy)]
pub struct SyncOptions {
    pub delete: bool,
    pub checksum: bool,
    pub dry_run: bool,
}

#[derive(Default, Debug)]
pub struct SyncReport {
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
    /// In the vault but no longer in the source, and kept.
    pub missing: Vec<String>,
    pub unchanged: u64,
    pub bytes: u64,
}

#[derive(Default)]
pub struct VerifyReport {
    pub files: u64,
    pub bytes: u64,
    pub damaged: Vec<String>,
    /// Encrypted files that the index does not know about.
    pub unknown: Vec<String>,
}

/// Receives progress: bytes processed, and each finished file.
pub trait Progress: Sync {
    fn bytes(&self, n: u64);
    fn file(&self, action: &str, path: &str);
}

enum Change {
    None,
    Metadata,
    Content { new: bool },
}

pub fn is_vault(dir: &Path) -> bool {
    dir.join(HEADER).is_file()
}

/// Reads the header, which needs no password.
pub fn read_header(root: &Path) -> Result<Header> {
    if !is_vault(root) {
        return Err(if legacy::is_vault(root) {
            KapsError::format(
                "this vault uses the 0.1.0 format; restore it with `kaps decrypt` and encrypt it again",
            )
        } else {
            KapsError::format(format!("{} is not a kaps vault", printable(&root.to_string_lossy())))
        });
    }
    let path = root.join(HEADER);
    let mut json = Vec::new();
    File::open(&path).and_then(|f| f.take(MAX_LEN).read_to_end(&mut json)).at(&path)?;
    Header::parse(&json)
}

impl Vault {
    /// Creates an empty vault. The folder must be new or empty.
    pub fn create(root: &Path, header: Header, key: Key, hide_names: bool) -> Result<Self> {
        ensure_empty(root)?;
        fs::create_dir_all(root).at(root)?;
        let lock = lock(root, Access::Write)?;
        let index = Index { hide_names, ..Default::default() };
        let vault = Self { root: root.to_path_buf(), header, key, index, _lock: lock };
        // The index goes first: a folder with a header is always a complete vault.
        vault.write_index(INDEX, &vault.index)?;
        vault.save_header()?;
        Ok(vault)
    }

    pub fn open(root: &Path, unlock: impl FnOnce(&Header) -> Result<Unlock>, access: Access) -> Result<Self> {
        let header = read_header(root)?;
        let key = header.unlock(&unlock(&header)?)?;
        let mut held = lock(root, access)?;
        if access == Access::Read && root.join(NEXT_INDEX).exists() {
            // An interrupted update has to be finished, and that needs the exclusive lock.
            drop(held);
            held = lock(root, Access::Write)?;
        }
        // Another process may have changed the header while the password was being typed.
        let header = read_header(root)?;
        header.authenticate(&key)?;
        let mut vault = Self { root: root.to_path_buf(), header, key, index: Index::default(), _lock: held };
        if root.join(NEXT_INDEX).exists() {
            vault.finish_update()?;
        } else {
            vault.index = vault.read_index(INDEX)?;
        }
        if access == Access::Read && !vault.index.complete {
            return Err(KapsError::integrity(
                "this vault is incomplete, because its first encryption did not finish; continue it with `kaps sync`",
            ));
        }
        Ok(vault)
    }

    pub fn files(&self) -> impl Iterator<Item = (&String, &Entry)> {
        self.index.files.iter()
    }

    pub fn bytes(&self) -> u64 {
        self.index.files.values().fold(0, |sum, f| sum.saturating_add(f.size))
    }

    /// Changes the ways into the vault without touching any data.
    pub fn edit_header(&mut self, edit: impl FnOnce(&mut Header, &Key) -> Result<()>) -> Result<()> {
        edit(&mut self.header, &self.key)?;
        self.save_header()
    }

    /// Makes the vault match the scanned source.
    pub fn sync(
        &mut self, found: &Scan, options: SyncOptions, progress: &impl Progress,
    ) -> Result<SyncReport> {
        if options.delete && found.files.is_empty() && !self.index.files.is_empty() {
            return Err(KapsError::usage(
                "the source is empty, so --delete would erase the whole vault; is the right folder mounted?",
            ));
        }
        let changes: Vec<(&String, &Found, Change)> = found
            .files
            .par_iter()
            .map(|(rel, file)| Ok((rel, file, self.compare(rel, file, options.checksum)?)))
            .collect::<Result<_>>()?;

        let mut report = SyncReport::default();
        for (rel, file, change) in &changes {
            match change {
                Change::None => report.unchanged += 1,
                Change::Metadata => report.updated.push(rel.to_string()),
                Change::Content { new } => {
                    report.bytes += file.size;
                    if *new { &mut report.added } else { &mut report.updated }.push(rel.to_string());
                }
            }
        }
        // On some disks a file still answers to its old name after changing its capitals.
        let present = LazyCell::new(|| -> HashSet<_> {
            found.files.values().filter_map(|file| file_id(&file.path)).collect()
        });
        let renamed = |rel: &str| {
            safe_join(&found.root, rel).ok().and_then(|p| file_id(&p)).is_some_and(|id| present.contains(&id))
        };
        for rel in self.index.files.keys().filter(|rel| !found.files.contains_key(*rel)) {
            // A name cannot be a file and a folder at once, so the source wins.
            let replaced = found.dirs.contains(rel) || ancestors(rel).any(|a| found.files.contains_key(a));
            // A folder that became a link was skipped, not deleted: keep its backup.
            let skipped = found.skipped.iter().any(|s| s == rel || ancestors(rel).any(|a| a == s));
            let list = if replaced || (!skipped && (options.delete || renamed(rel))) {
                &mut report.removed
            } else {
                &mut report.missing
            };
            list.push(rel.clone());
        }
        if options.dry_run {
            return Ok(report);
        }

        self.remove_staged()?;
        let mut next = self.plan(found, &changes, &report);
        let staged: Vec<(String, Entry)> = changes
            .par_iter()
            .filter(|(_, _, change)| matches!(change, Change::Content { .. }))
            .map(|(rel, file, _)| {
                let entry = self.stage(file, &next.files[*rel].stored, progress)?;
                progress.file("encrypted", rel);
                Ok((rel.to_string(), entry))
            })
            .collect::<Result<_>>()?;
        // The new files must be safely on disk before the update is decided.
        self.sync_dirs(staged.iter().map(|(_, entry)| entry.stored.as_str()))?;
        next.files.extend(staged);
        self.write_index(NEXT_INDEX, &next)?;
        self.finish_update()?;
        Ok(report)
    }

    /// Restores every file below `output`. Damaged files are skipped and reported at the
    /// end, so one bad file never blocks the recovery of the others.
    pub fn restore(&self, output: &Path, force: bool, progress: &impl Progress) -> Result<()> {
        if fsutil::is_inside(output, &self.root) {
            return Err(KapsError::usage("the output folder cannot be inside the vault"));
        }
        if !force {
            fsutil::refuse_overwrite(self.index.files.keys().filter_map(|rel| safe_join(output, rel).ok()))?;
        }
        let files = Restorer::new(force);
        files.dir(output)?;
        let parents = self.index.files.keys().flat_map(|rel| ancestors(rel));
        let dirs: BTreeSet<&str> = self.index.dirs.iter().map(String::as_str).chain(parents).collect();
        for path in dirs.iter().filter_map(|dir| safe_join(output, dir).ok()) {
            files.dir(&path)?;
        }
        let results = self.index.files.par_iter().map(|(rel, entry)| {
            let result = safe_join(output, rel).and_then(|path| {
                let path = files.file(&path, rel, |out| self.read_entry(entry, out, progress))?;
                entry.meta.apply(&path)?;
                progress.file("restored", rel);
                Ok(())
            });
            (rel.clone(), result)
        });
        report_restored(
            damaged_files(results.collect())?,
            files.into_renamed(),
            "could not be restored because it is damaged or missing",
            "could not be restored because they are damaged or missing",
        )
    }

    /// Checks every file without writing anything.
    pub fn verify(&self, progress: &impl Progress) -> Result<VerifyReport> {
        let results = self.index.files.par_iter().map(|(rel, entry)| {
            let result = self.read_entry(entry, &mut std::io::sink(), progress);
            if result.is_ok() {
                progress.file("verified", rel);
            }
            (rel.clone(), result)
        });
        let damaged = damaged_files(results.collect())?;
        // The folder of a file may have been created with other capitals.
        let known: HashSet<String> = self.index.files.values().map(|e| e.stored.to_lowercase()).collect();
        let mut unknown = self.stored_files(EXT)?;
        unknown.retain(|f| !known.contains(&f.to_lowercase()));
        Ok(VerifyReport { files: self.index.files.len() as u64, bytes: self.bytes(), damaged, unknown })
    }

    /// Decrypts one file in memory.
    pub fn read_file(&self, rel: &str, progress: &impl Progress) -> Result<Zeroizing<Vec<u8>>> {
        let entry =
            self.index.files.get(rel).ok_or_else(|| {
                KapsError::usage(format!("there is no file '{}' in the vault", printable(rel)))
            })?;
        // The size is only a claim until everything is decrypted.
        let on_disk =
            self.stored_path(&entry.stored).and_then(|p| fs::metadata(&p).at(&p)).map_or(0, |m| m.len());
        let mut data = Zeroizing::new(Vec::with_capacity(entry.size.min(on_disk) as usize));
        self.read_entry(entry, &mut *data, progress)?;
        Ok(data)
    }

    // -- Reading --

    fn read_entry(&self, entry: &Entry, out: &mut impl Write, progress: &impl Progress) -> Result<()> {
        let path = self.stored_path(&entry.stored)?;
        let mut input = BufReader::new(File::open(&path).at(&path)?);
        stream::read_prefix(&mut input, Role::Data)?;
        let salt = unb64::<32>(&entry.salt).ok_or_else(|| KapsError::integrity("damaged index entry"))?;
        let read =
            stream::decrypt(&self.key, Role::Data, Some(&salt), &mut input, out, |n| progress.bytes(n))?;
        if read.bytes != entry.size || b64(&read.sha256) != entry.sha256 {
            return Err(KapsError::integrity("the content does not match the index"));
        }
        Ok(())
    }

    fn read_index(&self, name: &str) -> Result<Index> {
        let path = self.root.join(name);
        let bad = || KapsError::integrity(format!("{name} is missing, damaged or was modified"));
        let file = match File::open(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(bad()),
            other => other.at(&path)?,
        };
        let mut input = BufReader::new(file);
        stream::read_prefix(&mut input, Role::Index).map_err(|_| bad())?;
        let mut json = Zeroizing::new(Vec::new());
        stream::decrypt(&self.key, Role::Index, None, &mut input, &mut *json, |_| ()).map_err(|_| bad())?;
        serde_json::from_slice(&json).map_err(|_| bad())
    }

    // -- Writing --

    fn save_header(&self) -> Result<()> {
        let json = self.header.to_json();
        fsutil::write_atomic(&self.root.join(HEADER), SHARED, |out| out.write_all(&json).during("writing"))?;
        fsutil::sync_dir(&self.root)
    }

    fn write_index(&self, name: &str, index: &Index) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(index).expect("the index is always serializable"));
        fsutil::write_atomic(&self.root.join(name), SHARED, |out| {
            stream::write_prefix(out, Role::Index)?;
            stream::encrypt(&self.key, Role::Index, &mut json.as_slice(), out, |_| ()).map(drop)
        })?;
        fsutil::sync_dir(&self.root)
    }

    fn compare(&self, rel: &str, file: &Found, checksum: bool) -> Result<Change> {
        let Some(entry) = self.index.files.get(rel) else {
            return Ok(Change::Content { new: true });
        };
        let on_disk = self.stored_path(&entry.stored).and_then(|p| fs::metadata(&p).at(&p));
        let intact = on_disk.is_ok_and(|m| m.len() == stream::sealed_len(entry.size));
        let same_date = (entry.meta.secs, entry.meta.nanos) == (file.meta.secs, file.meta.nanos);
        let same_mode = file.meta.mode.is_none() || entry.meta.mode == file.meta.mode;
        Ok(if !intact || entry.size != file.size {
            Change::Content { new: false }
        } else if checksum {
            match hash(&file.path)? == entry.sha256 {
                false => Change::Content { new: false },
                true if same_date && same_mode => Change::None,
                true => Change::Metadata,
            }
        } else if !same_date {
            Change::Content { new: false }
        } else if !same_mode {
            Change::Metadata
        } else {
            Change::None
        })
    }

    /// Builds the next index. Entries with new content only have their stored name decided.
    fn plan(&self, found: &Scan, changes: &[(&String, &Found, Change)], report: &SyncReport) -> Index {
        let old = &self.index;
        let mut next = Index {
            complete: true,
            hide_names: old.hide_names,
            dirs: found.dirs.clone(),
            ..Default::default()
        };
        for rel in &report.missing {
            next.files.insert(rel.clone(), old.files[rel].clone());
            next.dirs.extend(ancestors(rel).map(String::from));
        }
        // Old files stay in place until the update is decided, so their names are taken.
        let mut names = Names {
            root: &self.root,
            hide: old.hide_names,
            dirs: next.dirs.iter().map(|d| d.to_lowercase()).collect(),
            taken: old.files.values().map(|e| e.stored.to_lowercase()).collect(),
        };
        let mut planned = Vec::new();
        for (rel, file, change) in changes {
            let previous = old.files.get(*rel);
            let mut meta = file.meta;
            meta.mode = meta.mode.or(previous.and_then(|p| p.meta.mode));
            let entry = match (change, previous) {
                (Change::None | Change::Metadata, Some(p)) => Entry { meta, ..p.clone() },
                (_, Some(p)) if !p.stored.starts_with(OBJECTS) && names.fits(&p.stored) => {
                    Entry { meta, ..p.clone() }
                }
                _ => Entry {
                    stored: names.pick(rel),
                    size: file.size,
                    meta,
                    salt: String::new(),
                    sha256: String::new(),
                },
            };
            planned.push((rel.to_string(), entry));
        }
        next.files.extend(planned);
        let kept: HashSet<&str> = next.files.values().map(|e| e.stored.as_str()).collect();
        next.trash =
            old.files.values().map(|e| &e.stored).filter(|s| !kept.contains(s.as_str())).cloned().collect();
        next
    }

    /// Encrypts one source file next to its final place.
    fn stage(&self, file: &Found, stored: &str, progress: &impl Progress) -> Result<Entry> {
        let path = self.stored_path(&format!("{stored}{STAGED}"))?;
        let parent = path.parent().expect("joined paths have a parent");
        fs::create_dir_all(parent).at(parent)?;
        let mut input = File::open(&file.path).at(&file.path)?;
        let mut out = BufWriter::new(File::create_new(&path).at(&path)?);
        stream::write_prefix(&mut out, Role::Data)?;
        let done = stream::encrypt(&self.key, Role::Data, &mut input, &mut out, |n| progress.bytes(n))?;
        out.into_inner().map_err(|e| e.into_error()).and_then(|f| f.sync_all()).at(&path)?;
        Ok(Entry {
            stored: stored.to_owned(),
            size: done.bytes,
            meta: file.meta,
            salt: b64(&done.salt),
            sha256: b64(&done.sha256),
        })
    }

    /// Applies `kaps.index.next`. Safe to repeat after being interrupted at any point.
    fn finish_update(&mut self) -> Result<()> {
        let next = self.read_index(NEXT_INDEX)?;
        // Check it all before touching anything: somebody else may have prepared the vault.
        let trash = next.trash.iter().map(|stored| self.stored_path(stored)).collect::<Result<Vec<_>>>()?;
        let staged = self.stored_files(&format!("{EXT}{STAGED}"))?;
        for name in &staged {
            let from = self.stored_path(name)?;
            fsutil::rename(&from, &from.with_extension(""))?; // drops ".tmp"
        }
        self.sync_dirs(staged.iter().map(String::as_str))?;
        for path in &trash {
            match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).at(path),
                _ => {}
            }
            // Tidy up folders that became empty; a folder in use simply refuses.
            for parent in path.ancestors().skip(1).take_while(|p| *p != self.root) {
                if fs::remove_dir(parent).is_err() {
                    break;
                }
            }
        }
        fsutil::rename(&self.root.join(NEXT_INDEX), &self.root.join(INDEX))?;
        fsutil::sync_dir(&self.root)?;
        self.index = next;
        Ok(())
    }

    /// Deletes leftovers of an update that was interrupted before being decided.
    fn remove_staged(&self) -> Result<()> {
        for staged in self.stored_files(&format!("{EXT}{STAGED}"))? {
            let path = self.stored_path(&staged)?;
            fs::remove_file(&path).at(&path)?;
        }
        Ok(())
    }

    /// Path of an encrypted file. The name comes from the vault, which somebody else may
    /// have written, so it must be a `.kaps` file and no link is followed.
    fn stored_path(&self, stored: &str) -> Result<PathBuf> {
        if !stored.strip_suffix(STAGED).unwrap_or(stored).ends_with(EXT) {
            return Err(KapsError::integrity(format!("{} is not an encrypted file", printable(stored))));
        }
        let path = safe_join(&self.root, stored)?;
        match path.ancestors().take_while(|p| *p != self.root).find(|p| is_link(p)) {
            Some(link) => Err(link_error(link)),
            None => Ok(path),
        }
    }

    /// Flushes every folder that leads to these files.
    fn sync_dirs<'a>(&self, stored: impl Iterator<Item = &'a str>) -> Result<()> {
        let dirs: BTreeSet<&str> = stored.flat_map(ancestors).collect();
        for dir in dirs {
            fsutil::sync_dir(&safe_join(&self.root, dir)?)?;
        }
        fsutil::sync_dir(&self.root)
    }

    /// Files inside the vault whose name ends with `suffix`.
    fn stored_files(&self, suffix: &str) -> Result<Vec<String>> {
        fn walk(dir: &Path, rel: &str, suffix: &str, out: &mut Vec<String>) -> Result<()> {
            for entry in fs::read_dir(dir).at(dir)? {
                let entry = entry.at(dir)?;
                let Ok(name) = entry.file_name().into_string() else { continue };
                let rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
                let kind = entry.file_type().at(dir)?;
                if kind.is_dir() {
                    walk(&entry.path(), &rel, suffix, out)?;
                } else if kind.is_file() && rel.ends_with(suffix) {
                    out.push(rel);
                }
            }
            Ok(())
        }
        let mut out = Vec::new();
        walk(&self.root, "", suffix, &mut out)?;
        out.sort();
        Ok(out)
    }
}

/// Decides where new files are stored. Names are compared in lower case, because the vault
/// may live on a disk that does not tell `a` from `A`.
struct Names<'a> {
    root: &'a Path,
    hide: bool,
    /// Folders the vault is going to have.
    dirs: HashSet<String>,
    /// Encrypted files that exist or were already given a name.
    taken: HashSet<String>,
}

impl Names<'_> {
    /// Uses `<path>.kaps`, or a random name when names are hidden or that one would clash.
    fn pick(&mut self, rel: &str) -> String {
        let clear = format!("{rel}{EXT}");
        let name = if self.hide || self.clashes(&clear) { object_name() } else { clear };
        self.taken.insert(name.to_lowercase());
        name
    }

    fn clashes(&self, stored: &str) -> bool {
        let folded = stored.to_lowercase();
        let own_file = |dir: &str| [HEADER, INDEX, NEXT_INDEX, LOCK].contains(&dir);
        !self.fits(stored)
            || self.on_disk(stored)
            || self.taken.contains(&folded)
            || ancestors(&folded).any(|dir| self.taken.contains(dir) || own_file(dir))
            || stored.split('/').any(|part| part.len() > MAX_NAME + EXT.len())
    }

    /// Whether no folder needs this name, or the one the file has while it is being written.
    fn fits(&self, stored: &str) -> bool {
        let staged = format!("{stored}{STAGED}");
        !self.dirs.contains(&stored.to_lowercase())
            && !self.dirs.contains(&staged.to_lowercase())
            && !self.on_disk(&staged)
    }

    /// Looking at the disk also covers systems that treat some accents as equal.
    fn on_disk(&self, stored: &str) -> bool {
        safe_join(self.root, stored).map_or(true, |path| path.symlink_metadata().is_ok())
    }
}

fn is_link(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
}

fn link_error(path: &Path) -> KapsError {
    let path = printable(&path.to_string_lossy());
    KapsError::integrity(format!("there is a link inside the vault, and kaps never creates them: {path}"))
}

fn object_name() -> String {
    let id: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
    format!("{OBJECTS}/{}/{}{EXT}", &id[..2], &id[2..])
}

/// `a/b/c` -> `a/b`, `a`
fn ancestors(rel: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(rel.rsplit_once('/').map(|(p, _)| p), |p| p.rsplit_once('/').map(|(p, _)| p))
}

fn hash(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path).at(path)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut HashWriter(&mut hash)).at(path)?;
    Ok(b64(&hash.finalize()))
}

struct HashWriter<'a>(&'a mut sha2::Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        sha2::Digest::update(self.0, buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn ensure_empty(dir: &Path) -> Result<()> {
    if is_vault(dir) {
        return Err(KapsError::usage(format!(
            "{} is already a vault; use `kaps sync` to update it",
            dir.display()
        )));
    }
    match fs::read_dir(dir).map(|mut entries| entries.next().is_none()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(KapsError::usage(format!(
            "{} is not empty; choose a new folder for the vault",
            dir.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).at(dir),
    }
}

/// Keeps writers apart from everybody else. Readers skip the lock when there is no lock
/// file, so vaults on read-only media keep working.
fn lock(root: &Path, access: Access) -> Result<Option<File>> {
    let path = root.join(LOCK);
    if is_link(&path) {
        return Err(link_error(&path));
    }
    let (file, taken) = match access {
        Access::Write => {
            let file =
                File::options().read(true).write(true).create(true).truncate(false).open(&path).at(&path)?;
            let taken = file.try_lock();
            (file, taken)
        }
        Access::Read => {
            let Ok(file) = File::open(&path) else { return Ok(None) };
            let taken = file.try_lock_shared();
            (file, taken)
        }
    };
    match taken {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Err(KapsError::Io(
            "another kaps is using this vault".into(),
            std::io::ErrorKind::ResourceBusy.into(),
        )),
        // Some network file systems have no locks at all.
        Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => Ok(None),
        Err(TryLockError::Error(e)) => Err(e).at(&path),
    }
}

/// Separates damaged files from real I/O failures (full disk, permissions...).
fn damaged_files(results: Vec<(String, Result<()>)>) -> Result<Vec<String>> {
    let mut damaged = Vec::new();
    for (rel, result) in results {
        match result {
            Ok(()) => {}
            Err(KapsError::Io(_, e)) if e.kind() == std::io::ErrorKind::NotFound => damaged.push(rel),
            Err(e @ (KapsError::Io(..) | KapsError::Usage(_) | KapsError::Credentials(_))) => return Err(e),
            Err(KapsError::Integrity { .. } | KapsError::Format(_)) => damaged.push(rel),
        }
    }
    Ok(damaged)
}

/// The result of restoring: what was lost, and what could not keep its name.
pub fn report_restored(damaged: Vec<String>, renamed: Vec<String>, one: &str, many: &str) -> Result<()> {
    let result = report_damaged(damaged, one, many);
    if renamed.is_empty() {
        return result;
    }
    let list: Vec<_> = renamed.iter().map(|r| format!("\n  {}", printable(r))).collect();
    let note = format!("some files got another name, because theirs was taken:{}", list.concat());
    Err(match result {
        Err(KapsError::Integrity { message, files }) => {
            KapsError::Integrity { message: format!("{message}\n{note}"), files }
        }
        _ => KapsError::Io(
            "everything was restored, but not exactly".into(),
            std::io::Error::new(std::io::ErrorKind::AlreadyExists, note),
        ),
    })
}

pub fn report_damaged(files: Vec<String>, one: &str, many: &str) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let subject =
        if files.len() == 1 { format!("1 file {one}") } else { format!("{} files {many}", files.len()) };
    let list: Vec<_> = files.iter().map(|f| format!("\n  {}", printable(f))).collect();
    Err(KapsError::Integrity { message: format!("{subject}:{}", list.concat()), files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::Identity;

    struct Silent;
    impl Progress for Silent {
        fn bytes(&self, _: u64) {}
        fn file(&self, _: &str, _: &str) {}
    }

    struct Fixture {
        dir: tempfile::TempDir,
        id: Identity,
    }

    impl Fixture {
        fn new(hide_names: bool) -> Self {
            let f = Self { dir: tempfile::tempdir().unwrap(), id: Identity::generate() };
            f.write("a", "a1");
            f.write("b", "b1");
            let (header, key) = Header::create(None, &[f.id.recipient()]).unwrap();
            Vault::create(&f.root(), header, key, hide_names)
                .unwrap()
                .sync(&f.scan(), SyncOptions::default(), &Silent)
                .unwrap();
            f
        }
        fn root(&self) -> PathBuf {
            self.dir.path().join("vault")
        }
        fn write(&self, rel: &str, text: &str) {
            fs::create_dir_all(self.dir.path().join("src")).unwrap();
            fs::write(self.dir.path().join("src").join(rel), text).unwrap();
        }
        fn scan(&self) -> Scan {
            scan::scan(&self.dir.path().join("src"), &self.root(), &Default::default()).unwrap()
        }
        fn open(&self, access: Access) -> Result<Vault> {
            Vault::open(&self.root(), |_| Ok(Unlock::Identities(vec![self.id.clone()])), access)
        }
        /// Does everything `sync` does up to the moment of deciding the update.
        fn prepare_update(&self) -> (Vault, Index) {
            let vault = self.open(Access::Write).unwrap();
            let found = self.scan();
            let changes: Vec<_> =
                found.files.iter().map(|(r, f)| (r, f, vault.compare(r, f, false).unwrap())).collect();
            let gone = vault.index.files.keys().filter(|r| !found.files.contains_key(*r)).cloned();
            let report = SyncReport { removed: gone.collect(), ..Default::default() };
            let mut next = vault.plan(&found, &changes, &report);
            for (rel, file, change) in &changes {
                if matches!(change, Change::Content { .. }) {
                    let entry = vault.stage(file, &next.files[*rel].stored, &Silent).unwrap();
                    next.files.insert(rel.to_string(), entry);
                }
            }
            (vault, next)
        }
        fn content(&self, rel: &str) -> String {
            let data = self.open(Access::Read).unwrap().read_file(rel, &Silent).unwrap();
            String::from_utf8(data.to_vec()).unwrap()
        }
        fn change_everything(&self) {
            self.write("a", "a2 longer");
            self.write("c", "c1");
            fs::remove_file(self.dir.path().join("src/b")).unwrap();
        }
    }

    #[test]
    fn interrupted_before_the_decision_keeps_the_old_version() {
        for hide in [false, true] {
            let f = Fixture::new(hide);
            f.change_everything();
            drop(f.prepare_update()); // the process dies here
            assert_eq!(f.content("a"), "a1");
            assert_eq!(f.content("b"), "b1");
            let mut vault = f.open(Access::Write).unwrap();
            vault.sync(&f.scan(), SyncOptions { delete: true, ..Default::default() }, &Silent).unwrap();
            assert!(vault.stored_files(STAGED).unwrap().is_empty());
            assert!(vault.verify(&Silent).unwrap().unknown.is_empty());
        }
    }

    #[test]
    fn interrupted_after_the_decision_is_finished_by_the_next_command() {
        for hide in [false, true] {
            for renamed in 0..=2 {
                let f = Fixture::new(hide);
                f.change_everything();
                let (vault, next) = f.prepare_update();
                vault.write_index(NEXT_INDEX, &next).unwrap();
                for staged in vault.stored_files(STAGED).unwrap().iter().take(renamed) {
                    let from = f.root().join(staged);
                    fs::rename(&from, from.with_extension("")).unwrap();
                }
                drop(vault); // the process dies here
                assert_eq!(f.content("a"), "a2 longer", "hide={hide} renamed={renamed}");
                assert_eq!(f.content("c"), "c1");
                let vault = f.open(Access::Read).unwrap();
                assert!(!vault.index.files.contains_key("b"));
                let report = vault.verify(&Silent).unwrap();
                assert!(report.damaged.is_empty() && report.unknown.is_empty());
                assert!(!f.root().join(NEXT_INDEX).exists());
            }
        }
    }

    #[test]
    fn a_hostile_vault_cannot_write_outside_the_output_folder() {
        let f = Fixture::new(false);
        let mut vault = f.open(Access::Write).unwrap();
        let entry = vault.index.files["a"].clone();
        vault.index.files.insert("../escaped".into(), entry);
        vault.index.dirs.insert("../escaped-dir".into());
        let out = f.dir.path().join("deep/out");
        let err = vault.restore(&out, false, &Silent).unwrap_err();
        assert!(matches!(err, KapsError::Integrity { ref files, .. } if files == &["../escaped"]));
        assert!(!f.dir.path().join("deep/escaped").exists());
        assert!(!f.dir.path().join("deep/escaped-dir").exists());
        assert!(out.join("a").exists());
    }

    #[test]
    fn long_names_are_stored_under_a_short_one() {
        let f = Fixture::new(false);
        let long = "n".repeat(250);
        f.write(&long, "x");
        f.open(Access::Write).unwrap().sync(&f.scan(), SyncOptions::default(), &Silent).unwrap();
        assert_eq!(f.content(&long), "x");
    }

    #[test]
    fn a_hostile_update_cannot_delete_anything_else() {
        for trash in ["link/victim.kaps", "../outside/victim.kaps", "kaps.vault"] {
            let f = Fixture::new(false);
            let outside = f.dir.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("victim.kaps"), "precious").unwrap();
            link_dir(&outside, &f.root().join("link"));
            let vault = f.open(Access::Write).unwrap();
            let next = Index { trash: vec![trash.into()], ..vault.index.clone() };
            vault.write_index(NEXT_INDEX, &next).unwrap();
            drop(vault);
            let _ = f.open(Access::Read);
            assert!(outside.join("victim.kaps").exists(), "{trash}");
            assert!(f.root().join(HEADER).exists(), "{trash}");
        }
    }

    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
    }

    /// Restores a vault where `A` is a copy of `b`, and `B` is a folder.
    #[test]
    fn names_the_disk_cannot_tell_apart_are_all_restored() {
        for force in [false, true] {
            let f = Fixture::new(false);
            let mut vault = f.open(Access::Write).unwrap();
            let other = vault.index.files["b"].clone();
            vault.index.files.insert("A".into(), other.clone());
            vault.index.files.insert("B/x".into(), other);
            vault.index.dirs.insert("B".into());
            let out = f.dir.path().join("out");
            if force {
                fs::create_dir(&out).unwrap();
                fs::write(out.join("a"), "from before").unwrap();
            }
            let result = vault.restore(&out, force, &Silent);
            let mut found: Vec<_> = fs::read_dir(&out).unwrap().map(|e| e.unwrap().path()).collect();
            found.retain(|p| p.is_file());
            let mut found: Vec<_> = found.iter().map(|p| fs::read_to_string(p).unwrap()).collect();
            found.sort();
            assert_eq!(found, ["a1", "b1", "b1"], "force={force} {result:?}");
            let same = out.join("b").is_dir();
            assert_eq!(result.is_err(), same, "force={force} {result:?}");
            if let Err(e) = result {
                assert_eq!(e.exit_code(), 1);
                assert!(e.to_string().contains("(2)"), "{e}");
            }
        }
    }

    #[test]
    fn an_absurd_size_is_an_error_and_not_a_crash() {
        let f = Fixture::new(false);
        let mut vault = f.open(Access::Read).unwrap();
        vault.index.files.get_mut("a").unwrap().size = u64::MAX;
        assert!(vault.read_file("a", &Silent).is_err());
        vault.bytes();
        vault.compare("a", &f.scan().files["a"], false).unwrap();
    }

    #[test]
    fn an_unfinished_first_encryption_is_not_a_valid_backup() {
        let f = Fixture::new(false);
        fs::remove_dir_all(f.root()).unwrap();
        let (header, key) = Header::create(None, &[f.id.recipient()]).unwrap();
        drop(Vault::create(&f.root(), header, key, false).unwrap());
        assert!(matches!(f.open(Access::Read), Err(KapsError::Integrity { .. })));
        f.open(Access::Write).unwrap().sync(&f.scan(), SyncOptions::default(), &Silent).unwrap();
        assert_eq!(f.content("a"), "a1");
    }
}
