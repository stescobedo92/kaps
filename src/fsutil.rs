//! File system helpers: atomic writes, safe path joining and file metadata.
use crate::error::{IoContext, KapsError, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Default)]
pub struct WriteOptions {
    /// Only readable by the current user until its final permissions are set. Windows files
    /// always inherit the permissions of their folder.
    pub private: bool,
    /// Without this, a file that already exists is an error, even one created meanwhile.
    pub replace: bool,
}

/// Writes a file so that it either appears complete or not at all.
pub fn write_atomic<T>(
    path: &Path, options: WriteOptions, write: impl FnOnce(&mut BufWriter<&mut fs::File>) -> Result<T>,
) -> Result<T> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut builder = tempfile::Builder::new();
    builder.prefix(".kaps-").suffix(".tmp");
    #[cfg(unix)]
    if !options.private {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o666)); // reduced by the umask
    }
    #[cfg(not(unix))]
    let _ = options.private;
    let mut tmp = builder.tempfile_in(dir).at(dir)?;
    let mut out = BufWriter::new(tmp.as_file_mut());
    let value = write(&mut out)?;
    out.flush().at(path)?;
    drop(out);
    tmp.as_file().sync_all().at(path)?;

    let mut tmp = Some(tmp.into_temp_path());
    let mut persist = |replace: bool| {
        with_retry(|| {
            let file = tmp.take().expect("put back after every failure");
            let result = if replace { file.persist(path) } else { file.persist_noclobber(path) };
            result.map_err(|e| {
                tmp = Some(e.path);
                e.error
            })
        })
    };
    let exists = || path.symlink_metadata().is_ok();
    match persist(options.replace) {
        Err(_) if !options.replace && exists() => refuse_overwrite(std::iter::once(path.to_path_buf()))?,
        // Some network disks cannot rename without replacing.
        Err(_) if !options.replace => persist(true).at(path)?,
        other => other.at(path)?,
    }
    Ok(value)
}

/// Renames over an existing file.
pub fn rename(from: &Path, to: &Path) -> Result<()> {
    with_retry(|| fs::rename(from, to)).at(to)
}

/// On Windows, antivirus and indexers can hold a new file for a moment, so "access denied"
/// is retried briefly.
fn with_retry(mut action: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let mut wait = Duration::from_millis(10);
    loop {
        match action() {
            Err(e)
                if cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied && wait.as_millis() < 700 =>
            {
                std::thread::sleep(wait);
                wait *= 2;
            }
            other => return other,
        }
    }
}

/// Makes renames and new files in a folder survive a power cut, where the system allows it.
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> Result<()> {
    use io::ErrorKind::{InvalidInput, PermissionDenied, Unsupported};
    match fs::File::open(dir).and_then(|d| d.sync_all()) {
        Err(e) if matches!(e.kind(), InvalidInput | PermissionDenied | Unsupported) => Ok(()),
        other => other.at(dir),
    }
}

#[cfg(not(unix))]
pub fn sync_dir(_: &Path) -> Result<()> {
    Ok(())
}

/// Whether `path`, which may not exist yet, is `root` or something below it.
pub fn is_inside(path: &Path, root: &Path) -> bool {
    let (Ok(path), Ok(root)) = (std::path::absolute(path), fs::canonicalize(root)) else { return false };
    path.ancestors().find_map(|p| fs::canonicalize(p).ok()).is_some_and(|real| real.starts_with(root))
}

pub fn refuse_overwrite(paths: impl Iterator<Item = PathBuf>) -> Result<()> {
    let existing: Vec<_> = paths.filter(|p| p.symlink_metadata().is_ok()).collect();
    match existing.as_slice() {
        [] => Ok(()),
        [one] => Err(KapsError::usage(format!(
            "{} already exists (use --force to replace it)",
            printable(&one.to_string_lossy())
        ))),
        [first, rest @ ..] => Err(KapsError::usage(format!(
            "{} and {} more files already exist (use --force to replace them)",
            printable(&first.to_string_lossy()),
            rest.len()
        ))),
    }
}

/// Joins a `/`-separated path that came out of a vault. Vaults may be written by other
/// people, so anything that could escape `root` is refused.
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for part in rel.split('/') {
        let bad = part.is_empty() || part == "." || part == ".." || part.contains('\0');
        if bad || (cfg!(windows) && !valid_windows_name(part)) {
            return Err(KapsError::format(format!("unsafe or unsupported path: {}", printable(rel))));
        }
        path.push(part);
    }
    Ok(path)
}

fn valid_windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end().to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.chars().count() == 1 && n.chars().all(|c| "123456789¹²³".contains(c)))
    };
    let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str());
    !(device
        || numbered("COM")
        || numbered("LPT")
        || name.ends_with(['.', ' '])
        || name.contains(|c: char| c.is_control() || "\\:*?\"<>|".contains(c)))
}

/// Makes a name safe to print: control characters could manipulate the terminal.
pub fn printable(name: &str) -> String {
    name.chars().flat_map(|c| if c.is_control() { c.escape_default().collect() } else { vec![c] }).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub secs: i64,
    pub nanos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl FileMeta {
    pub fn of(meta: &fs::Metadata) -> Self {
        let (secs, nanos) = match meta.modified().unwrap_or(UNIX_EPOCH).duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => match (e.duration().as_secs() as i64, e.duration().subsec_nanos()) {
                (s, 0) => (-s, 0),
                (s, n) => (-s - 1, 1_000_000_000 - n),
            },
        };
        #[cfg(unix)]
        let mode = Some(std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777);
        #[cfg(not(unix))]
        let mode = None;
        Self { secs, nanos, mode }
    }

    /// Applies date and permissions to a restored file.
    pub fn apply(&self, path: &Path) -> Result<()> {
        if let Some(time) = self.time() {
            fs::File::options().write(true).open(path).and_then(|f| f.set_modified(time)).at(path)?;
        }
        #[cfg(unix)]
        if let Some(mode) = self.mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777)).at(path)?;
        }
        Ok(())
    }

    fn time(&self) -> Option<SystemTime> {
        let whole = Duration::from_secs(self.secs.unsigned_abs());
        let base = if self.secs >= 0 { UNIX_EPOCH.checked_add(whole) } else { UNIX_EPOCH.checked_sub(whole) };
        base?.checked_add(Duration::from_nanos(self.nanos.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_join_refuses_to_leave_the_root() {
        let root = Path::new("root");
        for bad in ["../x", "a/../../x", "/etc/passwd", "a//b", "", ".", "a/.", "a\0b"] {
            assert!(safe_join(root, bad).is_err(), "{bad:?}");
        }
        assert_eq!(safe_join(root, "a/..b/c").unwrap(), root.join("a").join("..b").join("c"));
    }

    #[cfg(windows)]
    #[test]
    fn safe_join_refuses_names_windows_would_reinterpret() {
        for bad in ["C:/x", "a\\..\\..\\x", "f.txt:stream", "NUL", "com1.txt", "x ", "x."] {
            assert!(safe_join(Path::new("root"), bad).is_err(), "{bad:?}");
        }
        assert!(safe_join(Path::new("root"), "console/com10").is_ok());
    }

    #[test]
    fn dates_before_1970_survive() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let meta = FileMeta { secs: -2, nanos: 500_000_000, mode: None };
        meta.apply(tmp.path()).unwrap();
        let read = FileMeta::of(&tmp.path().metadata().unwrap());
        assert_eq!((read.secs, read.nanos), (meta.secs, meta.nanos));
    }

    #[test]
    fn a_failed_atomic_write_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "old").unwrap();
        let options = WriteOptions { private: true, replace: true };
        let result: Result<()> = write_atomic(&path, options, |out| {
            out.write_all(b"half").unwrap();
            Err(KapsError::integrity("boom"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_file_created_meanwhile_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let result = write_atomic(&path, WriteOptions::default(), |_| {
            fs::write(&path, "somebody else's").unwrap();
            Ok(())
        });
        assert!(matches!(result, Err(KapsError::Usage(_))));
        assert_eq!(fs::read(&path).unwrap(), b"somebody else's");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
