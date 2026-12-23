use super::{
    credentials::{read_recipients, replacement_password, UnlockArgs},
    ui::{count, size, Ui},
    DecryptArgs, EncryptArgs, KeygenArgs, OpenArgs, RecipientsCommand, RekeyArgs, SourceArgs, SyncArgs,
};
use crate::{
    blob,
    crypto::{header::Header, keys::Identity, legacy, Key},
    error::{IoContext, KapsError, Result},
    fsutil::{self, printable, FileMeta, WriteOptions},
    vault::{
        self,
        scan::{scan, Scan, ScanOptions},
        Access, Progress, SyncOptions, SyncReport, Vault,
    },
};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
};

fn is_std(path: &Path) -> bool {
    path.as_os_str() == "-"
}

/// Opens a file or standard input.
fn open_input(path: &Path) -> Result<Box<dyn Read>> {
    Ok(if is_std(path) {
        Box::new(BufReader::new(io::stdin()))
    } else {
        Box::new(BufReader::new(File::open(path).at(path)?))
    })
}

/// Runs `write` on standard output, or on a file that only appears if everything went well.
fn write_output<T>(
    path: &Path, options: WriteOptions, write: impl FnOnce(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    if is_std(path) {
        let mut out = BufWriter::new(io::stdout().lock());
        let value = write(&mut out)?;
        out.flush().during("writing to standard output")?;
        Ok(value)
    } else {
        fsutil::write_atomic(path, options, |out| write(out))
    }
}

/// Fails early, before asking for a password, when the output file cannot be used.
fn check_output_file(path: &Path, force: bool) -> Result<()> {
    if is_std(path) {
        return Ok(());
    }
    if path.is_dir() {
        return Err(KapsError::usage(format!("{} is a folder; give a file name", path.display())));
    }
    if force {
        Ok(())
    } else {
        fsutil::refuse_overwrite(std::iter::once(path.to_path_buf()))
    }
}

pub fn encrypt(args: EncryptArgs, ui: &Ui) -> Result<()> {
    if !is_std(&args.input) && fs::metadata(&args.input).at(&args.input)?.is_dir() {
        encrypt_folder(args, ui)
    } else {
        encrypt_file(args, ui)
    }
}

fn encrypt_file(args: EncryptArgs, ui: &Ui) -> Result<()> {
    if args.hide_names {
        return Err(KapsError::usage("--hide-names only works with folders"));
    }
    check_output_file(&args.output, args.force)?;
    let source = if is_std(&args.input) { None } else { Some(fs::metadata(&args.input).at(&args.input)?) };
    if args.source.dry_run {
        ui.line(&printable(&args.input.to_string_lossy()));
        return Ok(());
    }
    let mut input = open_input(&args.input)?;
    let (header, key) = new_header(&args, ui)?;
    ui.start(source.as_ref().map(|m| m.len()));
    let meta = source.as_ref().map(FileMeta::of);
    let options = WriteOptions { private: false, replace: args.force };
    let bytes = write_output(&args.output, options, |mut out| {
        blob::encrypt(header, &key, meta, &mut input, &mut out, |n| ui.bytes(n))
    })?;
    ui.done(&format!("encrypted {}", size(bytes)), json!({ "files": 1, "bytes": bytes }));
    Ok(())
}

fn encrypt_folder(args: EncryptArgs, ui: &Ui) -> Result<()> {
    if is_std(&args.output) {
        return Err(KapsError::usage("a folder needs an output folder, not standard output"));
    }
    if args.force {
        return Err(KapsError::usage("--force only works with files; use `kaps sync` to update a vault"));
    }
    vault::ensure_empty(&args.output)?;
    let found = scan_source(&args.input, &args.output, &args.source, ui)?;
    if args.source.dry_run {
        let added = found.files.keys().cloned().collect();
        let report = SyncReport { added, bytes: found.bytes(), ..Default::default() };
        show_plan(&report, &found, ui);
        return Ok(());
    }
    let (header, key) = new_header(&args, ui)?;
    let mut vault = Vault::create(&args.output, header, key, args.hide_names)?;
    ui.start(Some(found.bytes()));
    let report = vault.sync(&found, SyncOptions::default(), ui).inspect_err(|_| {
        ui.warn("the vault is incomplete; fix the problem and run `kaps sync` to continue");
    })?;
    let text = format!("encrypted {} ({})", count(report.added.len() as u64), size(report.bytes));
    ui.done(&text, sync_json(&report, &found, false));
    Ok(())
}

fn new_header(args: &EncryptArgs, ui: &Ui) -> Result<(Header, Key)> {
    let recipients = read_recipients(&args.recipients.recipient, &args.recipients.recipients_file)?;
    // With public keys a password is optional, and must be asked for: a forgotten
    // KAPS_PASSWORD should not silently add a second way in.
    let wanted = recipients.is_empty() || args.with_password || args.password.given();
    let password = if wanted { Some(args.password.new_password(ui)?) } else { None };
    Header::create(password.as_ref().map(|p| p.as_str()), &recipients)
}

pub fn decrypt(args: DecryptArgs, ui: &Ui) -> Result<()> {
    if is_std(&args.input) || !fs::metadata(&args.input).at(&args.input)?.is_dir() {
        return decrypt_file(args, ui);
    }
    if is_std(&args.output) {
        return Err(KapsError::usage("a vault needs an output folder, not standard output"));
    }
    if !vault::is_vault(&args.input) && legacy::is_vault(&args.input) {
        let password = args.unlock.password(ui)?;
        let done = legacy::decrypt(&args.input, &args.output, &password, args.force)?;
        ui.warn("this vault uses the 0.1.0 format, which cannot detect modified files or, rarely, a wrong password; check the result and encrypt it again");
        vault::report_restored(
            done.failed,
            done.renamed,
            "was not restored because it is damaged or did not come from kaps",
            "were not restored because they are damaged or did not come from kaps",
        )?;
        let details = json!({ "files": done.files, "bytes": done.bytes, "legacy": true });
        ui.done(&format!("restored {} ({})", count(done.files), size(done.bytes)), details);
        return Ok(());
    }
    let vault = open_vault(&args.input, &args.unlock, Access::Read, ui)?;
    ui.start(Some(vault.bytes()));
    vault.restore(&args.output, args.force, ui)?;
    let (files, bytes) = (vault.files().count() as u64, vault.bytes());
    let text = format!("restored {} ({})", count(files), size(bytes));
    ui.done(&text, json!({ "files": files, "bytes": bytes }));
    Ok(())
}

fn decrypt_file(args: DecryptArgs, ui: &Ui) -> Result<()> {
    check_output_file(&args.output, args.force)?;
    let mut input = open_input(&args.input)?;
    let header = blob::read_header(&mut input)?;
    let key = header.unlock(&args.unlock.unlock(&header, ui)?)?;
    ui.start(fs::metadata(&args.input).ok().map(|m| m.len()));
    let options = WriteOptions { private: true, replace: args.force };
    let (bytes, meta) = write_output(&args.output, options, |mut out| {
        blob::decrypt(&header, &key, &mut input, &mut out, |n| ui.bytes(n))
    })?;
    if let Some(meta) = meta.filter(|_| !is_std(&args.output)) {
        meta.apply(&args.output)?;
    }
    ui.done(&format!("decrypted {}", size(bytes)), json!({ "files": 1, "bytes": bytes }));
    Ok(())
}

pub fn sync(args: SyncArgs, ui: &Ui) -> Result<()> {
    vault::read_header(&args.output)?;
    let found = scan_source(&args.input, &args.output, &args.source, ui)?;
    let dry_run = args.source.dry_run;
    let access = if dry_run { Access::Read } else { Access::Write };
    let mut vault = open_vault(&args.output, &args.unlock, access, ui)?;
    if !dry_run {
        ui.start(None);
    }
    let options = SyncOptions { delete: args.delete, checksum: args.checksum, dry_run };
    let report = vault.sync(&found, options, ui)?;
    if dry_run {
        show_plan(&report, &found, ui);
        return Ok(());
    }
    if !report.missing.is_empty() {
        ui.warn(&format!(
            "{} no longer in the source and kept in the vault (use --delete to remove)",
            count(report.missing.len() as u64)
        ));
    }
    let text = format!(
        "{} added, {} updated, {} removed, {} unchanged ({} encrypted)",
        report.added.len(),
        report.updated.len(),
        report.removed.len(),
        report.unchanged,
        size(report.bytes)
    );
    ui.done(&text, sync_json(&report, &found, false));
    Ok(())
}

fn scan_source(input: &Path, output: &Path, options: &SourceArgs, ui: &Ui) -> Result<Scan> {
    if !fs::metadata(input).at(input)?.is_dir() {
        return Err(KapsError::usage(format!("{} is not a folder", input.display())));
    }
    let options = ScanOptions { exclude: options.exclude.clone(), follow_links: options.follow_links };
    let found = scan(input, output, &options)?;
    for path in &found.skipped {
        ui.warn(&format!("skipped {}: links and special files are not encrypted", printable(path)));
    }
    Ok(found)
}

fn show_plan(report: &SyncReport, found: &Scan, ui: &Ui) {
    if ui.json {
        ui.done("", sync_json(report, found, true));
        return;
    }
    for (sign, files) in [("+", &report.added), ("~", &report.updated), ("-", &report.removed)] {
        for file in files {
            ui.line(&format!("{sign} {}", printable(file)));
        }
    }
    let changes = (report.added.len() + report.updated.len() + report.removed.len()) as u64;
    ui.done(&format!("{} would change ({})", count(changes), size(report.bytes)), json!({}));
}

fn sync_json(report: &SyncReport, found: &Scan, dry_run: bool) -> serde_json::Value {
    json!({
        "added": report.added.len(),
        "updated": report.updated.len(),
        "removed": report.removed.len(),
        "unchanged": report.unchanged,
        "missing": report.missing,
        "skipped": found.skipped,
        "bytes": report.bytes,
        "dry_run": dry_run,
    })
}

pub fn verify(args: OpenArgs, ui: &Ui) -> Result<()> {
    if !is_std(&args.input) && fs::metadata(&args.input).at(&args.input)?.is_dir() {
        let vault = open_vault(&args.input, &args.unlock, Access::Read, ui)?;
        ui.start(Some(vault.bytes()));
        let report = vault.verify(ui)?;
        vault::report_damaged(report.damaged, "is damaged or missing", "are damaged or missing")?;
        for file in &report.unknown {
            ui.warn(&format!("{} is not part of the vault", printable(file)));
        }
        let text = format!("{} verified ({})", count(report.files), size(report.bytes));
        let details = json!({ "files": report.files, "bytes": report.bytes, "unknown": report.unknown });
        ui.done(&text, details);
        return Ok(());
    }
    let mut input = open_input(&args.input)?;
    let header = blob::read_header(&mut input)?;
    let key = header.unlock(&args.unlock.unlock(&header, ui)?)?;
    ui.start(fs::metadata(&args.input).ok().map(|m| m.len()));
    let (bytes, _) = blob::decrypt(&header, &key, &mut input, &mut io::sink(), |n| ui.bytes(n))?;
    ui.done(
        &format!("1 file verified ({})", size(bytes)),
        json!({ "files": 1, "bytes": bytes, "unknown": [] }),
    );
    Ok(())
}

pub fn list(args: OpenArgs, ui: &Ui) -> Result<()> {
    let vault = open_vault(&args.input, &args.unlock, Access::Read, ui)?;
    if ui.json {
        let files: Vec<_> = vault
            .files()
            .map(|(path, e)| json!({ "path": path, "size": e.size, "modified": e.meta.secs }))
            .collect();
        ui.done("", json!({ "files": files, "bytes": vault.bytes() }));
        return Ok(());
    }
    for (path, entry) in vault.files() {
        ui.line(&format!("{:>12}  {}", size(entry.size), printable(path)));
    }
    ui.done(&format!("{} ({})", count(vault.files().count() as u64), size(vault.bytes())), json!({}));
    Ok(())
}

pub fn rekey(args: RekeyArgs, ui: &Ui) -> Result<()> {
    edit_header(&args.open, ui, |header, key| {
        header.set_password(key, &replacement_password(args.new_password_file.as_deref())?)
    })?;
    ui.done("password changed; if somebody else knew the old one, create a new vault instead", json!({}));
    Ok(())
}

pub fn keygen(args: KeygenArgs, ui: &Ui) -> Result<()> {
    check_output_file(&args.output, false)?;
    let identity = Identity::generate();
    let public = identity.recipient().to_string();
    fsutil::write_atomic(&args.output, WriteOptions { private: true, replace: false }, |out| {
        out.write_all(identity.to_file().as_bytes()).during("writing the key")
    })?;
    if !ui.json {
        ui.line(&public);
    }
    let text = format!("secret key saved in {}; share only the public key", args.output.display());
    ui.done(&text, json!({ "public_key": public }));
    Ok(())
}

pub fn recipients(command: RecipientsCommand, ui: &Ui) -> Result<()> {
    let (args, add) = match command {
        RecipientsCommand::List { input } => return list_recipients(&input, ui),
        RecipientsCommand::Add(args) => (args, true),
        RecipientsCommand::Remove(args) => (args, false),
    };
    let keys = read_recipients(&args.recipients.recipient, &args.recipients.recipients_file)?;
    if keys.is_empty() {
        return Err(KapsError::usage("say which public key with --recipient or --recipients-file"));
    }
    edit_header(&args.open, ui, |header, key| {
        keys.iter().try_for_each(|r| match add {
            true => header.add_recipient(key, r),
            false => header.remove_recipient(key, r),
        })
    })?;
    if !add {
        // The data keeps its key, which whoever had access may have saved.
        ui.warn("whoever had access may have kept it; if that matters, decrypt this and create a new vault");
    }
    let done = if add { "added" } else { "removed" };
    let keys: Vec<_> = keys.iter().map(ToString::to_string).collect();
    ui.done(&format!("{} {done}", keys.join(", ")), json!({ done: keys }));
    Ok(())
}

fn list_recipients(input: &Path, ui: &Ui) -> Result<()> {
    let header =
        if input.is_dir() { vault::read_header(input)? } else { blob::read_header(&mut open_input(input)?)? };
    if ui.json {
        ui.done("", json!({ "password": header.has_password(), "recipients": header.recipients() }));
        return Ok(());
    }
    if header.has_password() {
        ui.line("password");
    }
    header.recipients().iter().for_each(|r| ui.line(&printable(r)));
    Ok(())
}

fn edit_header(args: &OpenArgs, ui: &Ui, edit: impl FnOnce(&mut Header, &Key) -> Result<()>) -> Result<()> {
    if is_std(&args.input) {
        return Err(KapsError::usage(
            "this command changes a file in place, so it cannot use standard input",
        ));
    }
    if args.input.is_dir() {
        open_vault(&args.input, &args.unlock, Access::Write, ui)?.edit_header(edit)
    } else {
        blob::edit_header(&args.input, |header| args.unlock.unlock(header, ui), edit)
    }
}

pub fn open_vault(path: &Path, unlock: &UnlockArgs, access: Access, ui: &Ui) -> Result<Vault> {
    Vault::open(path, |header| unlock.unlock(header, ui), access)
}
