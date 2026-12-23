//! `kaps run`: decrypts secrets in memory and hands them to a program.
use super::{commands::open_vault, credentials, ui::Ui, RunArgs};
use crate::{
    blob,
    envfile::{self, Vars},
    error::{IoContext, KapsError, Result},
    vault::Access,
};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, BufReader},
    path::PathBuf,
    process::Command,
};
use zeroize::Zeroizing;

// Same convention as `env` and `timeout`, so they do not collide with the program's codes.
const KAPS_FAILED: i32 = 125;
const CANNOT_RUN: i32 = 126;
const NOT_FOUND: i32 = 127;

pub fn run(args: RunArgs, ui: &Ui) -> i32 {
    let vars = match load(&args, ui) {
        Ok(vars) => vars,
        Err(e) => {
            ui.error(&e, KAPS_FAILED);
            return KAPS_FAILED;
        }
    };
    let (program, rest) = args.command.split_first().expect("clap requires a command");
    let mut command = Command::new(find_program(program));
    command
        .args(rest)
        .env_remove(credentials::PASSWORD_VAR)
        .env_remove(credentials::NEW_PASSWORD_VAR)
        .env_remove(credentials::IDENTITY_VAR)
        .envs(vars);
    match execute(&mut command) {
        Ok(code) => code,
        Err(e) => {
            let code = if e.kind() == io::ErrorKind::NotFound { NOT_FOUND } else { CANNOT_RUN };
            ui.error(&KapsError::Io(format!("cannot run {}", program.to_string_lossy()), e), code);
            code
        }
    }
}

fn load(args: &RunArgs, ui: &Ui) -> Result<Vars> {
    let mut texts: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    if args.input.is_dir() {
        let vault = open_vault(&args.input, &args.unlock, Access::Read, ui)?;
        let default = [".env".to_owned()];
        let names = if args.env_file.is_empty() { &default[..] } else { &args.env_file };
        for name in names {
            texts.push(vault.read_file(&name.replace('\\', "/"), ui)?);
        }
    } else {
        if !args.env_file.is_empty() {
            return Err(KapsError::usage("--env-file is only for vaults; --input is already a single file"));
        }
        let mut input = BufReader::new(File::open(&args.input).at(&args.input)?);
        let header = blob::read_header(&mut input)?;
        let key = header.unlock(&args.unlock.unlock(&header, ui)?)?;
        let mut text = Zeroizing::new(Vec::new());
        blob::decrypt(&header, &key, &mut input, &mut *text, |_| ())?;
        texts.push(text);
    }
    let mut vars = Vars::new();
    for text in &texts {
        let text =
            std::str::from_utf8(text).map_err(|_| KapsError::usage("the env file is not UTF-8 text"))?;
        vars.extend(envfile::parse(text)?);
    }
    Ok(vars)
}

/// Replaces kaps with the program, so signals reach it directly.
#[cfg(unix)]
fn execute(command: &mut Command) -> io::Result<i32> {
    Err(std::os::unix::process::CommandExt::exec(command))
}

#[cfg(not(unix))]
fn execute(command: &mut Command) -> io::Result<i32> {
    command.status().map(|status| status.code().unwrap_or(1))
}

#[cfg(not(windows))]
fn find_program(program: &OsStr) -> PathBuf {
    program.into()
}

/// Windows only finds `.exe` files by itself; tools like npm are `.cmd` scripts.
#[cfg(windows)]
fn find_program(program: &OsStr) -> PathBuf {
    let plain = PathBuf::from(program);
    if plain.extension().is_some() || plain.components().count() != 1 {
        return plain;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .flat_map(|dir| ["exe", "cmd", "bat"].map(|ext| dir.join(&plain).with_extension(ext)))
        .find(|p| p.is_file())
        .unwrap_or(plain)
}
