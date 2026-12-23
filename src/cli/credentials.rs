//! Where passwords and keys come from.
use super::ui::Ui;
use crate::{
    crypto::{
        header::{validate_password, Header, Unlock},
        keys::{Identity, Recipient},
    },
    error::{IoContext, KapsError, Result},
};
use std::{
    fs,
    io::IsTerminal,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub const PASSWORD_VAR: &str = "KAPS_PASSWORD";
pub const NEW_PASSWORD_VAR: &str = "KAPS_NEW_PASSWORD";
pub const IDENTITY_VAR: &str = "KAPS_IDENTITY";

type Password = Zeroizing<String>;

#[derive(clap::Args)]
pub struct PasswordArgs {
    /// Password. Visible to other programs and saved in the shell history: prefer the
    /// prompt, --password-file or KAPS_PASSWORD
    #[arg(short, long, value_name = "TEXT", conflicts_with = "password_file")]
    pub password: Option<String>,

    /// Read the password from a file
    #[arg(long, value_name = "PATH")]
    pub password_file: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct UnlockArgs {
    #[command(flatten)]
    pub password: PasswordArgs,

    /// Open with a secret key file created by `kaps keygen` [env: KAPS_IDENTITY]
    #[arg(long, value_name = "PATH", conflicts_with_all = ["password", "password_file"])]
    pub identity: Vec<PathBuf>,
}

impl PasswordArgs {
    pub fn given(&self) -> bool {
        self.password.is_some() || self.password_file.is_some()
    }

    fn explicit(&self, ui: &Ui) -> Result<Option<Password>> {
        if let Some(password) = &self.password {
            ui.warn("a password on the command line stays in your shell history; prefer --password-file, KAPS_PASSWORD or the prompt");
            return Ok(Some(password.clone().into()));
        }
        self.password_file.as_deref().map(read_password_file).transpose()
    }

    /// A password to protect something new.
    pub fn new_password(&self, ui: &Ui) -> Result<Password> {
        let password = match self.explicit(ui)? {
            Some(p) => p,
            None => from_env(PASSWORD_VAR)?.map_or_else(|| prompt_new(PASSWORD_VAR), Ok)?,
        };
        validate_password(&password)?;
        Ok(password)
    }
}

impl UnlockArgs {
    /// Credentials to open something that already exists.
    pub fn unlock(&self, header: &Header, ui: &Ui) -> Result<Unlock> {
        if !self.identity.is_empty() {
            return read_identities(&self.identity);
        }
        if let Some(password) = self.password.explicit(ui)? {
            return Ok(Unlock::Password(password));
        }
        if !header.recipients().is_empty() {
            if let Some(path) = std::env::var_os(IDENTITY_VAR).filter(|v| !v.is_empty()) {
                return read_identities(&[path.into()]);
            }
        }
        if !header.has_password() {
            return Err(KapsError::Credentials(
                "there is no password here; open it with --identity <key file>".into(),
            ));
        }
        Ok(Unlock::Password(self.password(ui)?))
    }

    /// For 0.1.0 vaults, which only know passwords.
    pub fn password(&self, ui: &Ui) -> Result<Password> {
        if !self.identity.is_empty() {
            return Err(KapsError::usage("0.1.0 vaults can only be opened with a password"));
        }
        match self.password.explicit(ui)? {
            Some(p) => Ok(p),
            None => from_env(PASSWORD_VAR)?.map_or_else(|| prompt("Password: ", PASSWORD_VAR), Ok),
        }
    }
}

/// The replacement password for `kaps rekey`.
pub fn replacement_password(file: Option<&Path>) -> Result<Password> {
    let password = match file {
        Some(path) => read_password_file(path)?,
        None => from_env(NEW_PASSWORD_VAR)?.map_or_else(|| prompt_new(NEW_PASSWORD_VAR), Ok)?,
    };
    validate_password(&password)?;
    Ok(password)
}

pub fn read_recipients(keys: &[String], files: &[PathBuf]) -> Result<Vec<Recipient>> {
    let mut all = keys.iter().map(|k| Recipient::parse(k)).collect::<Result<Vec<_>>>()?;
    for path in files {
        let found = Recipient::parse_file(&fs::read_to_string(path).at(path)?)?;
        if found.is_empty() {
            return Err(KapsError::usage(format!("{} has no public keys", path.display())));
        }
        all.extend(found);
    }
    Ok(all)
}

fn read_identities(paths: &[PathBuf]) -> Result<Unlock> {
    let mut all = Vec::new();
    for path in paths {
        all.extend(Identity::parse_file(&Zeroizing::new(fs::read_to_string(path).at(path)?))?);
    }
    Ok(Unlock::Identities(all))
}

fn read_password_file(path: &Path) -> Result<Password> {
    let text = Zeroizing::new(fs::read_to_string(path).at(path)?);
    let password = text.strip_suffix('\n').unwrap_or(&text);
    let password = password.strip_suffix('\r').unwrap_or(password);
    if password.is_empty() {
        return Err(KapsError::usage(format!("{} is empty", path.display())));
    }
    Ok(password.to_owned().into())
}

fn from_env(name: &str) -> Result<Option<Password>> {
    match std::env::var(name) {
        Ok(p) if !p.is_empty() => Ok(Some(p.into())),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(KapsError::usage(format!("{name} is not valid Unicode")))
        }
        _ => Ok(None),
    }
}

fn prompt(text: &str, variable: &str) -> Result<Password> {
    if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
        let flag = if variable == NEW_PASSWORD_VAR { "--new-password-file" } else { "--password-file" };
        return Err(KapsError::usage(format!(
            "a password is needed and there is no terminal to ask for it; use {flag} or set {variable}"
        )));
    }
    rpassword::prompt_password(text).map(Zeroizing::new).during("reading the password")
}

fn prompt_new(variable: &str) -> Result<Password> {
    let password = prompt("New password: ", variable)?;
    validate_password(&password)?;
    if *prompt("Repeat it: ", variable)? != *password {
        return Err(KapsError::usage("the passwords do not match"));
    }
    Ok(password)
}
