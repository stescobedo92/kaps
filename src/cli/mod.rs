mod banner;
mod commands;
mod credentials;
mod exec;
mod ui;

use clap::Parser;
use credentials::{PasswordArgs, UnlockArgs};
use std::{ffi::OsString, path::PathBuf};
use ui::Ui;

#[derive(Parser)]
#[command(
    name = "kaps",
    version,
    about = "🔐 Encrypt files and folders, keep them in sync and share them safely",
    after_help = "Exit codes: 0 ok, 1 I/O error, 2 wrong usage, 3 wrong password or key, \
                  4 modified or damaged data, 5 unknown format.\n\
                  Documentation: https://stescobedo92.github.io/kaps/"
)]
pub struct Args {
    /// Print the result as JSON
    #[arg(long, global = true)]
    json: bool,

    /// Only print errors
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,

    /// Print every file as it is processed
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Files to process at the same time [default: one per CPU core]
    #[arg(short, long, global = true, value_name = "N")]
    jobs: Option<usize>,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// 🔐 Encrypt a file, a folder or standard input
    Encrypt(EncryptArgs),
    /// 🔓 Decrypt a file, a vault or standard input
    Decrypt(DecryptArgs),
    /// 🔄 Update a vault with what changed in its source folder
    Sync(SyncArgs),
    /// ✅ Check that everything can be decrypted, without writing anything
    Verify(OpenArgs),
    /// 📄 List the files in a vault
    List(OpenArgs),
    /// 🔁 Change the password without encrypting the data again
    Rekey(RekeyArgs),
    /// 🔑 Create a key pair to share encrypted data without passwords
    Keygen(KeygenArgs),
    /// 👥 Manage who can open a vault or file
    #[command(subcommand)]
    Recipients(RecipientsCommand),
    /// 🚀 Run a program with secrets from an encrypted .env file
    Run(RunArgs),
}

#[derive(clap::Args)]
struct SourceArgs {
    /// Leave out files matching this pattern (.gitignore syntax, can be repeated)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,

    /// Encrypt what symbolic links point to instead of skipping them
    #[arg(long)]
    follow_links: bool,

    /// Show what would be done and stop
    #[arg(long)]
    dry_run: bool,
}

#[derive(clap::Args)]
struct RecipientArgs {
    /// Public key (kaps-pub-...) that will be able to decrypt (can be repeated)
    #[arg(short, long, value_name = "KEY")]
    recipient: Vec<String>,

    /// File with one public key per line
    #[arg(short = 'R', long, value_name = "PATH")]
    recipients_file: Vec<PathBuf>,
}

#[derive(clap::Args)]
struct EncryptArgs {
    /// File or folder to encrypt, or - for standard input
    #[arg(short, long, value_name = "PATH")]
    input: PathBuf,

    /// Encrypted file or new vault folder, or - for standard output
    #[arg(short, long, value_name = "PATH")]
    output: PathBuf,

    #[command(flatten)]
    password: PasswordArgs,

    #[command(flatten)]
    recipients: RecipientArgs,

    /// With --recipient: also allow opening with a password (from KAPS_PASSWORD or the prompt)
    #[arg(long)]
    with_password: bool,

    /// Store files under random names (folders only)
    #[arg(long)]
    hide_names: bool,

    #[command(flatten)]
    source: SourceArgs,

    /// Replace the output file if it exists
    #[arg(short, long)]
    force: bool,
}

#[derive(clap::Args)]
struct DecryptArgs {
    /// Encrypted file or vault folder, or - for standard input
    #[arg(short, long, value_name = "PATH")]
    input: PathBuf,

    /// Where to restore, or - for standard output
    #[arg(short, long, value_name = "PATH")]
    output: PathBuf,

    #[command(flatten)]
    unlock: UnlockArgs,

    /// Replace files that already exist
    #[arg(short, long)]
    force: bool,
}

#[derive(clap::Args)]
struct SyncArgs {
    /// Folder with the original files
    #[arg(short, long, value_name = "PATH")]
    input: PathBuf,

    /// Vault to update
    #[arg(short, long, value_name = "PATH")]
    output: PathBuf,

    #[command(flatten)]
    unlock: UnlockArgs,

    /// Also remove from the vault the files that are no longer in the source
    #[arg(long)]
    delete: bool,

    /// Compare contents instead of size and date (slower)
    #[arg(long)]
    checksum: bool,

    #[command(flatten)]
    source: SourceArgs,
}

#[derive(clap::Args)]
struct OpenArgs {
    /// Encrypted file or vault folder
    #[arg(short, long, value_name = "PATH")]
    input: PathBuf,

    #[command(flatten)]
    unlock: UnlockArgs,
}

#[derive(clap::Args)]
struct RekeyArgs {
    #[command(flatten)]
    open: OpenArgs,

    /// Read the new password from a file [env: KAPS_NEW_PASSWORD]
    #[arg(long, value_name = "PATH")]
    new_password_file: Option<PathBuf>,
}

#[derive(clap::Args)]
struct KeygenArgs {
    /// File for the secret key. The public key is printed
    #[arg(short, long, value_name = "PATH")]
    output: PathBuf,
}

#[derive(clap::Subcommand)]
enum RecipientsCommand {
    /// Show who can open it (needs no password)
    List {
        /// Encrypted file or vault folder
        #[arg(short, long, value_name = "PATH")]
        input: PathBuf,
    },
    /// Let more public keys open it
    Add(EditRecipientsArgs),
    /// Take away access. Copies they already have stay readable to them
    Remove(EditRecipientsArgs),
}

#[derive(clap::Args)]
struct EditRecipientsArgs {
    #[command(flatten)]
    open: OpenArgs,

    #[command(flatten)]
    recipients: RecipientArgs,
}

#[derive(clap::Args)]
struct RunArgs {
    /// Encrypted .env file, or a vault that contains it
    #[arg(short, long, value_name = "PATH")]
    input: PathBuf,

    /// Path of the .env file inside the vault; later files win [default: .env]
    #[arg(short, long, value_name = "PATH")]
    env_file: Vec<String>,

    #[command(flatten)]
    unlock: UnlockArgs,

    /// Program and arguments, after --
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

/// Runs the chosen command and returns the exit code.
pub fn run(args: Args) -> i32 {
    let stdout = |path: &PathBuf| path.as_os_str() == "-";
    let (name, data_on_stdout) = match &args.command {
        Command::Encrypt(a) => ("encrypt", stdout(&a.output) && !a.source.dry_run),
        Command::Decrypt(a) => ("decrypt", stdout(&a.output)),
        Command::Sync(_) => ("sync", false),
        Command::Verify(_) => ("verify", false),
        Command::List(_) => ("list", false),
        Command::Rekey(_) => ("rekey", false),
        Command::Keygen(_) => ("keygen", false),
        Command::Recipients(_) => ("recipients", false),
        Command::Run(_) => ("run", true),
    };
    let ui = Ui::new(args.json, args.quiet, args.verbose, name, data_on_stdout);
    if let Some(jobs) = args.jobs {
        // Fails only if the pool already exists, which cannot happen this early.
        let _ = rayon::ThreadPoolBuilder::new().num_threads(jobs).build_global();
    }
    if !data_on_stdout {
        ui.banner();
    }
    let result = match args.command {
        Command::Encrypt(a) => commands::encrypt(a, &ui),
        Command::Decrypt(a) => commands::decrypt(a, &ui),
        Command::Sync(a) => commands::sync(a, &ui),
        Command::Verify(a) => commands::verify(a, &ui),
        Command::List(a) => commands::list(a, &ui),
        Command::Rekey(a) => commands::rekey(a, &ui),
        Command::Keygen(a) => commands::keygen(a, &ui),
        Command::Recipients(a) => commands::recipients(a, &ui),
        Command::Run(a) => return exec::run(a, &ui),
    };
    match result {
        Ok(()) => ui.output_failed.into_inner().into(),
        Err(e) => {
            ui.error(&e, e.exit_code());
            e.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_command_line_definition_is_consistent() {
        use clap::CommandFactory;
        super::Args::command().debug_assert();
    }
}
