//! Everything the user sees. Data and results go to stdout; messages go to stderr.
use crate::{error::KapsError, fsutil::printable, vault::Progress};
use colored::Colorize;
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use serde_json::{json, Value};
use std::{
    io::{IsTerminal, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
};

pub struct Ui {
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
    /// stdout carries file contents, so results must go elsewhere.
    pub data_on_stdout: bool,
    pub command: &'static str,
    /// The result could not be written, for example because the disk is full.
    pub output_failed: AtomicBool,
    bar: OnceLock<ProgressBar>,
}

impl Ui {
    pub fn new(json: bool, quiet: bool, verbose: bool, command: &'static str, data_on_stdout: bool) -> Self {
        Self {
            json,
            quiet,
            verbose,
            data_on_stdout,
            command,
            output_failed: AtomicBool::new(false),
            bar: OnceLock::new(),
        }
    }

    fn silent(&self) -> bool {
        self.json || self.quiet
    }

    pub fn banner(&self) {
        if !self.silent() && std::io::stderr().is_terminal() {
            super::banner::show_banner();
        }
    }

    /// Shows a progress bar for `total` bytes, or a spinner when the size is unknown.
    pub fn start(&self, total: Option<u64>) {
        if self.silent() || !std::io::stderr().is_terminal() {
            return;
        }
        let (bar, style) = match total {
            Some(n) => (
                ProgressBar::new(n),
                "{bar:30.cyan/blue} {percent:>3}% {bytes}/{total_bytes} {bytes_per_sec} {eta}",
            ),
            None => (ProgressBar::new_spinner(), "{spinner} {bytes} {bytes_per_sec}"),
        };
        bar.set_style(ProgressStyle::with_template(style).expect("the template is valid"));
        let _ = self.bar.set(bar);
    }

    pub fn message(&self, text: &str) {
        match self.bar.get().filter(|b| !b.is_finished()) {
            Some(bar) => bar.println(text),
            None => eprintln!("{text}"),
        }
    }

    pub fn warn(&self, text: &str) {
        if !self.silent() {
            self.message(&format!("{} {text}", "warning:".yellow().bold()));
        }
    }

    /// Final result: JSON for programs, one line for people.
    pub fn done(&self, text: &str, mut details: Value) {
        self.finish_bar();
        if self.json {
            details["command"] = self.command.into();
            details["status"] = "ok".into();
            self.print_json(&details);
        } else if !self.quiet {
            eprintln!("{} {text}", "✔".green().bold());
        }
    }

    pub fn error(&self, error: &KapsError, code: i32) {
        self.finish_bar();
        if self.json {
            let mut info = json!({ "kind": error.kind(), "code": code, "message": error.to_string() });
            if let KapsError::Integrity { files, .. } = error {
                info["files"] = files.clone().into();
            }
            self.print_json(&json!({ "command": self.command, "status": "error", "error": info }));
        } else {
            eprintln!("{} {error}", "error:".red().bold());
        }
    }

    fn finish_bar(&self) {
        if let Some(bar) = self.bar.get() {
            bar.finish_and_clear();
        }
    }

    fn print_json(&self, value: &Value) {
        if self.data_on_stdout {
            eprintln!("{value}");
        } else {
            self.line(&value.to_string());
        }
    }

    /// Writes a line of output, ignoring a reader that went away (`kaps list | head`).
    pub fn line(&self, text: &str) {
        if let Err(e) = writeln!(std::io::stdout(), "{text}") {
            let gone = e.kind() == std::io::ErrorKind::BrokenPipe;
            if !gone && !self.output_failed.swap(true, Ordering::Relaxed) {
                eprintln!("{} writing the result: {e}", "error:".red().bold());
            }
        }
    }
}

impl Progress for Ui {
    fn bytes(&self, n: u64) {
        if let Some(bar) = self.bar.get() {
            bar.inc(n);
        }
    }

    fn file(&self, action: &str, path: &str) {
        if self.verbose && !self.silent() {
            self.message(&format!("{action} {}", printable(path)));
        }
    }
}

pub fn size(bytes: u64) -> String {
    HumanBytes(bytes).to_string()
}

pub fn count(n: u64) -> String {
    format!("{n} file{}", if n == 1 { "" } else { "s" })
}
