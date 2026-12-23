use crate::fsutil::printable;
use std::{io, path::Path};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, KapsError>;

/// Every failure kaps can report. Each kind has a stable exit code and JSON name.
#[derive(Error, Debug)]
pub enum KapsError {
    #[error("{0}: {1}")]
    Io(String, #[source] io::Error),

    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    Credentials(String),

    /// Data was modified, damaged or lost. `files` lists what is affected.
    #[error("{message}")]
    Integrity { message: String, files: Vec<String> },

    #[error("{0}")]
    Format(String),
}

impl KapsError {
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    pub fn format(message: impl Into<String>) -> Self {
        Self::Format(message.into())
    }

    pub fn integrity(message: impl Into<String>) -> Self {
        Self::Integrity { message: message.into(), files: Vec::new() }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Io(..) => 1,
            Self::Usage(_) => 2,
            Self::Credentials(_) => 3,
            Self::Integrity { .. } => 4,
            Self::Format(_) => 5,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Io(..) => "io",
            Self::Usage(_) => "usage",
            Self::Credentials(_) => "credentials",
            Self::Integrity { .. } => "integrity",
            Self::Format(_) => "format",
        }
    }
}

/// Attaches a description or a path to I/O errors.
pub trait IoContext<T> {
    fn during(self, what: &str) -> Result<T>;
    fn at(self, path: &Path) -> Result<T>;
}

impl<T> IoContext<T> for io::Result<T> {
    fn during(self, what: &str) -> Result<T> {
        self.map_err(|e| KapsError::Io(what.to_owned(), e))
    }

    fn at(self, path: &Path) -> Result<T> {
        self.map_err(|e| KapsError::Io(printable(&path.to_string_lossy()), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_in_errors_cannot_control_the_terminal() {
        let result: io::Result<()> = Err(io::ErrorKind::NotFound.into());
        let text = result.at(Path::new("evil\u{1b}[2J")).unwrap_err().to_string();
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }
}
