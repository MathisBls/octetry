use octetry_capfile::{ReadError, WriteError};
use octetry_capture::CaptureError;
use octetry_core::RegistryError;
use std::{io, path::PathBuf};
use thiserror::Error;

/// Reason why the command stopped early.
#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("cannot open {}: {source}", path.display())]
    Open { path: PathBuf, source: io::Error },
    #[error("cannot read {}: {source}", path.display())]
    Header { path: PathBuf, source: ReadError },
    #[error("capture is damaged, stopping after {packets} packets: {source}")]
    Damaged { packets: u64, source: ReadError },
    #[error("cannot write output: {0}")]
    Output(#[from] io::Error),
    #[error("cannot create {}: {source}", path.display())]
    Create { path: PathBuf, source: io::Error },
    #[error("cannot save packets: {0}")]
    Save(#[from] WriteError),
    #[error("invalid filter\n{0}")]
    Filter(String),
    #[error("unknown field `{0}`; `octetry read --help` shows how to name fields")]
    Field(String),
    #[error("the capture has no {what} {id}")]
    Absent { what: &'static str, id: u64 },
    #[error("{} has no key: is it the file given in SSLKEYLOGFILE?", .0.display())]
    NoKeys(PathBuf),
    #[error(transparent)]
    Capture(#[from] CaptureError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

impl Error {
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            Self::Damaged { .. } => 3,
            Self::Filter(_) | Self::Field(_) => 2,
            _ => 1,
        }
    }
}
