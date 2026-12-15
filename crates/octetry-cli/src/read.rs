use crate::render::{self, Row, Summary};
use octetry_capfile::{PcapReader, ReadError, ReaderOptions};
use octetry_core::{Detail, Dissection, Engine, RegistryError, ResourceLimits};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};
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
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

impl Error {
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            Self::Damaged { .. } => 3,
            _ => 1,
        }
    }
}

/// Prints one line per packet, then a summary on standard error.
pub(crate) fn run(path: &Path, max_packet_len: u32) -> Result<(), Error> {
    let from_stdin = path == Path::new("-");
    let source: Box<dyn Read> = if from_stdin {
        Box::new(io::stdin().lock())
    } else {
        let open = |source| Error::Open { path: path.to_owned(), source };
        Box::new(File::open(path).map_err(open)?)
    };
    let mut reader = PcapReader::with_options(source, ReaderOptions { max_packet_len })
        .map_err(|source| Error::Header { path: path.to_owned(), source })?;

    let engine = Engine::new(octetry_protocols::default_registry()?, ResourceLimits::default());
    let precision = reader.header().precision;
    let mut out = render::Output::stdout();
    let mut dissection = Dissection::default();
    let mut summary = Summary::default();
    let mut origin = None;
    let mut info = String::new();

    render::header(&mut out, precision)?;
    let end = loop {
        let packet = match reader.next_packet() {
            Ok(Some(packet)) => packet,
            Ok(None) => break Ok(()),
            Err(source) => break Err(source),
        };
        let start = *origin.get_or_insert(packet.metadata.timestamp);
        let view = engine.dissect(packet, Detail::Fields, &mut dissection);
        summary.add(view.dissection());
        info.clear();
        render::row(&mut out, Row { packet: &packet.metadata, start, precision, view }, &mut info)?;
        if from_stdin {
            // A live pipe must show packets as they arrive.
            out.flush()?;
        }
    };
    out.flush()?;
    drop(out);
    render::summary(&summary)?;
    end.map_err(|source| Error::Damaged { packets: summary.packets, source })
}
