use crate::{FileArgs, error::Error};
use octetry_capfile::{CaptureReader, ReaderOptions, TimestampPrecision};
use octetry_core::{CapturedPacket, Detail, Dissection, DissectionView, Engine, ResourceLimits};
use std::{
    fs::File,
    io::{self, Read},
    ops::ControlFlow,
    path::Path,
};

pub(crate) fn engine() -> Result<Engine, Error> {
    Ok(Engine::new(octetry_protocols::default_registry()?, ResourceLimits::default()))
}

pub(crate) struct Source {
    reader: CaptureReader<Box<dyn Read>>,
    /// Packets may come slowly, and must be shown as they arrive.
    pub(crate) is_pipe: bool,
}

impl Source {
    pub(crate) fn open(args: &FileArgs) -> Result<Self, Error> {
        let path = &args.file;
        let is_pipe = path == Path::new("-");
        let source: Box<dyn Read> = if is_pipe {
            Box::new(io::stdin().lock())
        } else {
            let open = |source| Error::Open { path: path.clone(), source };
            Box::new(File::open(path).map_err(open)?)
        };
        let options = ReaderOptions { max_packet_len: args.max_packet_size };
        let reader = CaptureReader::with_options(source, options)
            .map_err(|source| Error::Header { path: path.clone(), source })?;
        Ok(Self { reader, is_pipe })
    }
    pub(crate) fn precision(&self) -> TimestampPrecision {
        self.reader.precision()
    }
    /// Dissects every packet until the end, or until `visit` breaks.
    ///
    /// The outer result is a failure of `visit`; the inner one tells whether the file is
    /// damaged, so that the caller can finish its output first.
    pub(crate) fn each(
        &mut self,
        engine: &Engine,
        mut visit: impl FnMut(CapturedPacket<'_>, DissectionView<'_>) -> Result<ControlFlow<()>, Error>,
    ) -> Result<Result<(), Error>, Error> {
        let mut dissection = Dissection::default();
        let mut packets = 0;
        loop {
            let packet = match self.reader.next_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => return Ok(Ok(())),
                Err(source) => return Ok(Err(Error::Damaged { packets, source })),
            };
            packets += 1;
            let view = engine.dissect(packet, Detail::Fields, &mut dissection);
            if visit(packet, view)?.is_break() {
                return Ok(Ok(()));
            }
        }
    }
}
