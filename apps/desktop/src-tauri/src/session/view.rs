//! What the interface displays: rows, one packet in full, traffic over time.

use super::{Session, index::NO_CONVERSATION, lock, seconds, wide};
use crate::{
    dto::{AppError, PacketDetail, Row, Timeline},
    present,
    source::ReadAhead,
};
use octetry_capfile::{PacketSource, TimestampPrecision};
use octetry_core::{CapturedPacket, Detail, Dissection, Timestamp};
use octetry_explain::Lang;
use std::{io, path::Path};

impl Session {
    /// Rows of the current view.
    pub fn rows(&self, start: usize, count: usize, lang: Lang) -> Result<Vec<Row>, AppError> {
        let positions = self.positions(start, count.min(1000));
        let mut source = self.source(ReadAhead::random)?;
        let mut buffer = Vec::new();
        let mut dissection = Dissection::default();
        let mut rows = Vec::with_capacity(positions.len());
        for position in positions {
            let Some((packet, first, precision)) = self.read(&mut source, position, &mut buffer)?
            else {
                break;
            };
            let view = self.engine.dissect(packet, Detail::Fields, &mut dissection);
            let way = self.data().marks.get(position).and_then(|mark| mark.way);
            rows.push(Row { way, ..present::row(&packet, view, first, precision, lang) });
        }
        Ok(rows)
    }

    /// Packet positions shown at these rows.
    fn positions(&self, start: usize, count: usize) -> Vec<usize> {
        let end = start.saturating_add(count);
        match &*lock(&self.filter) {
            Some(filter) => {
                let end = end.min(filter.matches.len());
                let shown = filter.matches.get(start.min(end)..end).unwrap_or_default();
                shown.iter().map(|&position| wide(position)).collect()
            }
            None => (start..end.min(self.data().index.len())).collect(),
        }
    }

    pub(super) fn source(
        &self,
        open: fn(&Path) -> io::Result<ReadAhead>,
    ) -> Result<PacketSource<ReadAhead>, AppError> {
        open(&self.path).map(PacketSource::new).map_err(|e| AppError::new("open", e))
    }

    pub(super) fn read<'b>(
        &self,
        source: &mut PacketSource<ReadAhead>,
        position: usize,
        buffer: &'b mut Vec<u8>,
    ) -> Result<Option<(CapturedPacket<'b>, Timestamp, TimestampPrecision)>, AppError> {
        // The lock is not held while reading the file.
        let (found, first, precision) = {
            let data = self.data();
            (data.index.get(position), data.first, data.precision)
        };
        let Some((metadata, location)) = found else { return Ok(None) };
        let packet =
            source.read_at(metadata, location, buffer).map_err(|e| AppError::new("changed", e))?;
        let first = first.unwrap_or(metadata.timestamp);
        Ok(Some((packet, first, precision.unwrap_or(TimestampPrecision::Micros))))
    }

    pub fn packet(&self, number: u64, lang: Lang) -> Result<PacketDetail, AppError> {
        let missing = || AppError::new("packet", format!("packet {number} does not exist"));
        let position = number
            .checked_sub(1)
            .and_then(|position| usize::try_from(position).ok())
            .ok_or_else(missing)?;
        let mut buffer = Vec::new();
        let mut source = self.source(ReadAhead::random)?;
        let (packet, first, precision) =
            self.read(&mut source, position, &mut buffer)?.ok_or_else(missing)?;
        let mut dissection = Dissection::default();
        let view = self.engine.dissect(packet, Detail::Fields, &mut dissection);
        let mark = self.data().marks.get(position).copied();
        let conversation = mark.map(|mark| mark.conversation).filter(|&id| id != NO_CONVERSATION);
        let program = conversation.and_then(|id| self.program(id));
        let detail = present::detail(&packet, view, first, precision, conversation, lang);
        Ok(PacketDetail { program, ..detail })
    }

    /// Row of a packet in the current view, or of the first one after it.
    pub fn locate(&self, number: u64) -> usize {
        let position = usize::try_from(number.saturating_sub(1)).unwrap_or(usize::MAX);
        match &*lock(&self.filter) {
            Some(filter) => {
                let row = filter.matches.partition_point(|&shown| wide(shown) < position);
                row.min(filter.matches.len().saturating_sub(1))
            }
            None => position.min(self.data().index.len().saturating_sub(1)),
        }
    }

    /// Number of the first packet captured after this fraction of the duration.
    pub fn packet_at(&self, fraction: f64) -> u64 {
        let data = self.data();
        let (Some(from), Some(to)) = (data.earliest, data.latest) else { return 1 };
        let wanted = seconds(from, to) * fraction.clamp(0.0, 1.0);
        let positions = 0..data.index.len();
        let found = positions
            .filter_map(|position| data.index.get(position))
            .find(|(packet, _)| seconds(from, packet.timestamp) >= wanted);
        found.map_or(data.index.len() as u64, |(packet, _)| packet.number)
    }

    pub fn timeline(&self, buckets: usize) -> Timeline {
        let buckets = buckets.clamp(1, 2000);
        let mut timeline = Timeline { counts: vec![0; buckets], problems: vec![0; buckets] };
        let data = self.data();
        let (Some(from), Some(to)) = (data.earliest, data.latest) else { return timeline };
        let duration = seconds(from, to).max(1e-9);
        for (position, mark) in data.marks.iter().enumerate() {
            let Some((packet, _)) = data.index.get(position) else { break };
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss,
                reason = "a fraction of a small number of buckets; the cast saturates"
            )]
            let bucket = (seconds(from, packet.timestamp) / duration * buckets as f64) as usize;
            let bucket = bucket.min(buckets - 1);
            if let Some(count) = timeline.counts.get_mut(bucket) {
                *count += 1;
            }
            if mark.problem
                && let Some(count) = timeline.problems.get_mut(bucket)
            {
                *count += 1;
            }
        }
        timeline
    }
}
