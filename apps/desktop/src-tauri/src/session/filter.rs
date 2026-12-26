//! Narrows the list in the background, on several threads.

use super::{Session, TICK, index::Mark, lock, spawn};
use crate::{
    dto::{AppError, FilterStatus, Query},
    source::ReadAhead,
};
use octetry_core::Dissection;
use octetry_filter::Filter;
use std::{
    num::NonZero,
    ops::Range,
    sync::{Arc, atomic::Ordering},
    thread,
    time::Instant,
};

/// Packets given to each thread at a time while filtering.
const SCAN_CHUNK: usize = 8192;
const MAX_SCAN_THREADS: usize = 8;

pub(super) struct ActiveFilter {
    pub(super) generation: u64,
    pub(super) text: String,
    pub(super) matches: Vec<u32>,
    pub(super) scanned: usize,
    pub(super) error: Option<String>,
}

impl Session {
    /// Replaces the filter. Matches arrive in the background, under the number returned.
    pub fn set_filter(self: &Arc<Self>, query: Query) -> Result<u64, AppError> {
        let narrowed = query.problems
            || query.protocol.is_some()
            || query.conversation.is_some()
            || query.way.is_some();
        if query.text.is_empty() && !narrowed {
            let mut active = lock(&self.filter);
            *active = None;
            return Ok(self.next_generation());
        }
        let compiled = match query.text.as_str() {
            "" => Ok(None),
            text => Filter::compile(text, self.engine.registry()).map(Some),
        };
        let (filter, error) = match compiled {
            Ok(filter) => (filter, None),
            Err(error) => (None, Some(error.to_string())),
        };
        let failed = error.is_some();
        // Numbered under the lock: an older filter can never replace a newer one.
        let mut active = lock(&self.filter);
        let generation = self.next_generation();
        *active = Some(ActiveFilter {
            generation,
            text: query.text.clone(),
            matches: Vec::new(),
            scanned: 0,
            error,
        });
        drop(active);
        self.report_filter(generation, failed);
        if failed {
            return Ok(generation);
        }
        let session = self.clone();
        spawn("filter", move || session.scan(generation, &query, filter.as_ref()))?;
        Ok(generation)
    }

    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn report_filter(&self, generation: u64, done: bool) {
        let status = match &*lock(&self.filter) {
            Some(filter) if filter.generation == generation => FilterStatus {
                session: self.id,
                generation,
                text: filter.text.clone(),
                matched: filter.matches.len(),
                scanned: filter.scanned,
                done,
                error: filter.error.clone(),
            },
            _ => return,
        };
        self.listener.filter(status);
    }

    /// Finds matches in packet order, and keeps up with a capture that is still growing.
    fn scan(&self, generation: u64, query: &Query, filter: Option<&Filter>) {
        let threads = thread::available_parallelism().map_or(1, NonZero::get);
        let threads = threads.clamp(1, MAX_SCAN_THREADS);
        let current = || self.generation.load(Ordering::Acquire) == generation;
        let mut scanned = 0;
        let mut reported = Instant::now();
        while current() {
            let (available, finished) = {
                let data = self.data();
                (data.index.len(), data.finished)
            };
            if scanned == available {
                self.report_filter(generation, finished);
                if finished {
                    return;
                }
                thread::sleep(TICK);
                continue;
            }
            let chunks: Vec<_> = (0..threads)
                .map(|i| scanned + i * SCAN_CHUNK)
                .take_while(|&start| start < available)
                .map(|start| start..(start + SCAN_CHUNK).min(available))
                .collect();
            let end = chunks.last().map_or(available, |chunk| chunk.end);
            let found: Result<Vec<_>, AppError> = thread::scope(|scope| {
                let workers: Vec<_> = chunks
                    .into_iter()
                    .map(|chunk| scope.spawn(|| self.scan_chunk(chunk, query, filter)))
                    .collect();
                let lost = || AppError::new("internal", "a filter thread stopped unexpectedly");
                workers.into_iter().map(|w| w.join().unwrap_or_else(|_| Err(lost()))).collect()
            });
            let mut shared = lock(&self.filter);
            let Some(active) = shared.as_mut().filter(|a| a.generation == generation) else {
                return;
            };
            match found {
                Ok(found) => active.matches.extend(found.into_iter().flatten()),
                Err(error) => {
                    active.error = Some(error.message);
                    drop(shared);
                    self.report_filter(generation, true);
                    return;
                }
            }
            active.scanned = end;
            drop(shared);
            scanned = end;
            if reported.elapsed() >= TICK {
                reported = Instant::now();
                self.report_filter(generation, false);
            }
        }
    }

    fn scan_chunk(
        &self,
        chunk: Range<usize>,
        query: &Query,
        filter: Option<&Filter>,
    ) -> Result<Vec<u32>, AppError> {
        // What is known from the index first: it avoids reading most packets.
        let candidates: Vec<usize> = {
            let data = self.data();
            let protocol = query.protocol.as_deref();
            let wanted = protocol.map(|name| data.protocols.iter().position(|p| p.name == name));
            let keep = |mark: &Mark| {
                (!query.problems || mark.problem)
                    && query.way.is_none_or(|way| mark.way == Some(way))
                    && query.conversation.is_none_or(|id| mark.conversation == id)
                    && wanted.is_none_or(|index| index == Some(usize::from(mark.protocol)))
            };
            let marks = data.marks.get(chunk.clone()).unwrap_or_default();
            chunk.zip(marks).filter(|(_, mark)| keep(mark)).map(|(position, _)| position).collect()
        };
        let mut matches = Vec::with_capacity(candidates.len());
        let position_of = |position: usize| u32::try_from(position).ok();
        let Some(filter) = filter else {
            matches.extend(candidates.into_iter().filter_map(position_of));
            return Ok(matches);
        };
        let mut source = self.source(ReadAhead::sequential)?;
        let mut buffer = Vec::new();
        let mut dissection = Dissection::default();
        for position in candidates {
            let Some((packet, ..)) = self.read(&mut source, position, &mut buffer)? else { break };
            let view = self.engine.dissect(packet, filter.detail(), &mut dissection);
            if filter.matches(&packet, view) {
                matches.extend(position_of(position));
            }
        }
        Ok(matches)
    }

    pub fn suggest(&self, prefix: &str) -> Vec<octetry_filter::Suggestion> {
        octetry_filter::complete(prefix, self.engine.registry())
    }
}
