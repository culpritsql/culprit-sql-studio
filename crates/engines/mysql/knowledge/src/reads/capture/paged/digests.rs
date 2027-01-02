//! One read of the digests: what the server says about all of them, which of them it lists, and what the next read needs.
use super::{Recipe, digest_texts::DigestTexts};
use crate::{
    digest_history::{
        CountedDigests, DigestEntry, DigestList, DigestOverview, LIMITS, LeastWork, counting_since, took_until_the_last,
    },
    paged_capture::MysqlSnapshotRow,
    prepared_runs::PreparedLook,
    reads::{
        native::{
            self,
            metadata::{ConnectionContext, Metadata},
            statements::Layout,
        },
        session::{QueryRead, Rec},
    },
};
use culprit_check_kit::statement_changes::{CounterEpoch, StatementMemory, StatementRead, StatementRecord};
use culprit_model::{
    GrammarProfile, MeasurementScope, ResetMarker, Result, UtcInstant,
    coverage::{CallsWithoutEntry, CostliestPart, SourcePart},
};
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::{sync::Arc, time::Duration};

/// A server that takes longer than this for one read isn't asked for a new choice until the next full list.
const LONG_READ: Duration = Duration::from_millis(500);

/// What the last complete read of the counters leaves for the next one.
pub struct EarlierDigests {
    metadata: Metadata,
    digests: Arc<StatementMemory<DigestEntry>>,
    /// The calls without an entry before it listed its digests.
    calls: u64,
    /// What clients ran prepared until it ended, on a server without a digest for that.
    prepared: Option<PreparedLook>,
    /// The amounts of the last full list, if the server took long to find them.
    kept: Option<LeastWork>,
}

impl EarlierDigests {
    /// The amounts that this read uses again instead of asking the server.
    fn amounts(&self, opening: &DigestOverview, observed_at: &str) -> Result<Option<&LeastWork>> {
        let observed_at = UtcInstant::parse(observed_at)?;
        let epoch = epoch(opening, &observed_at);
        Ok(self.kept.as_ref().filter(|_| !self.digests.precedes_a_full_list(&epoch, &observed_at, &LIMITS)))
    }
}

fn epoch(overview: &DigestOverview, observed_at: &UtcInstant) -> CounterEpoch {
    overview.epoch(counting_since(overview.counted_since.clone(), observed_at))
}

pub(super) struct DigestRead {
    opening: DigestOverview,
    list: DigestList,
    /// How many digests it may list.
    places: u32,
    rows: u32,
    /// How long the server took for all of its queries so far, and for the list.
    took: Duration,
    listing: Duration,
    /// Only for the counters.
    counters: Option<StatementRead<CountedDigests>>,
    calls_before: Option<u64>,
    prepared_before: Option<PreparedLook>,
    prepared: Option<PreparedLook>,
    pub(super) texts: DigestTexts,
}

impl DigestRead {
    pub(super) async fn open(
        reader: &mut impl QueryRead,
        recipe: Recipe,
        meta: &Metadata,
        layout: &Layout,
        budget: &CollectionBudget,
        earlier: Option<&EarlierDigests>,
    ) -> Result<Self> {
        let counts = recipe == Recipe::Statements;
        let places = recipe.places(budget);
        let database = meta.connection.names().of_statements()?;
        let earlier = earlier.filter(|earlier| counts && earlier.metadata.same_counters(meta));
        let opening = layout.overview(reader, database).await?;
        let mut took = opening.took;
        let kept = match earlier {
            Some(earlier) => earlier.amounts(&opening, &meta.connection.at)?,
            None => None,
        };
        let list = if opening.statements <= places {
            DigestList::Every
        } else if !meta.connection.flavor.has_window_functions(&meta.connection.version) {
            DigestList::Longest
        } else if let Some(least) = kept {
            DigestList::AboveEarlier(least.clone())
        } else {
            let (least, ranked) = layout.least_work(reader, database, places).await?;
            took += ranked;
            DigestList::Above(least)
        };
        let surveyed = (list != DigestList::Every).then(|| opening.surveyed());
        let before = earlier.map(|earlier| Arc::clone(&earlier.digests));
        Ok(Self {
            calls_before: earlier.map(|earlier| earlier.calls),
            prepared_before: earlier.and_then(|earlier| earlier.prepared.clone()),
            prepared: None,
            counters: counts.then(|| StatementRead::new(CountedDigests, MeasurementScope::Database, before, surveyed)),
            opening,
            list,
            places,
            rows: 0,
            took,
            listing: Duration::ZERO,
            texts: DigestTexts::default(),
        })
    }

    pub(super) fn list(&self) -> &DigestList {
        &self.list
    }

    /// Between two queries another digest can come in. One more than the places shows that a list isn't complete.
    pub(super) fn row_limit(&self) -> u32 {
        self.places + u32::from(self.list == DigestList::Every)
    }

    /// Whether the server is now asked for the SQL of the digests that lead the list, once it has sent all of it.
    pub(super) fn asks_for_texts(&mut self) -> bool {
        let Some(counters) = &self.counters else { return false };
        self.texts.ask(counters.leading().cloned().collect())
    }

    /// The texts are of digests that already count.
    pub(super) fn count(&mut self, rows: &[Rec]) -> Result<()> {
        if self.texts.are_asked_for() {
            return Ok(());
        }
        self.rows += u32::try_from(rows.len()).map_err(|_| native::invalid())?;
        if self.rows > self.places { Err(CollectionStop::RowLimit.error()) } else { Ok(()) }
    }

    /// The records of these rows. They are counters, or the texts if the server was asked for those.
    pub(super) fn records(
        &mut self,
        rows: &[Rec],
        last: bool,
        layout: &Layout,
        database: &str,
        grammar: &GrammarProfile,
    ) -> Result<Vec<MysqlSnapshotRow>> {
        if self.texts.are_asked_for() {
            if last {
                self.took += took_until_the_last(rows)?;
            }
            return Ok(self.texts.record(rows, last, database, grammar)?.into_iter().collect());
        }
        self.listing = self.listing.max(took_until_the_last(rows)?);
        let samples = rows.iter().map(|row| native::statements::counters(row, layout, database));
        let samples = samples.collect::<Result<Vec<_>>>()?;
        let epoch = samples.first().map_or(CounterEpoch::UNKNOWN, |sample| epoch(&self.opening, &sample.observed_at));
        let records = self.counters.as_mut().ok_or_else(native::invalid)?.records(epoch, samples, last)?;
        Ok(records
            .into_iter()
            .map(|record| match record {
                StatementRecord::Listed(block) => MysqlSnapshotRow::StatementCounters(Box::new(block)),
                StatementRecord::All(all) => MysqlSnapshotRow::StatementPopulation(all),
            })
            .collect())
    }

    /// What the server says about all digests once it has listed them, and what it ran without one. That belongs to the
    /// counters.
    pub(super) async fn last_look(
        &mut self,
        reader: &mut impl QueryRead,
        layout: &Layout,
        connection: &ConnectionContext,
    ) -> Result<DigestOverview> {
        let closing = layout.overview(reader, connection.names().of_statements()?).await?;
        if self.counters.is_some() {
            self.prepared = PreparedLook::read(reader, connection.flavor, &connection.version).await?;
        }
        Ok(closing)
    }

    /// The server has said the same as before the list, or somebody has emptied the table in between.
    pub(super) fn close(&mut self, closing: &DigestOverview) -> bool {
        self.took += self.listing + closing.took;
        self.opening.counted_since == ResetMarker::Unknown || self.opening.counted_since == closing.counted_since
    }

    /// What the list lacks, although the read ended in good order.
    pub(super) fn part(&self, closing: &DigestOverview) -> Option<SourcePart> {
        // The counters come with the sums of all digests, unless the server could only choose them by their time.
        let says_how_many = self.counters.is_some() && self.list != DigestList::Longest;
        let costliest = (self.rows < self.opening.statements && !says_how_many)
            .then(|| CostliestPart { read: self.rows.into(), of: self.opening.statements.into() });
        let calls = (closing.calls_without_entry > 0).then(|| CallsWithoutEntry {
            calls: closing.calls_without_entry,
            // The server has counted on, so a lower number is from another time.
            since_read_before: self.calls_before.and_then(|before| closing.calls_without_entry.checked_sub(before)),
        });
        let rest = match calls {
            Some(calls) => Some(SourcePart::FullList { calls, costliest }),
            None => costliest.map(SourcePart::Costliest),
        };
        let prepared = self.prepared.as_ref().and_then(|now| now.runs(self.prepared_before.as_ref()));
        match prepared {
            Some(runs) => Some(SourcePart::WithoutPrepared { runs: Box::new(runs), rest: rest.map(Box::new) }),
            None => rest,
        }
    }

    /// The caller asks once the read is complete and its server is still the same.
    pub(super) fn remembered(self, metadata: Metadata) -> Option<EarlierDigests> {
        let kept = match self.list {
            DigestList::AboveEarlier(least) => Some(least),
            DigestList::Above(least) if self.took > LONG_READ => Some(least),
            _ => None,
        };
        let digests = Arc::new(self.counters?.remembered()?);
        let calls = self.opening.calls_without_entry;
        Some(EarlierDigests { metadata, digests, calls, prepared: self.prepared, kept })
    }
}

#[cfg(test)]
mod tests;
