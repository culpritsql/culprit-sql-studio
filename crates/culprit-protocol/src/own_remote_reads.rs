//! What a statement read from the machines that keep its data, for an engine whose server counts these pages. Saved rows
//! have room for the counts of one engine.
use crate::{ExportedRecord, QueryHistoryDescription, redact::SharingGap};
use culprit_model::{
    EngineId,
    derived_diagnosis::CollectedAnalysisLimitation,
    runtime_measurement::{RuntimeMeasurement, RuntimePageStatistics},
};

pub type RuntimeRow<'a, Row, Statistics> = (&'a ExportedRecord<Row>, &'a RuntimeMeasurement<Statistics>);

/// The reserved key remains part of the wire vocabulary in builds without its producer.
pub const PAGE_READS_PROPERTY: &str = "page_server_reads";

pub trait OwnRemoteReads {
    /// The engine whose server counts them.
    const ENGINE: Option<EngineId>;
    /// Under this name a saved history says whether its server had the counts.
    const PROPERTY: &'static str;

    /// The counts of one plan in one interval.
    type Statistics: RuntimePageStatistics;
    /// The counts of a plan over everything that was read of it.
    type Summary;
    /// What a report says about the count of pages that a running statement read.
    type RequestExplanation;

    /// Whether the history says nothing about the counts, or something that the engine knows.
    fn knows(history: &QueryHistoryDescription) -> bool;

    /// Whether the row has the counts that its history speaks of.
    fn fits(row: &RuntimeMeasurement<Self::Statistics>, history: Option<&QueryHistoryDescription>) -> bool;

    /// `None` if nobody counted. Counts that can't be told in one summary are named in the limitations.
    fn summary<Row>(
        rows: &[RuntimeRow<'_, Row, Self::Statistics>],
        limitations: &mut Vec<CollectedAnalysisLimitation>,
    ) -> Option<Box<Self::Summary>>;

    /// Takes everything out that a shared copy may not show. `false` if the counts aren't valid.
    fn share(summary: &mut Self::Summary) -> bool;

    /// What a shared copy says instead of counts that aren't valid.
    fn withheld(summary: &Self::Summary) -> SharingGap;

    /// Explains the count of pages that a running statement read.
    fn explain_request(pages: &str) -> culprit_model::Result<Self::RequestExplanation>;
}

pub type Summarizer<Row, Statistics, Summary> =
    fn(&[RuntimeRow<'_, Row, Statistics>], &mut Vec<CollectedAnalysisLimitation>) -> Option<Box<Summary>>;

// Everything that needs the counts names the engine of its rows here. Only their own engine has any, and only it can
// explain them.

/// Whether a history of this engine may say what it says about such counts.
pub fn admits_history<Own: OwnRemoteReads>(engine: &EngineId, history: &QueryHistoryDescription) -> bool {
    if Own::ENGINE.as_ref() == Some(engine) {
        Own::knows(history)
    } else {
        !history.native_properties.contains_key(Own::PROPERTY)
    }
}

/// Whether a row of this engine has the counts that its history speaks of. No other engine has any.
pub fn admits_row<Own: OwnRemoteReads>(
    engine: &EngineId,
    row: &RuntimeMeasurement<Own::Statistics>,
    history: Option<&QueryHistoryDescription>,
) -> bool {
    if Own::ENGINE.as_ref() == Some(engine) {
        Own::fits(row, history)
    } else {
        row.page_server_reads.is_none() && history.is_none_or(|history| admits_history::<Own>(engine, history))
    }
}

/// How the counts in rows of this engine are summed up.
pub fn summarizer<Own: OwnRemoteReads, Row>(engine: &EngineId) -> Summarizer<Row, Own::Statistics, Own::Summary> {
    culprit_model::record_native_lookup();
    if Own::ENGINE.as_ref() == Some(engine) { Own::summary::<Row> } else { |_, _| None }
}

/// Takes out of the counts what a shared copy of this engine's scan may not show.
pub fn share<Own: OwnRemoteReads>(engine: &EngineId, summary: &mut Own::Summary) -> Result<(), SharingGap> {
    if Own::ENGINE.as_ref() == Some(engine) && Own::share(summary) { Ok(()) } else { Err(Own::withheld(summary)) }
}

/// What the count of pages that a running statement read says. Only the engine that counts them can explain them.
pub fn explain_request<Own: OwnRemoteReads>(
    engine: &EngineId,
    pages: &str,
) -> culprit_model::Result<Own::RequestExplanation> {
    culprit_model::record_native_lookup();
    if Own::ENGINE.as_ref() == Some(engine) {
        Own::explain_request(pages)
    } else {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }
}

/// No adapter can produce remote-page counts in this selection. Retain the reserved key
/// so a history from a different owner cannot smuggle an assertion of availability.
impl OwnRemoteReads for culprit_model::workload::NoRemoteReads {
    const ENGINE: Option<EngineId> = None;
    const PROPERTY: &'static str = PAGE_READS_PROPERTY;
    type Statistics = Self;
    type Summary = Self;
    type RequestExplanation = Self;

    fn knows(history: &QueryHistoryDescription) -> bool {
        !history.native_properties.contains_key(Self::PROPERTY)
    }

    fn fits(row: &RuntimeMeasurement<Self>, history: Option<&QueryHistoryDescription>) -> bool {
        row.page_server_reads.is_none() && history.is_none_or(Self::knows)
    }

    fn summary<Row>(_: &[RuntimeRow<'_, Row, Self>], _: &mut Vec<CollectedAnalysisLimitation>) -> Option<Box<Self>> {
        None
    }

    fn share(summary: &mut Self) -> bool {
        match *summary {}
    }

    fn withheld(summary: &Self) -> SharingGap {
        match *summary {}
    }

    fn explain_request(_: &str) -> culprit_model::Result<Self> {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }
}

#[cfg(test)]
mod tests;
