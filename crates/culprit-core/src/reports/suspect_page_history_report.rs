//! Informational display of one original retained-history point; it carries no severity or integrity verdict.
use crate::{Metric, SourceState, telemetry::*};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = crate::engines::mssql::ID)]
pub struct SuspectPageHistoryReport {
    pub context: Option<ObservationReadContext>,
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub read_complete: Option<bool>,
    pub database: Option<String>,
    pub native_database_id: Option<String>,
    pub observed_at: Option<String>,
    pub active_rows: Option<String>,
    pub retained_rows: Option<String>,
    pub last_reported_time_without_offset: Option<String>,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
}

use crate::facts::mssql::read_contract;
use crate::{Result, SourceOutcome, format, key};
use culprit_mssql::suspect_pages::{READ, SuspectPagesScope, SuspectPagesSection};

impl SuspectPageHistoryReport {
    pub fn from_scan(read: &SuspectPageHistoryRead) -> Result<Self> {
        Self::word_read(read, &read.declared_scan()?)
    }

    pub fn from_retained(
        description: &CollectionDescription,
        rows: &[&crate::Observation],
        read_complete: bool,
    ) -> Result<Self> {
        let wire = SuspectPageHistoryRead::from_source(description, rows, read_complete)?;
        let SourceObservation::Snapshot {
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                    native_database,
                    database_writable,
                })),
            ..
        } = &description.observation
        else {
            return Err(CollectionStop::InvalidPage.error());
        };
        let read = wire.declared(SuspectPagesScope::Selected {
            native_database: read_contract::native_identity(native_database),
            database_writable: *database_writable,
        })?;
        Self::word_read(&wire, &read)
    }

    pub fn from_captured(read: &CapturedOperationalRead) -> Result<Self> {
        if !read.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let rows = read.observations.iter().collect::<Vec<_>>();
        Self::from_retained(&read.description, &rows, read.read_complete)
    }

    pub fn coverage_only(source: &SourceOutcome) -> Result<Self> {
        let mut coverage = culprit_model::Coverage::default();
        let state = read_contract::state(source.state);
        if let Some(reason) = &source.reason {
            coverage.recorded_message(&READ.source, state, reason.message());
        } else {
            coverage.recorded(&READ.source, state, None);
        }
        let words = (READ.meaning)(None, &coverage)?.ok_or_else(|| CollectionStop::InvalidPage.error())?;
        Ok(Self::project(words, None))
    }

    fn word_read(
        wire: &SuspectPageHistoryRead,
        read: &culprit_protocol::CapturedRead<culprit_mssql::suspect_pages::SuspectPages>,
    ) -> Result<Self> {
        let words = (READ.meaning)(Some(read), &culprit_model::Coverage::default())?
            .ok_or_else(|| CollectionStop::InvalidPage.error())?;
        Ok(Self::project(words, Some(wire)))
    }

    /// The current Report wire keeps these positions and metric labels until GenericSection takes over.
    fn project(words: SuspectPagesSection, wire: Option<&SuspectPageHistoryRead>) -> Self {
        let point = wire.and_then(|wire| wire.observation.as_deref());
        let active_rows = words.active_rows.map(|rows| rows.get().to_string());
        let retained_rows = words.retained_rows.map(|rows| rows.get().to_string());
        let metrics = active_rows.as_ref().zip(retained_rows.as_ref()).map_or_else(Vec::new, |(active, retained)| {
            vec![
                Metric::said_text(key!("view.suspect_pages.retained"), format::digits(retained.clone())),
                Metric::said_text(key!("view.suspect_pages.active"), format::digits(active.clone())),
            ]
        });
        Self {
            context: wire.map(|wire| wire.context.clone()),
            native_source: wire.map(|wire| wire.source.clone()),
            source_state: Some(match words.source_state {
                culprit_model::SourceState::Collected => SourceState::Collected,
                culprit_model::SourceState::Empty => SourceState::Empty,
                culprit_model::SourceState::Partial => SourceState::Partial,
                culprit_model::SourceState::Unavailable => SourceState::Unavailable,
                culprit_model::SourceState::NotApplicable => SourceState::NotApplicable,
            }),
            source_reason: words.unavailable_reason.map(|reason| reason.to_string()),
            read_complete: words.read_complete,
            database: point.map(|point| point.database.clone()),
            native_database_id: point.map(|point| point.native_database_id.clone()),
            observed_at: words.observed_at.map(|time| time.to_string()),
            active_rows,
            retained_rows,
            last_reported_time_without_offset: words.last_reported_time_without_offset,
            title: words.title.to_string(),
            summary: words.summary.to_string(),
            metrics,
            limitations: words.limitations.into_iter().map(|limit| limit.to_string()).collect(),
        }
    }
}
