//! What the checks do with each saved capture of YugabyteDB, for a scan that runs without a server.

use crate::{
    evidence::{TerminationSample, YB_TERMINATED_QUERIES_SOURCE, YugabyteFact, ysql_operational_node},
    reads::terminations,
    scan_sources::TERMINATIONS,
    terminated_queries::subject_key,
};
use culprit_model::{
    Error, ErrorCode, Result, SourceState, StateSourceCoverage, coverage::read_outcome, derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{
    DatasetFields::*,
    own_rows::RowSource,
    saved_scan::{SavedCapture, SavedScans, SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse},
};
use std::convert::Infallible;

impl<Read, Source, Row> SavedScans<Source, Row> for YugabyteFact<Read>
where
    Read: 'static,
    Source: RowSource<Row> + 'static,
    Row: TerminationSample + 'static,
{
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                StatementCounters | Settings | Tables | Indexes | Columns | Statistics | ForeignKeys
                | CheckConstraints | Triggers | Partitions => ScanUse::Shared,
                StatementDefinitions | RetainedPlans | Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                MaintenanceProgress => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Operational => ScanUse::Read(ScanRead::Rows(operational)),
                Sequences
                | Cleanup
                | Replication
                | CurrentRequestWork
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs => ScanUse::NotCollected,
                Native(dataset) => match dataset {},
            },
        }
    }

    fn use_for_a_server(_: SavedSource<Infallible>) -> Option<ScanAnswer<Self, Source, Row>> {
        None
    }
}

/// The queries that this node ended in the minutes before the capture.
fn operational<Read, Source: RowSource<Row>, Row: TerminationSample>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
) -> Result<ScanParts<YugabyteFact<Read>, Infallible>> {
    let header = capture.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let node = ysql_operational_node(capture.source.source_name()).ok_or_else(|| locate_error!(invalid()))?;
    let Some(read) = header.sources.iter().find(|read| read.source == YB_TERMINATED_QUERIES_SOURCE) else {
        return Ok(ScanParts::new(ScanSources::Explained(Vec::new())));
    };
    let rows = || capture.rows.iter().filter_map(|&(position, row)| Some((position, row.terminated_query()?)));
    let events: Vec<_> = rows().map(|(_, ended)| ended.event()).collect();
    // A scan reads them under another name.
    let read = StateSourceCoverage { source: TERMINATIONS.name.into(), ..read.clone() };
    let outcome = read_outcome(&read, events.len(), capture.complete)?;
    let whole = outcome.state != SourceState::Partial;
    let answered = !matches!(outcome.state, SourceState::Unavailable | SourceState::NotApplicable);
    let mut parts = ScanParts::new(ScanSources::Explained(vec![outcome]));
    if answered {
        let login_sees_all = read.error_code != Some(ErrorCode::PermissionDenied);
        let history = terminations::saved(node, &header.observed_from, login_sees_all, !whole, events)?;
        parts.facts.push(YugabyteFact::TerminationHistory(Box::new(history)));
        parts.about =
            rows().map(|(position, ended)| (subject_key(ended.reason, ended.query_id.as_deref()), position)).collect();
    }
    Ok(parts)
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
