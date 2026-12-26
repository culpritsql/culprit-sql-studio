//! What the checks do with each saved capture of YugabyteDB, for a scan that runs without a server.

use crate::{
    YugabyteCheck,
    evidence::{
        TerminationSample, YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YugabyteFact, ysql_operational_node,
    },
    operational::{OperationalRead, Unsampled, active_samples, saved_node},
    reads::terminations,
    scan_sources::{ACTIVITY_HISTORY, NODE_RESOURCES, TERMINATIONS},
    storage_wait::YSQL_ASH_SOURCE,
    terminated_queries::subject_key,
};
use culprit_check_kit::SharedCheck;
use culprit_model::{
    Capability, Error, ErrorCode, LocalizedText, Result, Source as DeclaredSource, SourceOutcome, SourceState,
    StateSourceCoverage, coverage::read_outcome, derived_diagnosis::EvidenceUse, error_detail::DeliveryProblem,
    locate_error, message,
};
use culprit_protocol::{
    DatasetFields::{self, *},
    own_rows::RowSource,
    saved_scan::{
        CaptureSubject, OnlyLive, RowUse, RowsBySource, SavedCapture, SavedIndexReads, SavedRow, SavedScans,
        SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse, rows_by_source,
    },
};
use culprit_yugabyte_portable::reports::{NodeResources, TerminationReason};
use std::{collections::BTreeSet, convert::Infallible};

impl<Read, Source, Row> SavedScans<Source, Row> for YugabyteFact<Read>
where
    Read: 'static,
    Source: RowSource<Row> + 'static,
    Row: TerminationSample + SavedRow + 'static,
{
    type Recorded = Infallible;
    type Catalog = Self;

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

    fn supplies(source: SavedSource<Infallible>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[TERMINATIONS],
            _ => &[],
        }
    }

    fn only_live(capability: Capability) -> Option<OnlyLive> {
        (capability == Capability::IndexUsage).then_some(OnlyLive::NoSavedIndexReads)
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(source: SavedSource<Infallible>, _: CaptureSubject) -> RowsBySource {
        match source {
            SavedSource::Snapshot(Operational) => {
                rows_by_source(OperationalRead::ALL.iter().map(|read| read.source()), DECIDED)
            }
            _ => RowsBySource::new(),
        }
    }

    /// The host sums up its captures with those of the other engines.
    fn shown_as_recorded(
        _: DatasetFields<Infallible>,
        _: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        Ok(None)
    }
}

const DECIDED: &[(&str, RowUse)] = &[
    // The counters of one node. Its count of deadlocks is no proof that there was one.
    (OperationalRead::Database.source(), RowUse::AwaitsCheck(&[])),
    (YB_SERVERS_METRICS_SOURCE, RowUse::Judged(&[YugabyteCheck::TerminatedQueries.name()])),
    (YB_TERMINATED_QUERIES_SOURCE, RowUse::Judged(&[YugabyteCheck::TerminatedQueries.name()])),
    (YSQL_ASH_SOURCE, RowUse::Judged(&[SharedCheck::SampledShare.name()])),
];

/// What this node saw in the minutes before the capture.
fn operational<Read, Source: RowSource<Row>, Row: TerminationSample + SavedRow>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
) -> Result<ScanParts<YugabyteFact<Read>, Infallible>> {
    let header = capture.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let node = ysql_operational_node(capture.source.source_name()).ok_or_else(|| locate_error!(invalid()))?;
    let source = |name: &str| header.sources.iter().find(|read| read.source == name);
    let mut parts = ScanParts::new(ScanSources::Explained(Vec::new()));
    let mut outcomes = Vec::new();
    if let Some(read) = source(YB_TERMINATED_QUERIES_SOURCE) {
        outcomes.push(ended_queries(capture, node, &header.observed_from, read, &mut parts)?);
    }
    if let Some(read) = source(YB_SERVERS_METRICS_SOURCE) {
        let observed = (header.observed_from.as_str(), header.observed_until.as_str());
        outcomes.push(node_state(capture, observed, read, &mut parts)?);
    }
    if let Some(read) = source(YSQL_ASH_SOURCE) {
        outcomes.push(sampled_sessions(capture, read, &mut parts)?);
    }
    parts.sources = ScanSources::Explained(outcomes);
    Ok(parts)
}

/// The queries that the node ended.
fn ended_queries<Read, Source, Row: TerminationSample>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
    node: &str,
    observed_from: &str,
    read: &StateSourceCoverage,
    parts: &mut ScanParts<YugabyteFact<Read>, Infallible>,
) -> Result<SourceOutcome> {
    let rows = || capture.rows.iter().filter_map(|&(position, row)| Some((position, row.terminated_query()?)));
    let events: Vec<_> = rows().map(|(_, ended)| ended.event()).collect();
    // A scan reads them under another name.
    let read = StateSourceCoverage { source: TERMINATIONS.name.into(), ..read.clone() };
    let outcome = read_outcome(&read, events.len(), capture.complete)?;
    let whole = outcome.state != SourceState::Partial;
    let answered = !matches!(outcome.state, SourceState::Unavailable | SourceState::NotApplicable);
    if answered {
        let login_sees_all = read.error_code != Some(ErrorCode::PermissionDenied);
        let history = terminations::saved(node, observed_from, login_sees_all, !whole, events)?;
        parts.facts.push(YugabyteFact::TerminationHistory(Box::new(history)));
        parts.about =
            rows().map(|(position, ended)| (subject_key(ended.reason, ended.query_id.as_deref()), position)).collect();
    }
    Ok(outcome)
}

/// The memory that the node had left. It stands beside the queries that were killed there and never says why they were.
fn node_state<Read, Source: RowSource<Row>, Row: TerminationSample + SavedRow>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
    (observed_from, observed_until): (&str, &str),
    read: &StateSourceCoverage,
    parts: &mut ScanParts<YugabyteFact<Read>, Infallible>,
) -> Result<SourceOutcome> {
    let rows = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == YB_SERVERS_METRICS_SOURCE);
    let rows: Vec<_> = rows.filter_map(|&(position, row)| Some((position, saved_node(row.counters()?)))).collect();
    // A scan reads it under another name.
    let read = StateSourceCoverage { source: NODE_RESOURCES.name.into(), ..read.clone() };
    let outcome = read_outcome(&read, rows.len(), capture.complete)?;
    let ended = capture.rows.iter().filter_map(|(_, row)| row.terminated_query());
    let killed: BTreeSet<_> = ended
        .filter(|ended| ended.reason == TerminationReason::Sigkill)
        .map(|ended| (ended.emitter_node.as_deref(), subject_key(ended.reason, ended.query_id.as_deref())))
        .collect();
    for (position, state) in &rows {
        let here = killed.iter().filter(|(node, _)| *node == Some(state.node.as_str()));
        parts.about.extend(here.map(|(_, subject)| (subject.clone(), *position)));
    }
    if !rows.is_empty() {
        parts.facts.push(YugabyteFact::NodeResources(Box::new(NodeResources {
            source: LocalizedText::new(message!("provider.yugabyte.source.node_resources")),
            observed_from: observed_from.into(),
            observed_until: observed_until.into(),
            nodes_expected: None,
            partial: outcome.state == SourceState::Partial,
            notes: Vec::new(),
            nodes: rows.into_iter().map(|(_, node)| node).collect(),
        })));
    }
    Ok(outcome)
}

/// How long the sessions of each statement were active, for the hours that the host keeps.
fn sampled_sessions<Read, Source, Row: SavedRow>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
    read: &StateSourceCoverage,
    parts: &mut ScanParts<YugabyteFact<Read>, Infallible>,
) -> Result<SourceOutcome> {
    let rows = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == YSQL_ASH_SOURCE);
    let rows: Vec<_> = rows.filter_map(|&(position, row)| Some((position, row.counters()?))).collect();
    let is_all_there = rows.len() == read.records as usize;
    // A scan reads them under another name.
    let read = StateSourceCoverage { source: ACTIVITY_HISTORY.name.into(), ..read.clone() };
    let mut outcome = read_outcome(&read, rows.len(), capture.complete)?;
    let answered = !matches!(outcome.state, SourceState::Unavailable | SourceState::NotApplicable);
    // Without the right to see all sessions, a login gets its own samples only. No share can be made from those.
    if !answered || !is_all_there || read.error_code == Some(ErrorCode::PermissionDenied) {
        return Ok(outcome);
    }
    match active_samples(rows) {
        Ok(sampled) => parts.sampled = Some(sampled),
        Err(Unsampled::Gaps) => outcome.state = SourceState::Partial,
        Err(Unsampled::Interval) => {
            outcome.state = SourceState::Partial;
            outcome.reason = Some(LocalizedText::new(message!("provider.yugabyte.coverage.sampling_interval")));
        }
    }
    Ok(outcome)
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
