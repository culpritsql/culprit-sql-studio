//! What the checks do with each saved capture of YugabyteDB, for a scan that runs without a server.

use crate::{
    YugabyteCheck,
    capture_dataset::YugabyteCaptureDataset,
    evidence::{
        YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YSQL_ASH_SOURCE, YugabyteFact,
        rows::{OwnRow, ended_query},
        ysql_operational_node,
    },
    long_waits::LONG_WAITS_SOURCE,
    operational::{OperationalRead, Unsampled, active_samples},
    reads::{self, Collection, terminations},
    saved_nodes::SavedNodes,
    scan_sources::{ACTIVITY_HISTORY, TERMINATIONS},
    terminated_queries::subject_key,
};
use culprit_check_kit::SharedCheck;
use culprit_model::{
    Capability, Error, ErrorCode, LocalizedText, Result, Source as DeclaredSource, SourceOutcome, SourceState,
    StateSourceCoverage,
    catalog::IndexUsageScope,
    coverage::{WhyPartial, read_outcome},
    derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem,
    locate_error, message,
};
use culprit_protocol::{
    DatasetFields::{self, *},
    declared_reads::CheckedRows,
    own_rows::RowSource,
    saved_scan::{
        CaptureSubject, OnlyLive, RowUse, RowsBySource, SavedCapture, SavedIndexReads, SavedRow, SavedScans,
        SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse, rows_by_source,
    },
};
use culprit_yugabyte_portable::reports::TerminationReason;
use std::{collections::BTreeSet, convert::Infallible};

/// What a scan makes of the rows of a read, if it isn't the same for every engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeAnalysis {
    Operational,
    /// A check looks at each row as it is, and a scan asks the read itself.
    TheRowItself(CheckedRows),
}

/// What the read says that fills this collection.
fn of_the_table<Read, Source, Row>(collection: Collection) -> ScanAnswer<YugabyteFact<Read>, Source, Row>
where
    Read: Clone + 'static,
    Source: RowSource<Row> + 'static,
    Row: OwnRow + SavedRow + 'static,
{
    let Some(read) = reads::Read::that_fills(collection) else { return ScanUse::NotCollected };
    (read.read_by)().map(|analysis| match analysis {
        NodeAnalysis::Operational => ScanRead::Rows(operational),
        NodeAnalysis::TheRowItself(rows) => ScanRead::themselves(rows),
    })
}

impl<Read, Source, Row> SavedScans<Source, Row> for YugabyteFact<Read>
where
    Read: Clone + 'static,
    Source: RowSource<Row> + 'static,
    Row: OwnRow + SavedRow + 'static,
{
    type Recorded = Infallible;
    type Catalog = Self;

    fn use_in_scan(source: SavedSource<YugabyteCaptureDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => of_the_table(Collection::Activity),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            // They come from the server's log file, and no read of the table opens that.
            SavedSource::Snapshot(NativeFailures) => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::Snapshot(dataset) => of_the_table(Collection::Dataset(dataset)),
        }
    }

    fn use_for_a_server(_: SavedSource<YugabyteCaptureDataset>) -> Option<ScanAnswer<Self, Source, Row>> {
        None
    }

    fn supplies(source: SavedSource<YugabyteCaptureDataset>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[TERMINATIONS],
            _ => &[],
        }
    }

    fn only_live(_: Capability) -> Option<OnlyLive> {
        None
    }

    /// Each node counts for itself, and it names itself in the identity of an index that it lists.
    fn index_reads() -> Option<SavedIndexReads> {
        Some(SavedIndexReads {
            scope: IndexUsageScope::ObservedMembers,
            new_index_has_new_id: true,
            id_names_member: Some("node"),
        })
    }

    fn rows(source: SavedSource<YugabyteCaptureDataset>, _: CaptureSubject) -> RowsBySource {
        match source {
            SavedSource::Snapshot(Operational) => {
                rows_by_source(OperationalRead::ALL.iter().map(|read| read.source()), DECIDED)
            }
            // Its one source has the answer of its dataset.
            SavedSource::Snapshot(Native(dataset)) => {
                rows_by_source(dataset.read().declared.sources.iter().copied(), &[])
            }
            _ => RowsBySource::new(),
        }
    }

    /// The CPU and the memory of the nodes, or why nobody knows them. The host sums up the other rows.
    fn shown_as_recorded(
        dataset: DatasetFields<YugabyteCaptureDataset>,
        capture: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        if !matches!(dataset, Operational) {
            return Ok(None);
        }
        let nodes = SavedNodes::of(capture)?;
        Ok(nodes.map(|nodes| vec![Self::NodeResources(Box::new(nodes.report()))]))
    }
}

const DECIDED: &[(&str, RowUse)] = &[
    // The counters of one node. Its count of deadlocks is no proof that there was one.
    (OperationalRead::Database.source(), RowUse::AwaitsCheck(&[])),
    (YB_SERVERS_METRICS_SOURCE, RowUse::Judged(&[YugabyteCheck::TerminatedQueries.name()])),
    (YB_TERMINATED_QUERIES_SOURCE, RowUse::Judged(&[YugabyteCheck::TerminatedQueries.name()])),
    (YSQL_ASH_SOURCE, RowUse::Judged(&[SharedCheck::SampledShare.name()])),
    (LONG_WAITS_SOURCE, RowUse::EvidenceOnly(EvidenceUse::Incidents)),
];

/// What this node saw in the minutes before the capture.
fn operational<Read, Source: RowSource<Row>, Row: OwnRow + SavedRow>(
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
    if let Some(nodes) = SavedNodes::of(capture)? {
        outcomes.push(node_state(capture, nodes, &mut parts));
    }
    if let Some(read) = source(YSQL_ASH_SOURCE) {
        outcomes.push(sampled_sessions(capture, read, &mut parts)?);
    }
    parts.sources = ScanSources::Explained(outcomes);
    Ok(parts)
}

/// The queries that the node ended.
fn ended_queries<Read, Source, Row: OwnRow>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
    node: &str,
    observed_from: &str,
    read: &StateSourceCoverage,
    parts: &mut ScanParts<YugabyteFact<Read>, Infallible>,
) -> Result<SourceOutcome> {
    let rows = || capture.rows.iter().filter_map(|&(position, row)| Some((position, ended_query(row)?)));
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

/// The memory that the nodes had left. It stands beside the queries that were killed there and never says why they were.
fn node_state<Read, Source, Row: OwnRow>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
    state: SavedNodes<'_>,
    parts: &mut ScanParts<YugabyteFact<Read>, Infallible>,
) -> SourceOutcome {
    let ended = capture.rows.iter().filter_map(|(_, row)| ended_query(*row));
    let killed: BTreeSet<_> = ended
        .filter(|ended| ended.reason == TerminationReason::Sigkill)
        .map(|ended| (ended.emitter_node.as_deref(), subject_key(ended.reason, ended.query_id.as_deref())))
        .collect();
    for (position, state) in &state.nodes {
        let here = killed.iter().filter(|(node, _)| *node == Some(state.node.as_str()));
        parts.about.extend(here.map(|(_, subject)| (subject.clone(), *position)));
    }
    let outcome = state.outcome.clone();
    if !state.nodes.is_empty() {
        parts.facts.push(YugabyteFact::NodeResources(Box::new(state.report())));
    }
    outcome
}

/// How long the sessions of each statement were active, for the hours that the host keeps.
fn sampled_sessions<Read, Source, Row: SavedRow>(
    capture: &SavedCapture<'_, YugabyteFact<Read>, Source, Row>,
    read: &StateSourceCoverage,
    parts: &mut ScanParts<YugabyteFact<Read>, Infallible>,
) -> Result<SourceOutcome> {
    let rows = capture.rows.iter().filter(|(_, row)| SavedRow::sample(*row).source.as_str() == YSQL_ASH_SOURCE);
    let rows: Vec<_> = rows.filter_map(|&(position, row)| Some((position, row.counters()?))).collect();
    let is_all_there = rows.len() == read.records as usize;
    // A scan reads them under another name.
    let read = StateSourceCoverage { source: ACTIVITY_HISTORY.name.into(), ..read.clone() };
    let rows_read = rows.len();
    let mut outcome = read_outcome(&read, rows_read, capture.complete)?;
    let answered = !matches!(outcome.state, SourceState::Unavailable | SourceState::NotApplicable);
    // Without the right to see all sessions, a login gets its own samples only. No share can be made from those.
    if !answered || !is_all_there || read.error_code == Some(ErrorCode::PermissionDenied) {
        return Ok(outcome);
    }
    match active_samples(rows) {
        Ok(sampled) => parts.sampled = Some(sampled),
        Err(Unsampled::Gaps) => {
            outcome = read_outcome(&read.partial_at_least(WhyPartial::LeftOut), rows_read, capture.complete)?;
        }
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

#[cfg(test)]
mod tests;
