//! Adjacent scheduled captures support exact native counter intervals. Each provider owns its counter semantics.
use super::{
    CollectionDescription, DiagnosticOriginalEvidence, DiagnosticOriginalRow, DiagnosticScope, DiagnosticSourceKind,
    ProviderIncident, ProviderIncidentSource, Result, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    TelemetryRecord, diagnostic_original_source_kind,
};
use crate::telemetry::replication_trends::ReplicationMemberReceipt;
use culprit_model::ObservationBounds;
use culprit_model::error_detail::CollectionStop;
use culprit_mysql_knowledge::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_mysql_knowledge::incidents::MysqlIncidentFamily;
use culprit_mysql_knowledge::member_history::ReplicationMemberInterval;
use culprit_mysql_knowledge::operational_history::{OperationalChange, OperationalReadings};
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::replication_errors::PostgresErrorInterval;
use culprit_postgres_knowledge::replication_errors::PostgresErrorReadings;
use culprit_protocol::{
    DiagnosticOriginals, capture_digest,
    counter_history::{CounterEvidence, CounterHistory},
};
use std::sync::Arc;
mod history;
mod mysql;
use culprit_mysql_knowledge::digest_history::MysqlDigestFrame;
use culprit_mysql_knowledge::digest_history::MysqlDigestRegression;
pub use history::counter_history_predecessors;
pub type PostgresErrorFrame = AdjacentCounters<PostgresErrorReadings>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CounterHistorySource {
    PostgresStatistics,
    MysqlOperational,
    MysqlDigests,
}
impl CounterHistorySource {
    fn for_capture(source: &CollectionDescription) -> Option<Self> {
        Self::for_kind(diagnostic_original_source_kind(source)?)
    }

    fn for_kind(kind: DiagnosticSourceKind) -> Option<Self> {
        match kind {
            DiagnosticSourceKind::Provider(ProviderIncidentSource::Postgres(PostgresIncidentFamily::Database)) => {
                Some(Self::PostgresStatistics)
            }
            DiagnosticSourceKind::Provider(ProviderIncidentSource::Mysql(MysqlIncidentFamily::GlobalStatus)) => {
                Some(Self::MysqlOperational)
            }
            DiagnosticSourceKind::Provider(ProviderIncidentSource::Mysql(MysqlIncidentFamily::Digests)) => {
                Some(Self::MysqlDigests)
            }
            _ => None,
        }
    }

    /// Identify database-wide series even if the capture cannot establish the instance that executed it.
    fn database_series(source: &CollectionDescription) -> Option<Self> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None | Some(SnapshotCaptureHeader::Acquisition { .. }),
            scope: None,
        } = &source.observation
        else {
            return None;
        };
        (snapshot.dataset == SnapshotDataset::StatementCounters
            && snapshot.is_valid()
            && culprit_mysql_knowledge::digest_history::is_capture_origin(&source.target, &source.source))
        .then_some(Self::MysqlDigests)
    }

    fn depth(self) -> u32 {
        match self {
            Self::PostgresStatistics => PostgresErrorReadings::HISTORY_DEPTH,
            Self::MysqlOperational => OperationalReadings::HISTORY_DEPTH,
            Self::MysqlDigests => MysqlDigestFrame::HISTORY_DEPTH,
        }
    }

    fn namespace(self) -> &'static str {
        match self {
            Self::PostgresStatistics => PostgresErrorReadings::HISTORY_NAMESPACE,
            Self::MysqlOperational => OperationalReadings::HISTORY_NAMESPACE,
            Self::MysqlDigests => MysqlDigestFrame::HISTORY_NAMESPACE,
        }
    }
}

/// A raw digest read can interrupt an earlier comparison even when it could not identify the server.
pub fn counter_history_barrier(source: &CollectionDescription) -> bool {
    CounterHistorySource::database_series(source).is_some() && !counter_history_source(source)
}

/// Digest heads share a database series across role or member changes so that the nearest incompatible
/// capture acts as a boundary. Other families retain their historical scope keys.
pub fn counter_history_series_key(source: &CollectionDescription, scope_id: &str) -> Result<String> {
    if let Some(family) = CounterHistorySource::database_series(source) {
        return capture_digest(&(family.namespace(), &source.target));
    }
    let family = CounterHistorySource::for_capture(source)
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
    capture_digest(&(family.namespace(), scope_id))
}

pub fn counter_history_source(source: &CollectionDescription) -> bool {
    CounterHistorySource::for_capture(source).is_some()
}

/// Number of adjacent original captures required to answer this source's counter question.
pub fn counter_history_depth(source: &CollectionDescription) -> u32 {
    CounterHistorySource::for_capture(source).map_or(0, CounterHistorySource::depth)
}

#[derive(Clone, Copy)]
pub enum CounterIncidentInterval<'a> {
    MysqlDigest(&'a MysqlDigestRegression),
    ReplicationMember(&'a ReplicationMemberInterval),
    Postgres(&'a PostgresErrorInterval),
    MysqlOperational(OperationalChange<'a>),
}

impl<'a> CounterIncidentInterval<'a> {
    pub fn evidence(self) -> CounterEvidence<'a> {
        match self {
            Self::ReplicationMember(i) => CounterEvidence::pair(&i.before.reference, &i.after.reference),
            Self::Postgres(i) => CounterEvidence::pair(&i.before.reference, &i.after.reference),
            Self::MysqlOperational(change) => change.evidence(),
            Self::MysqlDigest(i) => {
                CounterEvidence::regression(&i.start.reference, &i.middle.reference, &i.end.reference)
            }
        }
    }

    pub fn authenticates(
        self,
        earlier: &DiagnosticOriginalEvidence,
        later: &DiagnosticOriginalEvidence,
    ) -> Result<bool> {
        self.authenticates_with_baseline(None, earlier, later)
    }
    pub fn authenticates_with_baseline(
        self,
        baseline: Option<&DiagnosticOriginalEvidence>,
        earlier: &DiagnosticOriginalEvidence,
        later: &DiagnosticOriginalEvidence,
    ) -> Result<bool> {
        if baseline.is_some() != self.evidence().baseline().is_some() {
            return Ok(false);
        }
        match self {
            Self::MysqlDigest(regression) => {
                let (
                    Some(CounterIncidentFrame::MysqlDigests(start)),
                    Some(CounterIncidentFrame::MysqlDigests(middle)),
                    Some(CounterIncidentFrame::MysqlDigests(end)),
                ) = (
                    baseline.and_then(DiagnosticOriginalEvidence::counter_frame),
                    earlier.counter_frame(),
                    later.counter_frame(),
                )
                else {
                    return Ok(false);
                };
                Ok(end.authenticates(start, middle, regression))
            }
            Self::ReplicationMember(interval) => match later.replication_frame().zip(earlier.replication_frame()) {
                Some((after, before)) => after.authenticates_interval(before, interval),
                None => Ok(false),
            },
            _ => match later.counter_frame().zip(earlier.counter_frame()) {
                Some((after, before)) => Ok(after.authenticates(before, self)),
                None => Ok(false),
            },
        }
    }

    pub(in crate::telemetry) fn matches_frame(self, capture: &DiagnosticOriginalEvidence) -> bool {
        match self {
            Self::ReplicationMember(interval) => {
                capture.replication_frame().is_some_and(|frame| frame.contains_interval(interval))
            }
            _ => capture.counter_frame().is_some_and(|frame| frame.contains_after(self)),
        }
    }

    pub(super) fn matches_after(self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let qualified = |owner| CounterHistorySource::for_capture(source) == Some(owner);
        match self {
            Self::ReplicationMember(interval) => interval.matches_after(source, row),
            Self::Postgres(interval) => {
                qualified(CounterHistorySource::PostgresStatistics) && source.confirms_postgres_error(interval, row)
            }
            Self::MysqlOperational(change) => {
                qualified(CounterHistorySource::MysqlOperational) && source.confirms_operational_change(change, row)
            }
            Self::MysqlDigest(regression) => {
                qualified(CounterHistorySource::MysqlDigests) && source.confirms_digest(regression, row)
            }
        }
    }
}

/// Bound at the original capture. The diagnostic scope already owns the target, partition and
/// source. A pair needs only these coordinates and the two acquisition clocks to prove continuity.
#[derive(Clone, Debug)]
pub struct AdjacentCounters<T> {
    scope: Arc<DiagnosticScope>,
    bounds: ObservationBounds,
    readings: T,
}

impl<T> AdjacentCounters<T> {
    fn new(scope: &Arc<DiagnosticScope>, bounds: ObservationBounds, readings: T) -> Self {
        Self { scope: Arc::clone(scope), bounds, readings }
    }

    fn previous<'a>(&self, before: &'a Self) -> Option<&'a T> {
        (self.scope.source == before.scope.source
            && self.scope.target == before.scope.target
            && self.scope.partition == before.scope.partition
            && CounterHistory::continuous(before.bounds, self.bounds))
        .then_some(&before.readings)
    }
}

impl AdjacentCounters<PostgresErrorReadings> {
    pub fn changes_since(&self, before: &Self) -> Vec<PostgresErrorInterval> {
        self.previous(before).map_or_else(Vec::new, |prior| self.readings.changes_since(prior))
    }
}

#[derive(Clone, Debug)]
pub enum CounterIncidentFrame {
    Postgres(PostgresErrorFrame),
    MysqlOperational(AdjacentCounters<OperationalReadings>),
    MysqlDigests(Box<MysqlDigestFrame>),
}
impl CounterIncidentFrame {
    pub(super) fn from_verified(
        originals: &DiagnosticOriginals<'_, TelemetryRecord>,
        scope: &Arc<DiagnosticScope>,
    ) -> Result<Option<Self>> {
        let super::DiagnosticPopulation::Source { source: kind, .. } = scope.population else { return Ok(None) };
        let Some(family) = CounterHistorySource::for_kind(kind) else { return Ok(None) };
        let source = originals.source();
        let rows = originals.rows();
        let header = source
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let bounds = header
            .observation_bounds()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        match family {
            CounterHistorySource::MysqlDigests => Self::from_digest_capture(source, rows),
            CounterHistorySource::PostgresStatistics => {
                let Some(readings) = source.postgres_error_readings(header, rows)? else { return Ok(None) };
                Ok(Some(Self::Postgres(AdjacentCounters::new(scope, bounds, readings))))
            }
            CounterHistorySource::MysqlOperational => {
                Self::from_operational_capture(scope, bounds, header, rows).map(Some)
            }
        }
    }

    pub(super) fn changes_with_predecessors(&self, earlier: &[Self]) -> Vec<ProviderIncident> {
        match (self, earlier) {
            (Self::MysqlDigests(current), [Self::MysqlDigests(a), Self::MysqlDigests(b)]) => current
                .regressions(a, b)
                .into_iter()
                .map(|regression| {
                    ProviderIncident::Mysql(MysqlDiagnosticIncident::MysqlDigestRegression {
                        regression: Box::new(regression),
                    })
                })
                .collect(),
            (Self::Postgres(after), [Self::Postgres(before)]) => {
                after.changes_since(before).into_iter().map(ProviderIncident::from).collect()
            }
            (Self::MysqlOperational(after), [Self::MysqlOperational(before)]) => {
                let Some(prior) = after.previous(before) else { return Vec::new() };
                after.readings.changes_since(prior).into_iter().map(ProviderIncident::Mysql).collect()
            }
            _ => Vec::new(),
        }
    }

    fn authenticates(&self, before: &Self, interval: CounterIncidentInterval<'_>) -> bool {
        match (self, before, interval) {
            (Self::Postgres(after), Self::Postgres(before), CounterIncidentInterval::Postgres(i)) => {
                after.previous(before).is_some_and(|prior| after.readings.matches_endpoints(prior, i))
            }
            (
                Self::MysqlOperational(after),
                Self::MysqlOperational(before),
                CounterIncidentInterval::MysqlOperational(i),
            ) => after.previous(before).is_some_and(|prior| after.readings.matches_endpoints(prior, i)),
            _ => false,
        }
    }
    fn contains_after(&self, interval: CounterIncidentInterval<'_>) -> bool {
        match (self, interval) {
            (Self::Postgres(frame), CounterIncidentInterval::Postgres(i)) => frame.readings.contains_after(i),
            (Self::MysqlOperational(frame), CounterIncidentInterval::MysqlOperational(i)) => {
                frame.readings.contains_after(i)
            }
            (Self::MysqlDigests(frame), CounterIncidentInterval::MysqlDigest(i)) => frame.contains_after(i),
            _ => false,
        }
    }
}

impl From<PostgresErrorInterval> for ProviderIncident {
    fn from(interval: PostgresErrorInterval) -> Self {
        Self::Postgres(PostgresDiagnosticIncident::PostgresReplicationErrors { interval: Box::new(interval) })
    }
}
