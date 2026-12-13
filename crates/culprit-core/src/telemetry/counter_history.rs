//! Adjacent scheduled captures support exact native counter intervals. Each provider owns its counter semantics.
use super::{
    CollectionDescription, DiagnosticOriginalEvidence, DiagnosticOriginalRow, DiagnosticSourceKind, PostgresErrorFrame,
    ProviderIncident, ProviderIncidentSource, Result, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    TelemetryRecord, diagnostic_original_source_kind,
};
use crate::telemetry::replication_trends::ReplicationMemberReceipt;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_mysql_knowledge::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_mysql_knowledge::incidents::MysqlIncidentFamily;
use culprit_mysql_knowledge::member_history::ReplicationMemberInterval;
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::replication_errors::PostgresErrorInterval;
use culprit_protocol::DiagnosticEvidenceRef;
mod history;
mod mysql;
use culprit_mysql_knowledge::admission_history::MysqlConnectionRefusalInterval;
use culprit_mysql_knowledge::digest_history::MysqlDigestFrame;
use culprit_mysql_knowledge::digest_history::MysqlDigestRegression;
use culprit_mysql_knowledge::innodb_purge::InnodbPurgeBacklog;
use culprit_mysql_knowledge::innodb_waits::InnodbWaitInterval;
pub use history::{counter_history_predecessor, counter_history_predecessors};
pub use mysql::MysqlOperationalFrame;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CounterHistorySource {
    PostgresStatistics,
    MysqlOperational,
    MysqlDigests,
}
impl CounterHistorySource {
    fn for_capture(source: &CollectionDescription) -> Option<Self> {
        match diagnostic_original_source_kind(source)? {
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

    fn same_series(self, current: &CollectionDescription, candidate: &CollectionDescription) -> bool {
        match self {
            Self::MysqlDigests => Self::database_series(candidate) == Some(self),
            _ => current.partition == candidate.partition && counter_history_source(candidate),
        }
    }

    fn namespace(self) -> &'static str {
        match self {
            Self::PostgresStatistics => "postgres-error-history-v1",
            Self::MysqlOperational => "native-counter-history-v1",
            Self::MysqlDigests => "mysql-digest-cost-history-v1",
        }
    }

    fn frame(
        self,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<CounterIncidentFrame>> {
        match self {
            Self::MysqlDigests => CounterIncidentFrame::from_digest_capture(source, rows),
            Self::PostgresStatistics => {
                Ok(PostgresErrorFrame::from_verified(source, rows)?.map(CounterIncidentFrame::Postgres))
            }
            Self::MysqlOperational => {
                Ok(Some(CounterIncidentFrame::Innodb(MysqlOperationalFrame::read(source, rows)?)))
            }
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
    let key = if let Some(family) = CounterHistorySource::database_series(source) {
        serde_json::to_vec(&(family.namespace(), &source.target))
    } else {
        let family = counter_history_namespace(source)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        serde_json::to_vec(&(family, scope_id))
    };
    key.map(|bytes| digest(&bytes)).map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}

pub fn counter_history_source(source: &CollectionDescription) -> bool {
    CounterHistorySource::for_capture(source).is_some()
}

/// Number of adjacent original captures required to answer this source's counter question.
pub fn counter_history_depth(source: &CollectionDescription) -> u32 {
    match CounterHistorySource::for_capture(source) {
        Some(CounterHistorySource::MysqlDigests) => 2,
        Some(_) => 1,
        None => 0,
    }
}

/// Stable namespace for persisted counter history, including heads from earlier collector versions.
pub fn counter_history_namespace(source: &CollectionDescription) -> Option<&'static str> {
    CounterHistorySource::for_capture(source).map(CounterHistorySource::namespace)
}

#[derive(Clone, Copy)]
pub enum CounterIncidentInterval<'a> {
    MysqlDigest(&'a MysqlDigestRegression),
    ReplicationMember(&'a ReplicationMemberInterval),
    Postgres(&'a PostgresErrorInterval),
    Innodb(&'a InnodbWaitInterval),
    ConnectionRefusals(&'a MysqlConnectionRefusalInterval),
    PurgeBacklog(&'a InnodbPurgeBacklog),
}
impl<'a> CounterIncidentInterval<'a> {
    pub fn baseline(self) -> Option<&'a DiagnosticEvidenceRef> {
        match self {
            Self::MysqlDigest(regression) => Some(&regression.start.reference),
            _ => None,
        }
    }
    pub fn before(self) -> &'a DiagnosticEvidenceRef {
        match self {
            Self::ReplicationMember(i) => &i.before.reference,
            Self::Postgres(i) => &i.before.reference,
            Self::Innodb(i) => &i.before.reference,
            Self::ConnectionRefusals(i) => &i.before.reference,
            Self::PurgeBacklog(i) => &i.before.reference,
            Self::MysqlDigest(i) => &i.middle.reference,
        }
    }
    pub fn after(self) -> &'a DiagnosticEvidenceRef {
        match self {
            Self::ReplicationMember(i) => &i.after.reference,
            Self::Postgres(i) => &i.after.reference,
            Self::Innodb(i) => &i.after.reference,
            Self::ConnectionRefusals(i) => &i.after.reference,
            Self::PurgeBacklog(i) => &i.after.reference,
            Self::MysqlDigest(i) => &i.end.reference,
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
                Some((after, before)) => after.authenticates(before, self),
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

    pub(super) fn prerequisite_evidence(self) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> {
        let reset_clock = match self {
            Self::ConnectionRefusals(i) => Some(&i.seconds_since_flush.reference),
            _ => None,
        };
        std::iter::once(self.before()).chain(self.baseline()).chain(reset_clock)
    }

    pub(super) fn matches_after(self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        match self {
            Self::ReplicationMember(i) => i.matches_after(source, row),
            Self::Postgres(i) => PostgresErrorFrame::matches_after(i, source, row),
            Self::Innodb(_) | Self::ConnectionRefusals(_) | Self::PurgeBacklog(_) => {
                MysqlOperationalFrame::matches_after(self, source, row)
            }
            Self::MysqlDigest(i) => source
                .observation
                .snapshot_acquisition_context()
                .zip(DiagnosticOriginalRow { reference: &i.end.reference, record: row }.recorded_digest(source))
                .is_some_and(|(context, original)| i.confirms_after(context, &original)),
        }
    }
}

#[derive(Clone, Debug)]
pub enum CounterIncidentFrame {
    Postgres(PostgresErrorFrame),
    Innodb(MysqlOperationalFrame),
    MysqlDigests(MysqlDigestFrame),
}
impl CounterIncidentFrame {
    pub(super) fn from_verified(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        match CounterHistorySource::for_capture(source) {
            Some(family) => family.frame(source, rows),
            None => Ok(None),
        }
    }

    pub(super) fn changes_with_predecessors(&self, earlier: &[Self]) -> Result<Vec<ProviderIncident>> {
        match (self, earlier) {
            (Self::MysqlDigests(current), [Self::MysqlDigests(a), Self::MysqlDigests(b)]) => Ok(current
                .regressions(a, b)
                .into_iter()
                .map(|regression| {
                    ProviderIncident::Mysql(MysqlDiagnosticIncident::MysqlDigestRegression {
                        regression: Box::new(regression),
                    })
                })
                .collect()),
            (_, [before]) => self.changes_since(before),
            _ => Ok(Vec::new()),
        }
    }
    pub(super) fn changes_since(&self, before: &Self) -> Result<Vec<ProviderIncident>> {
        match (self, before) {
            (Self::Postgres(after), Self::Postgres(before)) => {
                Ok(after.changes_since(before)?.into_iter().map(ProviderIncident::from).collect())
            }
            (Self::Innodb(after), Self::Innodb(before)) => after.changes_since(before),
            _ => Ok(Vec::new()),
        }
    }

    pub fn authenticates(&self, before: &Self, interval: CounterIncidentInterval<'_>) -> Result<bool> {
        match (self, before, interval) {
            (Self::Postgres(after), Self::Postgres(before), CounterIncidentInterval::Postgres(i)) => {
                after.authenticates(before, i)
            }
            (Self::Innodb(after), Self::Innodb(before), interval) => after.authenticates(before, interval),
            _ => Ok(false),
        }
    }
    pub(super) fn contains_after(&self, interval: CounterIncidentInterval<'_>) -> bool {
        match (self, interval) {
            (Self::Postgres(frame), CounterIncidentInterval::Postgres(i)) => frame.contains_after(i),
            (Self::Innodb(frame), interval) => frame.contains_after(interval),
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
