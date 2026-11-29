//! Adjacent scheduled captures support exact native counter intervals. Each provider owns its counter semantics.
use super::*;
mod history;
mod innodb;
pub use history::counter_history_predecessor;
pub use innodb::{INNODB_METRICS_SOURCE, InnodbWait, InnodbWaitFrame, InnodbWaitInterval, InnodbWaitReading};

pub fn counter_history_source(source: &CollectionDescription) -> bool {
    matches!(
        diagnostic_original_source_kind(source),
        Some(DiagnosticSourceKind::Provider(
            ProviderIncidentSource::PostgresDatabase | ProviderIncidentSource::MysqlOperational
        ))
    )
}

#[derive(Clone, Copy)]
pub enum CounterIncidentInterval<'a> {
    Postgres(&'a PostgresErrorInterval),
    Innodb(&'a InnodbWaitInterval),
}
impl<'a> CounterIncidentInterval<'a> {
    pub fn before(self) -> &'a DiagnosticEvidenceRef {
        match self {
            Self::Postgres(i) => &i.before.reference,
            Self::Innodb(i) => &i.before.reference,
        }
    }
    pub fn after(self) -> &'a DiagnosticEvidenceRef {
        match self {
            Self::Postgres(i) => &i.after.reference,
            Self::Innodb(i) => &i.after.reference,
        }
    }
    pub(super) fn matches_after(self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        match self {
            Self::Postgres(i) => i.matches_after(source, row),
            Self::Innodb(i) => i.matches_after(source, row),
        }
    }
}

#[derive(Clone, Debug)]
pub enum CounterIncidentFrame {
    Postgres(PostgresErrorFrame),
    Innodb(InnodbWaitFrame),
}
impl CounterIncidentFrame {
    pub(super) fn from_verified(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        match diagnostic_original_source_kind(source) {
            Some(DiagnosticSourceKind::Provider(ProviderIncidentSource::PostgresDatabase)) => {
                Ok(PostgresErrorFrame::from_verified(source, rows)?.map(Self::Postgres))
            }
            Some(DiagnosticSourceKind::Provider(ProviderIncidentSource::MysqlOperational)) => {
                Ok(Some(Self::Innodb(InnodbWaitFrame::from_verified(source, rows)?)))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn changes_since(&self, before: &Self) -> Result<Vec<ProviderIncident>> {
        match (self, before) {
            (Self::Postgres(after), Self::Postgres(before)) => {
                Ok(after.changes_since(before)?.into_iter().map(ProviderIncident::from).collect())
            }
            (Self::Innodb(after), Self::Innodb(before)) => Ok(after
                .changes_since(before)?
                .into_iter()
                .map(|i| ProviderIncident::InnodbWaits { interval: Box::new(i) })
                .collect()),
            _ => Ok(Vec::new()),
        }
    }

    pub fn authenticates(&self, before: &Self, interval: CounterIncidentInterval<'_>) -> Result<bool> {
        match (self, before, interval) {
            (Self::Postgres(after), Self::Postgres(before), CounterIncidentInterval::Postgres(i)) => {
                after.authenticates(before, i)
            }
            (Self::Innodb(after), Self::Innodb(before), CounterIncidentInterval::Innodb(i)) => {
                after.authenticates(before, i)
            }
            _ => Ok(false),
        }
    }
    pub(super) fn contains_after(&self, interval: CounterIncidentInterval<'_>) -> bool {
        match (self, interval) {
            (Self::Postgres(frame), CounterIncidentInterval::Postgres(i)) => frame.contains_after(i),
            (Self::Innodb(frame), CounterIncidentInterval::Innodb(i)) => frame.contains_after(i),
            _ => false,
        }
    }
}

/// A pair of positive, non-overlapping native readings must refer to distinct captures of the same counter.
pub(super) struct CounterEndpoint<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub at: &'a str,
    pub value: &'a str,
}

impl CounterEndpoint<'_> {
    pub(super) fn increase_from(&self, earlier: &Self, source_name: &str) -> Option<u64> {
        let bounds = ObservationBounds::new(earlier.at, self.at)?;
        if !bounds.has_positive_duration()
            || !bounds.duration_at_most(std::time::Duration::from_secs(60 * MAX_REPLICATION_COMPARISON_MINUTES as u64))
            || earlier.reference.source_scope_id != self.reference.source_scope_id
            || earlier.reference.capture == self.reference.capture
            || earlier.reference.native_key != self.reference.native_key
            || !matches!(&self.reference.native_key, NativeRecordIdentity::Operational {source,..} if source == source_name)
            || [earlier, self].iter().any(|p| !p.reference.is_valid() || !exact_counter(p.value))
        {
            return None;
        }
        self.value.parse::<u64>().ok()?.checked_sub(earlier.value.parse().ok()?).filter(|delta| *delta > 0)
    }
}

impl From<PostgresErrorInterval> for ProviderIncident {
    fn from(interval: PostgresErrorInterval) -> Self {
        Self::PostgresReplicationErrors { interval: Box::new(interval) }
    }
}
