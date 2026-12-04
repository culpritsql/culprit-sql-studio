//! Editable native page history is a retained snapshot, never a current integrity assessment or event feed.
use super::*;
use crate::SourceState;
use crate::facts::mssql::read_contract;
use crate::telemetry::MssqlDataset;
use culprit_model::{Counter, UtcInstant};
use culprit_mssql::suspect_pages::{READ, SuspectPageRow, SuspectPages, SuspectPagesScope};
use culprit_protocol::{CapturedRead, CapturedReadFields, CollectionDescriptionFields, ObservationFrame, Sample};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlSuspectPageHistory {
    pub database: String,
    /// Local numeric selector, not a historical database incarnation or current replica identity.
    pub native_database_id: String,
    pub observed_at: String,
    pub database_writable: Option<bool>,
    /// Rows whose current native event_type is 1, 2 or 3; preserves the existing active-suspect population.
    pub count: String,
    /// All retained rows for the numeric database ID, including restored, repaired and deallocated statuses.
    pub retained_rows: String,
    /// MAX(last_update_date) over the 1/2/3 subset only; the native datetime has no established offset.
    pub last_reported_time_without_offset: Option<String>,
    pub reset: crate::ResetMarker,
}
impl MssqlSuspectPageHistory {
    pub fn active_count(&self) -> Option<u64> {
        native_count(&self.count)
    }
    pub fn retained_count(&self) -> Option<u64> {
        native_count(&self.retained_rows)
    }
    pub fn declared_point(&self) -> Result<SuspectPageRow> {
        let id = self.native_database_id.parse::<u32>().map_err(|_| invalid())?;
        if self.native_database_id != id.to_string() || self.reset != crate::ResetMarker::Unknown {
            return Err(invalid());
        }
        let row = SuspectPageRow {
            database: self.database.clone(),
            native_database_id: id,
            database_writable: self.database_writable,
            active_rows: Counter::parse(&self.count)?,
            retained_rows: Counter::parse(&self.retained_rows)?,
            last_reported_time_without_offset: self.last_reported_time_without_offset.clone(),
        };
        row.is_valid().then_some(row).ok_or_else(invalid)
    }
    pub fn is_valid(&self) -> bool {
        self.observed_at.len() <= 64
            && UtcInstant::parse(&self.observed_at).is_ok()
            && self
                .last_reported_time_without_offset
                .as_deref()
                .is_none_or(|at| at.len() <= 30 && crate::telemetry::catalog::mssql_datetime(at).is_some())
            && self.declared_point().is_ok()
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        serde_json::to_vec(&(&self.database, &self.native_database_id, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| crate::locate_error!(invalid()))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.is_valid()
            && context
                .target
                .database()
                .is_some_and(|db| db.engine == crate::engine_ids::MSSQL && db.database == self.database)
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && context.database_writable.zip(self.database_writable).is_none_or(|(left, right)| left == right)
    }
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        let Ok(context) = suspect_page_context(source) else { return false };
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                    native_database, ..
                })),
            ..
        } = &source.observation
        else {
            return false;
        };
        self.native_database_id == native_database.id
            && self.database_writable == Some(true)
            && source.observation.snapshot().is_some_and(|snapshot| snapshot.sources[0].records == 1)
            && self.matches_context(&context)
    }
}

/// The ordinary scan and authenticated captured adapter feed one pure interpretation.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SuspectPageHistoryRead {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub source: StateSourceCoverage,
    pub observation: Option<Box<MssqlSuspectPageHistory>>,
    pub read_complete: bool,
}
impl SuspectPageHistoryRead {
    pub fn is_valid(&self) -> bool {
        self.target.database().is_some_and(|db| db.engine == crate::engine_ids::MSSQL)
            && self.target.is_valid()
            && self.context.is_valid()
            && self.source.is_valid()
            && self.source.source == crate::source_id::SUSPECT_PAGES
            && self.source.records <= 1
            && self.source.state != SourceState::Empty
            && u32::from(self.observation.is_some()) <= self.source.records
            && (!self.read_complete || u32::from(self.observation.is_some()) == self.source.records)
            && self.context.native().is_none_or(|context| context.target == self.target)
            && self.observation.as_ref().is_none_or(|point| {
                matches!(self.source.state, SourceState::Collected | SourceState::Partial)
                    && point.is_valid()
                    && self.target.database().is_some_and(|db| db.database == point.database)
                    && self.context.native().is_none_or(|context| point.matches_context(context))
            })
    }
    pub fn declared_scan(&self) -> Result<CapturedRead<SuspectPages>> {
        self.declared(SuspectPagesScope::Scan {
            database_writable: self.context.native().and_then(|context| context.database_writable),
        })
    }

    /// Reinterpret a compatibility read with independently admitted scope, preserving its original row key and clock.
    pub fn declared(&self, scope: SuspectPagesScope) -> Result<CapturedRead<SuspectPages>> {
        if !self.is_valid() {
            return Err(invalid());
        }
        let source = READ.source_id();
        let (from, until) = self.context.bounds();
        let rows = self
            .observation
            .iter()
            .map(|point| {
                Ok(Sample {
                    source: source.clone(),
                    key: point.key()?,
                    observed_at: UtcInstant::parse(&point.observed_at)?,
                    row: point.declared_point()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let description = CollectionDescriptionFields {
            target: read_contract::target(&self.target)?,
            partition: self.context.native().map_or(culprit_protocol::SourcePartition::Target, |context| {
                read_contract::partition(&context.partition)
            }),
            source,
            continuity: culprit_model::time::SourceContinuity::Unverified,
            observation: ObservationFrame::Snapshot {
                observed_from: UtcInstant::parse(from)?,
                observed_until: UtcInstant::parse(until)?,
                records: self.source.records,
                sources: vec![read_contract::coverage(&self.source)],
            },
            scope,
        };
        (READ.admit)(&description)?;
        let read = CapturedReadFields { description, rows, read_complete: self.read_complete };
        read.validate()?;
        Ok(read)
    }

    pub fn from_source(
        source: &CollectionDescription,
        rows: &[&crate::Observation],
        read_complete: bool,
    ) -> Result<Self> {
        let header = source.observation.snapshot().ok_or_else(|| crate::locate_error!(invalid()))?;
        let context = suspect_page_context(source)?;
        if header.dataset != SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
            || !context.has_qualified_local_owner()
            || header.sources.len() != 1
            || header.sources[0].source != crate::source_id::SUSPECT_PAGES
        {
            return Err(crate::locate_error!(invalid()));
        }
        let observation = match rows {
            [] => None,
            [row] if row.is_valid() && row.source == crate::source_id::SUSPECT_PAGES => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::SuspectPageHistory(point),
                )) = &row.body
                else {
                    return Err(crate::locate_error!(invalid()));
                };
                if !point.fits_source(source) {
                    return Err(crate::locate_error!(invalid()));
                }
                Some(point.clone())
            }
            _ => return Err(crate::locate_error!(invalid())),
        };
        let read = Self {
            target: source.target.clone(),
            context: ObservationReadContext::Native { context: Box::new(context) },
            source: header.sources[0].clone(),
            observation,
            read_complete,
        };
        read.is_valid().then_some(read).ok_or_else(|| crate::locate_error!(invalid()))
    }
}
/// The current selected native ID and process are acquisition provenance, not the history row's incarnation.
pub fn suspect_pages_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
        && snapshot.records <= 1
        && matches!(snapshot.sources.as_slice(), [source] if source.source == crate::source_id::SUSPECT_PAGES && source.records == snapshot.records && source.state != SourceState::Empty)
}
pub fn suspect_page_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                native_database,
                database_writable,
            })),
    } = &source.observation
    else {
        return Err(crate::locate_error!(invalid()));
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(*database_writable),
    };
    if !suspect_pages_header_is_valid(snapshot)
        || !validate_database_performance_identity(native_database)
        || !context.has_qualified_local_owner()
        || context.target.engine() != crate::engine_ids::MSSQL
        || !*database_writable
        || !matches!(&context.partition,SourcePartition::InstanceLocal{member:Some(member),epoch:Some(epoch)} if member.kind==SharedResourceKind::Instance && native_database.key().ok().as_ref()==Some(epoch))
    {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(context)
}

fn native_count(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|number| *number <= i64::MAX as u64 && number.to_string() == value)
}
fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
