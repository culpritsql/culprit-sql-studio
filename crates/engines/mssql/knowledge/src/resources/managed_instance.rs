//! Native MI intervals belong to the service history, independently of the reader's current process.
use crate::{
    catalog::MssqlCatalogAvailability,
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnSource},
    },
    row::{NativeRow, invalid_data, optional_integer, optional_text, text},
};
use culprit_model::{
    Result, SharedResourceKind, SourceState, StateSourceCoverage, locate_error,
    resources::{DataIoAccounting, ResourceMeasurement},
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, NativeReadContext, SampleHistoryHeader, SourcePartition,
    own_intervals::{IntervalsOf, OwnInterval},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod layout;
pub mod report;
pub mod sql;

pub const MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS: u32 = 512;
pub const MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS: u32 = 15_000;
pub const MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS: i64 = 2 * 60 * 60;

pub use culprit_mssql_portable::reports::managed_instance::MssqlManagedInstanceResourceLayout;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_mssql_portable::ID)]
#[serde(deny_unknown_fields)]
#[engine_owners(validate = Self::validate_admission)]
pub struct MssqlManagedInstanceResourceSample {
    pub started_at: String,
    pub ended_at: String,
    pub avg_cpu_percent: Option<String>,
    pub virtual_core_count: Option<String>,
    pub reserved_storage_mb: Option<String>,
    pub storage_space_used_mb: Option<String>,
    /// These three native values are totals within started_at..ended_at, never running counters.
    pub io_request: Option<String>,
    pub io_bytes_read: Option<String>,
    pub io_bytes_written: Option<String>,
    pub resource_type: Option<String>,
    pub resource_name: Option<String>,
    pub sku: Option<String>,
    pub hardware_generation: Option<String>,
}
impl MssqlManagedInstanceResourceSample {
    pub fn is_valid(&self) -> bool {
        // Native start/end are retained independently. The view documents nominal 15-second reporting;
        // comparing the two different native datetime precisions must not invent an exact-duration proof.
        ObservationBounds::new(&self.started_at, &self.ended_at).is_some_and(|bounds| bounds.has_positive_duration())
            && [&self.started_at, &self.ended_at]
                .into_iter()
                .all(|at| canonical_time(at).is_ok_and(|canonical| canonical == *at))
            && self
                .virtual_core_count
                .as_deref()
                .is_none_or(|value| value.parse::<i32>().is_ok_and(|number| number >= 0 && number.to_string() == value))
            && self.avg_cpu_percent.as_deref().is_none_or(|value| decimal(value, 5, 2))
            && self.storage_space_used_mb.as_deref().is_none_or(|value| decimal(value, 18, 2))
            && [
                &self.virtual_core_count,
                &self.reserved_storage_mb,
                &self.io_request,
                &self.io_bytes_read,
                &self.io_bytes_written,
            ]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(integer))
            && [&self.resource_type, &self.resource_name, &self.sku, &self.hardware_generation]
                .into_iter()
                .all(|value| value.as_ref().is_none_or(|value| value.encode_utf16().count() <= 128))
    }
    fn validate_admission(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn cpu_metric(&self) -> culprit_model::resources::ResourceMetricSample {
        use culprit_model::resources::{ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit};
        ResourceMetricSample {
            key: "cpu".into(),
            unit: ResourceUnit::Percent,
            scope: culprit_model::MeasurementScope::Server,
            statistic: ResourceStatistic::Mean,
            period_ms: Some(MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS),
            limit_basis: ResourceLimitBasis::InstanceLimit,
            value: self.avg_cpu_percent.as_deref().and_then(|value| value.parse::<f64>().ok()),
        }
    }

    pub fn fits_layout(&self, layout: &MssqlManagedInstanceResourceLayout) -> bool {
        use MssqlCatalogAvailability::Available;
        layout.interval == Available
            && [
                (&self.avg_cpu_percent, layout.cpu),
                (&self.virtual_core_count, layout.virtual_core_count),
                (&self.reserved_storage_mb, layout.reserved_storage_mb),
                (&self.storage_space_used_mb, layout.storage_space_used_mb),
                (&self.io_request, layout.io_request),
                (&self.io_bytes_read, layout.io_bytes_read),
                (&self.io_bytes_written, layout.io_bytes_written),
                (&self.resource_type, layout.resource_type),
                (&self.resource_name, layout.resource_name),
                (&self.sku, layout.sku),
                (&self.hardware_generation, layout.hardware_generation),
            ]
            .into_iter()
            .all(|(value, status)| status == Available || value.is_none())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_mssql_portable::ID)]
#[serde(deny_unknown_fields)]
#[engine_owners(validate = Self::validate_admission)]
pub struct MssqlManagedInstanceResourceHistory {
    pub from: String,
    pub until: String,
    pub native_engine_edition: i64,
    /// Original reader UTC, not the latest historical interval or proof that publication has caught up.
    pub observed_at: String,
    /// A current reader witness only; no historical sample inherits its member, role or process epoch.
    pub current_reader: Option<Box<NativeReadContext>>,
    pub coverage: StateSourceCoverage,
    /// Original native prefix, including the single lookahead when the selected row cap was reached.
    pub native_rows: u32,
    pub layout: MssqlManagedInstanceResourceLayout,
}
impl MssqlManagedInstanceResourceHistory {
    /// The header that a capture of this history records.
    pub fn header(&self) -> SampleHistoryHeader {
        SampleHistoryHeader::BoundedSource {
            from: self.from.clone(),
            until: self.until.clone(),
            observed_at: self.observed_at.clone(),
            coverage: Box::new(self.coverage.clone()),
        }
    }
}

/// Service history and its independently observed current reader, before the host attaches the archive envelope.
pub struct ManagedInstanceHistoryFrame {
    pub owner: culprit_model::SharedResourceIdentity,
    pub history: MssqlManagedInstanceResourceHistory,
    pub samples: Vec<MssqlManagedInstanceResourceSample>,
}

/// Borrow a single original population in native interval order. Collection
/// completion and body availability are independent parts of its evidence.
pub struct ResourceIntervals<'a> {
    history: &'a MssqlManagedInstanceResourceHistory,
    observations: Vec<&'a MssqlManagedInstanceResourceSample>,
    read_complete: bool,
}

impl MssqlManagedInstanceResourceHistory {
    pub fn is_valid(&self) -> bool {
        let Some(window) = ObservationBounds::new(&self.from, &self.until) else { return false };
        let known = self.current_reader.as_ref().is_some_and(|context| {
            context.has_qualified_local_owner()
                && context.database_writable.is_none()
                && matches!((&context.target, &context.partition),
                    (CollectionTarget::Shared(owner), SourcePartition::InstanceLocal {member:Some(member),epoch:Some(_)} )
                    if owner == member && owns_target(&context.target))
                && same_time(&context.observed_from, &self.observed_at)
                && same_time(&context.observed_until, &self.observed_at)
        });
        self.native_engine_edition > 0
            && self.current_reader.as_ref().is_none_or(|_| known)
            && window.has_positive_duration()
            && window.duration_at_most(std::time::Duration::from_secs(
                MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS as u64,
            ))
            && ObservationBounds::new(&self.until, &self.observed_at).is_some()
            && self.coverage.is_valid()
            && self.coverage.source == crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id
            && self.coverage.records <= MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS
            && self.native_rows <= MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS + 1
            && (self.coverage.records == 0
                || known
                    && supported_edition(self.native_engine_edition)
                    && self.layout.interval == MssqlCatalogAvailability::Available)
            && (known || matches!(self.coverage.state, SourceState::Unavailable | SourceState::NotApplicable))
            && self.coverage.state != SourceState::Empty
            && if self.coverage.stopped == Some(CollectionStop::RowLimit) {
                self.coverage.state == SourceState::Partial
                    && !self.coverage.complete_scope
                    && self.native_rows == self.coverage.records + 1
            } else {
                self.native_rows == self.coverage.records
            }
    }

    fn validate_admission(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn intervals<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a MssqlManagedInstanceResourceSample>,
        read_complete: bool,
    ) -> Result<ResourceIntervals<'a>> {
        if !self.is_valid() {
            return Err(invalid_data());
        }
        let mut remaining = self.coverage.records;
        let mut observations = Vec::new();
        let mut previous = None;
        for row in rows {
            remaining = remaining.checked_sub(1).ok_or_else(invalid_data)?;
            if !self.accepts_interval(row) || previous.is_some_and(|at: &str| at >= row.ended_at.as_str()) {
                return Err(invalid_data());
            }
            previous = Some(row.ended_at.as_str());
            observations.push(row);
        }
        if read_complete && remaining != 0 {
            return Err(invalid_data());
        }
        Ok(ResourceIntervals { history: self, observations, read_complete })
    }

    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid()
            && owns_target(target)
            && self.current_reader.as_ref().is_none_or(|context| &context.target == target)
    }

    pub fn accepts(&self, sample: &MssqlManagedInstanceResourceSample) -> bool {
        self.is_valid() && self.accepts_interval(sample)
    }

    fn accepts_interval(&self, sample: &MssqlManagedInstanceResourceSample) -> bool {
        self.current_reader.is_some()
            && matches!(self.coverage.state, SourceState::Collected | SourceState::Partial)
            && sample.is_valid()
            && sample.fits_layout(&self.layout)
            && ObservationBounds::new(&self.from, &sample.ended_at).is_some()
            && ObservationBounds::new(&sample.ended_at, &self.until)
                .is_some_and(|bounds| bounds.has_positive_duration())
    }
}

pub const fn supported_edition(edition: i64) -> bool {
    edition == crate::platform::ENGINE_EDITION_MANAGED_INSTANCE
}

pub fn row_limit(budget: &CollectionBudget) -> u32 {
    budget
        .max_snapshot_rows
        .min(MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS)
        .min(budget.page_rows.saturating_mul(budget.max_pages))
}

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(12),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS),
        page_rows: requested.page_rows.min(64),
        page_bytes: requested.page_bytes.min(128 * 1024),
        total_bytes: requested.total_bytes.min(2 * 1024 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub fn owns_target(target: &CollectionTarget) -> bool {
    matches!(target, CollectionTarget::Shared(owner)
        if owner.engine == culprit_mssql_portable::ID && owner.kind == SharedResourceKind::Instance)
}

fn same_time(first: &str, second: &str) -> bool {
    ObservationBounds::new(first, second).is_some_and(|bounds| !bounds.has_positive_duration())
}

fn integer(value: &str) -> bool {
    value.parse::<i64>().is_ok_and(|number| number >= 0 && number.to_string() == value)
}
fn decimal(value: &str, precision: usize, scale: usize) -> bool {
    let Some((whole, fraction)) = value.split_once('.') else { return false };
    !whole.is_empty()
        && (whole.len() == 1 || !whole.starts_with('0'))
        && whole.len() <= precision - scale
        && fraction.len() == scale
        && whole.bytes().chain(fraction.bytes()).all(|byte| byte.is_ascii_digit())
}

/// Decode the selected native cells without passing any totals through a floating-point value.
fn decode_sample(row: &NativeRow) -> Result<MssqlManagedInstanceResourceSample> {
    let sample = MssqlManagedInstanceResourceSample {
        started_at: canonical_time(&text(row, "start_time")?)?,
        ended_at: canonical_time(&text(row, "end_time")?)?,
        avg_cpu_percent: optional_text(row, "avg_cpu_percent")?,
        virtual_core_count: optional_text(row, "virtual_core_count")?,
        reserved_storage_mb: optional_text(row, "reserved_storage_mb")?,
        storage_space_used_mb: optional_text(row, "storage_space_used_mb")?,
        io_request: optional_text(row, "io_request")?,
        io_bytes_read: optional_text(row, "io_bytes_read")?,
        io_bytes_written: optional_text(row, "io_bytes_written")?,
        resource_type: optional_text(row, "resource_type")?,
        resource_name: optional_text(row, "resource_name")?,
        sku: optional_text(row, "sku")?,
        hardware_generation: optional_text(row, "hardware_generation")?,
    };
    sample.is_valid().then_some(sample).ok_or_else(invalid_data)
}

/// The reader's OUTER APPLY returns one observer-only row when the selected source supplied no sample.
pub fn decode_frame_sample(row: &NativeRow) -> Result<Option<MssqlManagedInstanceResourceSample>> {
    match optional_integer(row, "present")? {
        Some(1) => decode_sample(row).map(Some),
        None => {
            for field in layout::Field::ALL {
                if optional_text(row, field.name())?.is_some() {
                    return Err(invalid_data());
                }
            }
            Ok(None)
        }
        Some(_) => Err(invalid_data()),
    }
}

impl OwnInterval for MssqlManagedInstanceResourceSample {
    fn at(&self) -> &str {
        &self.ended_at
    }

    /// The historical interval cannot supply current replica identity, role or database-level I/O accounting.
    fn measurement<Role>(&self) -> ResourceMeasurement<Role> {
        ResourceMeasurement {
            data_io_accounting: DataIoAccounting::Unknown,
            at: self.ended_at.clone(),
            replica_id: None,
            replica_role: None,
            metrics: vec![self.cpu_metric()],
        }
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl<Source: OwnSource> IntervalsOf<Source> for MssqlManagedInstanceResourceSample {
    fn belongs_to(&self, source: &Source) -> Result<()> {
        let accepted = recorded_history(source)?.accepts(self);
        accepted.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn check_all<'a>(source: &'a Source, rows: impl IntoIterator<Item = &'a Self>, complete: bool) -> Result<()> {
        recorded_history(source)?.intervals(rows, complete).map(drop)
    }
}

/// The history that a capture recorded, with the time that it covers.
pub fn recorded_history<Source: OwnSource>(source: &Source) -> Result<&MssqlManagedInstanceResourceHistory> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    // A snapshot is another kind of read, even if it names a history.
    let (Some(MssqlFact::MssqlManagedInstanceResourcesScope(history)), None) = (scope, source.operational_header())
    else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    if source.partition_is_consistent() { Ok(history) } else { Err(locate_error!(CollectionStop::InvalidPage.error())) }
}

#[cfg(test)]
mod tests;
