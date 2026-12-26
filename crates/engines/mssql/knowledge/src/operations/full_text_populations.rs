//! Selected current populations, not a full-text history, freshness verdict or continuous index incarnation.
use crate::facts::{
    MssqlFact,
    selected::{SelectedRead, selected_read},
    snapshot::{OwnSource, SnapshotSample},
};
use culprit_model::{Result, StateSourceCoverage, plan::digest, time::ObservationBounds};
use culprit_protocol::{CollectionStop, NativeReadContext, captured_snapshot::CapturedSnapshotRead};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;
pub use report::{
    FullTextPopulationEntry, FullTextPopulationOrigin, FullTextPopulationRead, FullTextPopulationReport, unavailable,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.full_text_populations.title"));

pub const MSSQL_FULL_TEXT_POPULATIONS_SOURCE: &str = crate::read_sources::resources::FULL_TEXT_POPULATIONS.id;
pub struct FullTextPopulationFrame {
    pub origin: FullTextPopulationOrigin,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<MssqlFullTextPopulation>,
}

pub const MAX_FULL_TEXT_POPULATIONS: u32 = 64;

pub use culprit_mssql_portable::reports::full_text::{MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget};

pub trait FullTextSelection: Sized {
    fn is_valid(&self) -> bool;
    fn key(&self) -> Result<String>;
}

impl FullTextSelection for MssqlFullTextPopulationTarget {
    fn is_valid(&self) -> bool {
        self.table.is_valid()
            && [self.table.database_id, self.table.object_id, self.catalog_id, self.unique_index_id]
                .into_iter()
                .all(|id| (1..=i32::MAX as u32).contains(&id))
            && culprit_model::time::valid_local_time(&self.table_modified_without_offset)
    }
    fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        serde_json::to_vec(self).map(|bytes| digest(&bytes)).map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct MssqlFullTextPopulation {
    pub context: NativeReadContext,
    pub target: MssqlFullTextPopulationTarget,
    pub observed_at: String,
    /// Position in this original native snapshot, never a stable event/population identity.
    pub position: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    pub population_type: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub population_type_description: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub status: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub status_description: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub completion_type: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub completion_type_description: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub queued_population_type: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub queued_population_type_description: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub clustered_index_scan: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub range_count: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub completed_range_count: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub outstanding_batch_count: Option<u32>,
    /// Native datetime without an offset. This is not acquisition UTC or a proven elapsed duration.
    #[serde(deserialize_with = "Option::deserialize")]
    pub started_without_offset: Option<String>,
}
impl MssqlFullTextPopulation {
    fn validate_admission(
        &self,
        visitor: &mut culprit_model::engine_owners::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::engine_owners::OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        super::qualified_local_database(&self.context)
            && self.target.is_valid()
            && (1..=MAX_FULL_TEXT_POPULATIONS).contains(&self.position)
            && [self.range_count, self.completed_range_count, self.outstanding_batch_count]
                .into_iter()
                .flatten()
                .all(|value| value <= i32::MAX as u32)
            && [
                &self.population_type_description,
                &self.status_description,
                &self.completion_type_description,
                &self.queued_population_type_description,
            ]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|text| text.len() <= 512 && !text.chars().any(char::is_control)))
            && self.started_without_offset.as_deref().is_none_or(culprit_model::time::valid_local_time)
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        serde_json::to_vec(&(&self.target, self.position))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
    pub fn qualifies_capture(
        context: &NativeReadContext,
        target: &MssqlFullTextPopulationTarget,
        metadata: &MssqlFullTextPopulationMetadata,
    ) -> bool {
        target.is_valid()
            && metadata.is_valid()
            && super::qualified_local_database(context)
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&metadata.observed_at))
    }

    pub fn fits_original(
        &self,
        context: &NativeReadContext,
        target: &MssqlFullTextPopulationTarget,
        metadata: &MssqlFullTextPopulationMetadata,
    ) -> bool {
        self.is_valid()
            && &self.target == target
            && self.observed_at == metadata.observed_at
            && &self.context == context
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// Where and when a capture read the populations.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    original(source).map(FullTextPopulationRead::into_context)
}

fn original(source: &impl OwnSource) -> Result<FullTextPopulationRead<'_>> {
    let SelectedRead::FullTextPopulations(read) = selected_read(source)? else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    Ok(read)
}

pub fn point_fits_source(point: &MssqlFullTextPopulation, source: &impl OwnSource) -> bool {
    original(source).is_ok_and(|read| read.contains(point))
}

pub fn explain_capture<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<FullTextPopulationReport> {
    if !read.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let rows: Vec<_> = read.observations.iter().collect();
    explain_rows(&read.description, &rows, read.read_complete)
}

pub fn explain_rows<Source: OwnSource>(
    source: &Source,
    rows: &[&Source::Row],
    read_complete: bool,
) -> Result<FullTextPopulationReport> {
    let read = original(source)?;
    let points = rows.iter().map(|row| match row.native_fact() {
        Some(MssqlFact::MssqlFullTextPopulation(point)) if SnapshotSample::is_valid(*row) => {
            Ok((row.sample_identity().key, point.as_ref()))
        }
        _ => Err(culprit_model::locate_error!(invalid())),
    });
    read.explain(points, read_complete)
}

#[cfg(test)]
mod tests;
