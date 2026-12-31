//! Selected current populations, not a full-text history, freshness verdict or continuous index incarnation.
use crate::{
    authority::native_id,
    catalog::reads::full_text_populations::FullTextPopulations,
    facts::snapshot::{FactIn, OwnSource},
    reads::{Original, ReadRow, Shared, Target, Texts, is_of, lent, original},
};
use culprit_model::{MeasurementScope, Result, locate_error, plan::digest, time::ObservationBounds};
use culprit_protocol::{CollectionStop, NativeReadContext, own_rows::HostRow, saved_report::OwnRead};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;
pub use report::{FullTextPopulationEntry, FullTextPopulationOrigin, FullTextPopulationReport, unavailable};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.full_text_populations.title"));

pub const MSSQL_FULL_TEXT_POPULATIONS_SOURCE: &str = crate::read_sources::resources::FULL_TEXT_POPULATIONS.id;
pub const MAX_FULL_TEXT_POPULATIONS: u32 = 64;

pub use culprit_mssql_portable::reports::full_text::{MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget};

/// The full-text index of a table.
impl Target for MssqlFullTextPopulationTarget {
    fn can_be_asked(&self) -> bool {
        self.table.can_be_asked()
            && native_id(self.catalog_id)
            && native_id(self.unique_index_id)
            && culprit_model::time::valid_local_time(&self.table_modified_without_offset)
    }

    fn database_id(&self) -> u32 {
        self.table.database_id
    }

    fn key(&self) -> Result<String> {
        if !self.can_be_asked() {
            return Err(locate_error!(invalid()));
        }
        serde_json::to_vec(self).map(|bytes| digest(&bytes)).map_err(|_| locate_error!(invalid()))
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
        super::is_of_one_database(&self.context)
            && self.target.can_be_asked()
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
            return Err(locate_error!(invalid()));
        }
        serde_json::to_vec(&(&self.target, self.position))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }
}

impl ReadRow for MssqlFullTextPopulation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.key()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// Where and when a capture read the populations.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    if !is_of::<FullTextPopulations, _>(source) {
        return Err(locate_error!(invalid()));
    }
    original::<FullTextPopulations, _>(source).map(Original::into_context)
}

pub fn point_fits_source(point: &MssqlFullTextPopulation, source: &impl OwnSource) -> bool {
    original::<FullTextPopulations, _>(source).is_ok_and(|read| read.contains(point))
}

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<FullTextPopulationReport> {
    lent::<FullTextPopulations, Row, _>(read, report::explain)
}

#[cfg(test)]
mod tests;
