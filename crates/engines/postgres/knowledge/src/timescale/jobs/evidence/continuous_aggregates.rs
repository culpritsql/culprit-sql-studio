//! Current aggregate configuration and independently measured materialization state.
use super::*;

pub const MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS: u32 = 64;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TimescaleRelationLabel {
    pub schema: String,
    pub name: String,
}
impl TimescaleRelationLabel {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }

    pub fn is_valid(&self) -> bool {
        label(&self.schema, MAX_TIMESCALE_JOB_LABEL_BYTES) && label(&self.name, MAX_TIMESCALE_JOB_LABEL_BYTES)
    }
}

/// Native exclusive materialization boundary on an untransformed timestamp-with-time-zone axis.
/// A finite pending range has inclusive endpoints below this boundary.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TimescaleMaterialization {
    /// Present only for a qualified view explicitly monitored by the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub objective: Option<TimescaleMaterializationObjective>,
    pub boundary: String,
    pub pending: Option<TimescaleInvalidation>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TimescaleInvalidation {
    pub from: String,
    pub through: String,
}
impl TimescaleMaterialization {
    pub fn from_native_micros(watermark: i64, invalidation: Option<(i64, i64)>) -> Result<Self> {
        let time = |micros| {
            DateTime::from_timestamp_micros(micros)
                .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
                .ok_or_else(|| culprit_model::locate_error!(invalid()))
        };
        let pending = match invalidation {
            Some((from, through)) if from > through => return Err(culprit_model::locate_error!(invalid())),
            Some((from, through)) if through < watermark => {
                Some(TimescaleInvalidation { from: time(from)?, through: time(through)? })
            }
            // An open-ended range can cover future buckets that have never been materialized.
            _ => None,
        };
        Ok(Self { boundary: time(watermark)?, pending, objective: None })
    }
    fn is_valid(&self) -> bool {
        let Ok(boundary) = culprit_model::parse_utc_instant(&self.boundary) else { return false };
        self.objective.as_ref().is_none_or(TimescaleMaterializationObjective::is_valid)
            && self.pending.as_ref().is_none_or(|range| {
                culprit_model::parse_utc_instant(&range.from)
                    .ok()
                    .zip(culprit_model::parse_utc_instant(&range.through).ok())
                    .is_some_and(|(from, through)| from <= through && through < boundary)
            })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ID)]
pub struct TimescaleContinuousAggregate {
    pub position: u32,
    pub observed_at: String,
    /// Qualified relation names are labels at this point, not globally unique object incarnations.
    pub view: TimescaleRelationLabel,
    pub source_hypertable: TimescaleRelationLabel,
    pub materialization_hypertable: TimescaleRelationLabel,
    pub owner: String,
    pub materialized_only: bool,
    pub compression_enabled: bool,
    pub granular_refresh_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub materialization: Option<TimescaleMaterialization>,
}
impl ReadRow for TimescaleContinuousAggregate {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl TimescaleContinuousAggregate {
    /// The list of the jobs names the view itself, and in older versions the table that holds its rows.
    /// https://github.com/timescale/timescaledb/blob/main/sql/views.sql
    pub fn is_refreshed_by(&self, job: &TimescaleJobState) -> bool {
        let is_about = |relation: &TimescaleRelationLabel| {
            job.hypertable.as_ref().is_some_and(|on| on.schema == relation.schema && on.name == relation.name)
        };
        job.procedure.is_refresh() && (is_about(&self.view) || is_about(&self.materialization_hypertable))
    }

    pub fn is_valid(&self) -> bool {
        self.position > 0
            && self.position <= MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS
            && canonical_time(&self.observed_at).is_ok()
            && self.materialization.as_ref().is_none_or(TimescaleMaterialization::is_valid)
            && (self.objective().is_none() || self.behind_objective().is_some())
            && self.view.is_valid()
            && self.source_hypertable.is_valid()
            && self.materialization_hypertable.is_valid()
            && label(&self.owner, MAX_TIMESCALE_JOB_LABEL_BYTES)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if let Some(objective) = self.objective() {
            return serde_json::to_vec(&(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, &self.view, objective))
                .map(|bytes| digest(&bytes))
                .map_err(|_| culprit_model::locate_error!(invalid()));
        }
        serde_json::to_vec(&(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, self.position, &self.view))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

impl super::super::ContinuousAggregateRow {
    pub fn into_point(self, position: u32) -> Result<TimescaleContinuousAggregate> {
        let point = TimescaleContinuousAggregate {
            position,
            materialization: self
                .materialization
                .map(|state| TimescaleMaterialization::from_native_micros(state.watermark, state.modified_range))
                .transpose()?,
            observed_at: self.observed_at,
            view: self.view,
            source_hypertable: self.source_hypertable,
            materialization_hypertable: self.materialization_hypertable,
            owner: self.owner,
            materialized_only: self.materialized_only,
            compression_enabled: self.compression_enabled,
            granular_refresh_enabled: self.granular_refresh_enabled,
        };
        point.is_valid().then_some(point).ok_or_else(invalid)
    }
}
