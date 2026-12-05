//! Compare an operator's materialization objective with the database's own observation clock.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TimescaleMaterializationObjective {
    pub max_lag_minutes: u32,
    pub materialization_id: u32,
    pub server_started_at: String,
    pub extension: String,
}
impl TimescaleMaterializationObjective {
    pub fn is_valid(&self) -> bool {
        self.max_lag_minutes > 0
            && self.materialization_id > 0
            && canonical_time(&self.server_started_at).is_ok()
            && valid_digest(&self.extension)
    }
}

impl TimescaleContinuousAggregate {
    pub fn objective(&self) -> Option<&TimescaleMaterializationObjective> {
        self.materialization.as_ref()?.objective.as_ref()
    }
    /// The watermark is exclusive. Equality meets the configured coverage deadline.
    pub fn behind_objective(&self) -> Option<bool> {
        let objective = self.objective()?;
        let observed = DateTime::parse_from_rfc3339(&self.observed_at).ok()?;
        let started = DateTime::parse_from_rfc3339(&objective.server_started_at).ok()?;
        let frontier = DateTime::parse_from_rfc3339(&self.materialization.as_ref()?.boundary).ok()?;
        (self.materialized_only && objective.is_valid() && started <= observed)
            .then(|| observed - frontier > chrono::Duration::minutes(i64::from(objective.max_lag_minutes)))
    }
    pub fn freshness_description(&self) -> Option<String> {
        let late = self.behind_objective()?;
        Some(culprit_model::t!(
            "view.jobs.continuous_aggregates.freshness",
            late = late.to_string(),
            boundary = &self.materialization.as_ref()?.boundary,
            observed = &self.observed_at,
            minutes = culprit_model::format::digits(self.objective()?.max_lag_minutes.to_string())
        ))
    }
}
