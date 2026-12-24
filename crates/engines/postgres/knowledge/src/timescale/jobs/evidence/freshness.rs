//! Compare an operator's materialization objective with the database's own observation clock.
use super::*;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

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
        let observed = culprit_model::parse_utc_instant(&self.observed_at).ok()?;
        let started = culprit_model::parse_utc_instant(&objective.server_started_at).ok()?;
        let frontier = culprit_model::parse_utc_instant(&self.materialization.as_ref()?.boundary).ok()?;
        (self.materialized_only && objective.is_valid() && started <= observed)
            .then(|| observed - frontier > chrono::Duration::minutes(i64::from(objective.max_lag_minutes)))
    }
    pub fn freshness_description(&self) -> Option<Message> {
        let late = self.behind_objective()?;
        Some(message!(
            "view.jobs.continuous_aggregates.freshness",
            late = MessageValue::keyword(if late { "true" } else { "other" }),
            boundary = MessageValue::Timestamp(self.materialization.as_ref()?.boundary.clone()),
            observed = MessageValue::Timestamp(self.observed_at.clone()),
            minutes = MessageValue::Digits(self.objective()?.max_lag_minutes.to_string())
        ))
    }
}
