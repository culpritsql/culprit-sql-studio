//! The troubles that PostgreSQL's server log shows.

use crate::facts::PostgresFact;
use culprit_check_kit::{
    incident_limit::RecordedTrouble,
    own_conditions::{ConditionTitle, KnownCondition, OwnCondition, OwnConditions, RecordedMeaning},
    own_incidents::IncidentRead,
};
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::own_rows::{OwnRows, RowView};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, convert::Infallible};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresOriginalCondition {
    /// A failure that is a trouble even once. One that has to repeat is grouped by its error and its statement.
    #[serde(rename = "postgres-failure")]
    Failure,
}

impl KnownCondition for PostgresOriginalCondition {
    fn is_valid(&self) -> bool {
        true
    }

    fn declared(&self) -> RecordedTrouble {
        RecordedTrouble::LOGGED_FAILURE
    }

    fn title(&self) -> ConditionTitle {
        ConditionTitle::Failure
    }

    fn group_namespace(&self) -> Option<&'static str> {
        None
    }

    fn has_current_lifecycle(&self) -> bool {
        false
    }

    fn fits_measurement(&self, _: MeasurementScope) -> bool {
        true
    }
}

impl OwnCondition for PostgresOriginalCondition {
    type Family = Infallible;

    fn family(&self) -> Option<Infallible> {
        None
    }
}

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row> OwnConditions<Source, Row>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Self: OwnRows<Source, Row>,
{
    type Condition = PostgresOriginalCondition;

    fn reserves(_: &str) -> bool {
        false
    }

    fn family(_: &IncidentRead<'_, Self, Source>) -> Option<Infallible> {
        None
    }

    fn condition(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &RowView<'_, Self, Row>,
    ) -> Option<PostgresOriginalCondition> {
        match family {}
    }

    fn meaning(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'_, Self, Row>>],
        _: usize,
    ) -> Result<Option<RecordedMeaning>> {
        match family {}
    }

    fn left_out(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'_, Self, Row>>],
    ) -> Result<BTreeSet<usize>> {
        match family {}
    }

    fn cleared<'a>(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'a, Self, Row>>],
    ) -> Option<&'a str> {
        match family {}
    }

    fn failure() -> Option<PostgresOriginalCondition> {
        Some(PostgresOriginalCondition::Failure)
    }
}
