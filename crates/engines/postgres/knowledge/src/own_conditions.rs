//! The troubles that PostgreSQL's server log shows.

use crate::facts::PostgresFact;
use culprit_check_kit::{
    incident_limit::{LoggedFailure, RecordedTrouble},
    own_conditions::{ConditionTitle, KnownCondition, OwnCondition, OwnConditions, RecordedMeaning},
    own_incidents::IncidentRead,
};
use culprit_model::{MeasurementScope, Result, ids::valid_evidence_key};
use culprit_protocol::{
    CollectionTarget,
    diagnostic_revision::{IncidentRecovery, Moment, OldMoment},
    own_rows::{OwnRows, RowView},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, convert::Infallible};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresOriginalCondition {
    /// A failure that is a trouble even once. One that has to repeat is grouped by its error and its statement.
    #[serde(rename = "postgres-failure")]
    Failure {
        /// Its SQLSTATE.
        error: String,
        /// The mark of its moment, only if each one is a trouble of its own, as a deadlock is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        only_at: Option<String>,
    },
}

impl KnownCondition for PostgresOriginalCondition {
    fn is_valid(&self) -> bool {
        let Self::Failure { error, only_at } = self;
        valid_evidence_key(error) && only_at.as_deref().is_none_or(valid_evidence_key)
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

    fn happens_to(&self) -> Option<Vec<&str>> {
        let Self::Failure { error, only_at } = self;
        Some([error.as_str()].into_iter().chain(only_at.as_deref()).collect())
    }

    /// One entry of the log is the whole trouble, and nothing else says whether it goes on. The report lists the entries.
    fn recovery_policy(&self) -> IncidentRecovery {
        IncidentRecovery::Moment(OldMoment::ShownElsewhere(()))
    }

    fn fits_measurement(&self, _: MeasurementScope) -> bool {
        true
    }

    fn has_execution_record(&self) -> bool {
        false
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

    fn is_over(family: Infallible, _: &IncidentRead<'_, Self, Source>, _: &RowView<'_, Self, Row>) -> bool {
        match family {}
    }

    fn cleared<'a>(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'a, Self, Row>>],
    ) -> Option<&'a str> {
        match family {}
    }

    fn failure(failed: LoggedFailure) -> Option<PostgresOriginalCondition> {
        let LoggedFailure { error, only_at, .. } = failed;
        Some(PostgresOriginalCondition::Failure { error, only_at })
    }

    fn moment(_: &PostgresOriginalCondition, row: &RowView<'_, Self, Row>) -> Option<Moment> {
        <Self as OwnConditions<Source, Row>>::logged_at(row)
    }

    fn logged_at(row: &RowView<'_, Self, Row>) -> Option<Moment> {
        let PostgresFact::PostgresLog(entry) = row.own? else { return None };
        Some(crate::native_failures::moment(entry))
    }

    fn execution_lookup(
        _: &PostgresOriginalCondition,
        _: &IncidentRead<'_, Self, Source>,
        _: &RowView<'_, Self, Row>,
    ) -> Option<Self> {
        None
    }

    fn selects_execution(&self, _: &CollectionTarget) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_the_error_and_any_single_event_key_must_name_valid_evidence() {
        let condition = |error: &str, at: Option<&str>| PostgresOriginalCondition::Failure {
            error: error.into(),
            only_at: at.map(str::to_owned),
        };
        assert!(condition("53200", None).is_valid());
        assert!(condition("40P01", Some("2026-11-29T12:00:00Z")).is_valid());
        assert!(!condition("", Some("2026-11-29T12:00:00Z")).is_valid());
        assert!(!condition("40P01", Some("")).is_valid());
    }
}
