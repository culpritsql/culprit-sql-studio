//! The troubles that the log of a YugabyteDB node shows.

use crate::evidence::YugabyteFact;
use culprit_check_kit::{
    incident_limit::{DeclaredTrouble, LoggedFailure},
    own_conditions::{KnownCondition, OwnCondition, OwnConditions, RecordedMeaning},
    own_incidents::IncidentRead,
};
use culprit_model::{MeasurementScope, Result, i18n::Message, ids::valid_evidence_key};
use culprit_protocol::{
    CollectionTarget,
    derived_diagnosis::responsibility::Named,
    diagnostic_revision::Moment,
    own_rows::{OwnRows, RowView},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, convert::Infallible};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum YugabyteOriginalCondition {
    /// A failure that is a trouble even once. One that has to repeat is grouped by its error and its statement.
    #[serde(rename = "yugabyte-failure")]
    Failure {
        /// Its SQLSTATE.
        error: String,
        /// The mark of its moment, only if each one is a trouble of its own, as a deadlock is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        only_at: Option<String>,
    },
}

impl KnownCondition for YugabyteOriginalCondition {
    fn is_valid(&self) -> bool {
        let Self::Failure { error, only_at } = self;
        valid_evidence_key(error) && only_at.as_deref().is_none_or(valid_evidence_key)
    }

    fn declared(&self) -> DeclaredTrouble {
        LoggedFailure::INCIDENT.trouble()
    }

    fn title(&self) -> Message {
        LoggedFailure::INCIDENT.title()
    }

    fn group_namespace(&self) -> Option<&'static str> {
        None
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        let Self::Failure { error, only_at } = self;
        Some([error.as_str()].into_iter().chain(only_at.as_deref()).collect())
    }

    fn fits_measurement(&self, _: MeasurementScope) -> bool {
        true
    }

    fn has_execution_record(&self) -> bool {
        false
    }
}

impl OwnCondition for YugabyteOriginalCondition {
    type Family = Infallible;

    fn family(&self) -> Option<Infallible> {
        None
    }
}

impl<Read, Source, Row> OwnConditions<Source, Row> for YugabyteFact<Read>
where
    Self: OwnRows<Source, Row>,
{
    type Condition = YugabyteOriginalCondition;

    fn family(_: &IncidentRead<'_, Self, Source>) -> Option<Infallible> {
        None
    }

    fn condition(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &RowView<'_, Self, Row>,
    ) -> Option<YugabyteOriginalCondition> {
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

    fn failure(failed: LoggedFailure) -> Option<YugabyteOriginalCondition> {
        let LoggedFailure { error, only_at, .. } = failed;
        Some(YugabyteOriginalCondition::Failure { error, only_at })
    }

    fn moment(_: &YugabyteOriginalCondition, row: &RowView<'_, Self, Row>) -> Option<Moment> {
        <Self as OwnConditions<Source, Row>>::logged_at(row)
    }

    /// An entry of the log says it as a failure.
    fn names(_: &YugabyteOriginalCondition, _: &RowView<'_, Self, Row>) -> Vec<Named> {
        Vec::new()
    }

    fn logged_at(row: &RowView<'_, Self, Row>) -> Option<Moment> {
        let YugabyteFact::LoggedFailure(entry) = row.own? else { return None };
        Some(crate::family::server_log::words::moment(entry))
    }

    fn execution_lookup(
        _: &YugabyteOriginalCondition,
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
    fn both_the_error_and_the_mark_of_a_single_event_must_name_something() {
        let failure = |error: &str, at: Option<&str>| {
            YugabyteOriginalCondition::Failure { error: error.into(), only_at: at.map(str::to_owned) }.is_valid()
        };
        assert!(failure("53200", None));
        assert!(failure("40P01", Some("2026-11-29T12:00:00Z")));
        assert!(!failure("", Some("2026-11-29T12:00:00Z")));
        assert!(!failure("40P01", Some("")));
    }
}
