//! The troubles that the error log of MySQL and MariaDB shows.

use crate::facts::MysqlFact;
use culprit_check_kit::{
    incident_limit::{LoggedFailure, RecordedTrouble},
    own_conditions::{ConditionTitle, KnownCondition, OwnCondition, OwnConditions, RecordedMeaning},
    own_incidents::IncidentRead,
};
use culprit_model::{MeasurementScope, Result, UtcInstant, ids::valid_evidence_key};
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
pub enum MysqlOriginalCondition {
    /// A failure that is a trouble even once. One that has to repeat is grouped by its error and its statement.
    #[serde(rename = "mysql-error")]
    Error {
        /// The code of the error.
        error: String,
    },
}

impl KnownCondition for MysqlOriginalCondition {
    fn is_valid(&self) -> bool {
        let Self::Error { error } = self;
        valid_evidence_key(error)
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
        let Self::Error { error } = self;
        Some(vec![error])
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

impl OwnCondition for MysqlOriginalCondition {
    type Family = Infallible;

    fn family(&self) -> Option<Infallible> {
        None
    }
}

impl<Observed, Of, Focus, Source, Row> OwnConditions<Source, Row> for MysqlFact<Observed, Of, Focus>
where
    Self: OwnRows<Source, Row>,
{
    type Condition = MysqlOriginalCondition;

    fn family(_: &IncidentRead<'_, Self, Source>) -> Option<Infallible> {
        None
    }

    fn condition(
        family: Infallible,
        _: &IncidentRead<'_, Self, Source>,
        _: &RowView<'_, Self, Row>,
    ) -> Option<MysqlOriginalCondition> {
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

    fn failure(failed: LoggedFailure) -> Option<MysqlOriginalCondition> {
        Some(MysqlOriginalCondition::Error { error: failed.error })
    }

    fn moment(_: &MysqlOriginalCondition, row: &RowView<'_, Self, Row>) -> Option<Moment> {
        <Self as OwnConditions<Source, Row>>::logged_at(row)
    }

    fn logged_at(row: &RowView<'_, Self, Row>) -> Option<Moment> {
        let MysqlFact::MysqlErrorLog(entry) = row.own? else { return None };
        Some(Moment::at(&UtcInstant::parse(&entry.logged_at).ok()?))
    }

    fn execution_lookup(
        _: &MysqlOriginalCondition,
        _: &IncidentRead<'_, Self, Source>,
        _: &RowView<'_, Self, Row>,
    ) -> Option<Self> {
        None
    }

    fn selects_execution(&self, _: &CollectionTarget) -> bool {
        false
    }
}
