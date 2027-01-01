//! The troubles that ClickHouse's own tables show.

use crate::{
    evidence::{ClickHouseObservation, ClickhouseFact},
    health::original::{
        ClickHouseOriginalCondition, diagnostic_measurement, recorded_execution_target, recorded_meaning, recorded_run,
        repeated_insert_context, unread_queue, unread_work,
    },
    own_rows::described,
    reads::{QualifiedOperationalPoint, ReadScope},
};
use culprit_check_kit::{
    incident_limit::{DeclaredTrouble, LoggedFailure},
    named_parts::named_by,
    own_conditions::{
        ConditionFamily, KnownCondition, LoggedStatement, OwnCondition, OwnConditions, RecordedMeaning, RecordedRun,
    },
    own_incidents::{IncidentRead, Recorded},
};
use culprit_model::{MeasurementScope, Result, error_detail::DeliveryProblem, i18n::Message, locate_error};
use culprit_protocol::{
    CollectionDescriptionFields, CollectionTarget, DatasetFields, DiagnosticInputIneligibility, SourcePartition,
    derived_diagnosis::responsibility::Named,
    diagnostic_revision::Moment,
    own_rows::{OwnRows, RowSource, RowView, StoredRow},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// The captures in which ClickHouse's tables show a trouble.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickhouseConditionFamily {
    #[serde(rename = "click-house-operational")]
    Operational,
}

impl ConditionFamily for ClickhouseConditionFamily {
    fn qualify(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> std::result::Result<MeasurementScope, DiagnosticInputIneligibility> {
        diagnostic_measurement(target, partition, source)
            .ok_or(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable)
    }

    fn names_executions(self, target: &CollectionTarget, source: &str) -> bool {
        target.database().is_some_and(|database| recorded_execution_target(database, source))
    }
}

/// A trouble in the form in which it is saved.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind")]
#[engine_owners(api = culprit_model, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickhouseCondition {
    #[serde(rename = "click-house")]
    Recorded(ClickHouseOriginalCondition),
}

impl KnownCondition for ClickhouseCondition {
    fn is_valid(&self) -> bool {
        let Self::Recorded(condition) = self;
        condition.is_valid()
    }

    fn declared(&self) -> DeclaredTrouble {
        let Self::Recorded(condition) = self;
        condition.declared()
    }

    fn title(&self) -> Message {
        let Self::Recorded(condition) = self;
        condition.title()
    }

    fn group_namespace(&self) -> Option<&'static str> {
        let Self::Recorded(condition) = self;
        condition.group_namespace()
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    fn fits_measurement(&self, measured: MeasurementScope) -> bool {
        let Self::Recorded(condition) = self;
        condition.fits_measurement(measured)
    }

    fn has_execution_record(&self) -> bool {
        let Self::Recorded(condition) = self;
        condition.allows_recorded_execution()
    }
}

impl OwnCondition for ClickhouseCondition {
    type Family = ClickhouseConditionFamily;

    fn family(&self) -> Option<ClickhouseConditionFamily> {
        Some(ClickhouseConditionFamily::Operational)
    }
}

impl<Source: RowSource<Row>, Row: StoredRow> OwnConditions<Source, Row> for ClickhouseFact {
    type Condition = ClickhouseCondition;

    fn family(read: &IncidentRead<'_, Self, Source>) -> Option<ClickhouseConditionFamily> {
        let is_plain = matches!((&read.recorded, &read.dataset), (Recorded::Nothing, DatasetFields::Operational));
        (is_plain && <Self as OwnRows<Source, Row>>::reserves(read.source.source_name()))
            .then_some(ClickhouseConditionFamily::Operational)
    }

    fn condition(
        _: ClickhouseConditionFamily,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> Option<ClickhouseCondition> {
        let point = qualified(&described(read.source, None).ok()?, row)?;
        ClickHouseOriginalCondition::from_observation(point).map(ClickhouseCondition::Recorded)
    }

    fn meaning(
        _: ClickhouseConditionFamily,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
        place: usize,
    ) -> Result<Option<RecordedMeaning>> {
        let description = described(read.source, None)?;
        let points = rows.iter().enumerate();
        let mut points = points.filter_map(|(place, row)| Some((place, qualified(&description, row.as_ref()?)?)));
        let others: Vec<_> = points.clone().filter(|(other, _)| *other != place).collect();
        let point = points.find(|(own, _)| *own == place).map(|(_, point)| point);
        let sources = read.source.operational_header().map_or(&[][..], |header| &header.sources);
        let meaning = point.and_then(|point| {
            let meaning = recorded_meaning(point, others)?;
            let work = unread_work(point, &meaning.at_work, sources);
            Some(RecordedMeaning {
                limitations: unread_queue(point, sources).into_iter().chain(work).collect(),
                ..meaning
            })
        });
        meaning.map(Some).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    /// The entries of single inserts that failed, if one row counts them all.
    fn left_out(
        _: ClickhouseConditionFamily,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Result<BTreeSet<usize>> {
        let points = || rows.iter().enumerate().filter_map(|(place, row)| Some((place, observation(row.as_ref()?)?)));
        let Some(repeated) = repeated_insert_context(read.source.source_name(), points().map(|(_, point)| point))
        else {
            return Ok(BTreeSet::new());
        };
        Ok(points().filter(|(_, point)| repeated.is_represented(point)).map(|(place, _)| place).collect())
    }

    /// A read has the tables, replicas and queues that are fine, too.
    fn is_over(
        _: ClickhouseConditionFamily,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> bool {
        described(read.source, None)
            .ok()
            .and_then(|description| qualified(&description, row))
            .is_some_and(|point| point.is_valid() && point.incident().is_none())
    }

    /// Each row speaks for itself.
    fn cleared<'a>(
        _: ClickhouseConditionFamily,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'a, Self, Row>>],
    ) -> Option<&'a str> {
        None
    }

    /// Its log is a table, and a failure in it is a row like any other.
    fn failure(_: LoggedFailure) -> Option<ClickhouseCondition> {
        None
    }

    fn names(condition: &ClickhouseCondition, row: &RowView<'_, Self, Row>) -> Vec<Named> {
        let ClickhouseCondition::Recorded(condition) = condition;
        observation(row).map(|point| named_by(condition.incident.declared().names, point)).unwrap_or_default()
    }

    fn moment(_: &ClickhouseCondition, _: &RowView<'_, Self, Row>) -> Option<Moment> {
        None
    }

    fn logged_at(_: &RowView<'_, Self, Row>) -> Option<Moment> {
        None
    }

    fn logged_statement(row: &RowView<'_, Self, Row>) -> Option<LoggedStatement> {
        let point = observation(row)?;
        let ClickHouseObservation::QueryFamily(family) = point else { return None };
        Some(LoggedStatement { identity: point.query()?, elapsed_ms: family.elapsed_ms as f64 })
    }

    fn execution_lookup(
        condition: &ClickhouseCondition,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> Option<Self> {
        let ClickhouseCondition::Recorded(condition) = condition;
        let focus = condition.execution_lookup(observation(row)?, read.source.target_partition().0.database()?)?;
        Some(Self::ClickHouseInvestigationScope { focus: Box::new(focus) })
    }

    fn selects_execution(&self, target: &CollectionTarget) -> bool {
        self.investigation().is_some_and(|focus| focus.matches_target(target))
    }

    fn recorded_run(
        condition: &ClickhouseCondition,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<RecordedRun> {
        let ClickhouseCondition::Recorded(condition) = condition;
        let Recorded::Scope(asked) = read.recorded else { return None };
        let description = described(read.source, Some(asked)).ok()?;
        let asked = asked.investigation()?;
        let points = rows.iter().enumerate();
        let mut points = points.filter_map(|(place, row)| Some((place, qualified(&description, row.as_ref()?)?)));
        points.find_map(|(place, point)| recorded_run(condition.incident, asked, point, place))
    }
}

/// The row, if the read behind this description can have returned it.
fn qualified<'a, Row: StoredRow>(
    description: &CollectionDescriptionFields<ReadScope>,
    row: &RowView<'a, ClickhouseFact, Row>,
) -> Option<&'a ClickHouseObservation> {
    let sample = row.row.sample();
    let point = QualifiedOperationalPoint::bind(description, observation(row), sample.source.as_str(), sample.key);
    Some(point.ok()?.point())
}

fn observation<'a, Row>(row: &RowView<'a, ClickhouseFact, Row>) -> Option<&'a ClickHouseObservation> {
    let ClickhouseFact::Observation(point) = row.own? else { return None };
    Some(point)
}

#[cfg(test)]
mod tests;
