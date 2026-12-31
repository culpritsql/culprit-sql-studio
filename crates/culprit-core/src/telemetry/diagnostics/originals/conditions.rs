//! The troubles that a server's own records show. Core asks the engine of the capture which one a row shows.
#[cfg(engine_owns = "conditions")]
use super::provider::{read_of, view_of};
#[cfg(engine_owns = "conditions")]
use crate::telemetry::NativeDataset;
use crate::{
    Observation,
    facts::EngineFact,
    telemetry::{CollectionDescription, TelemetryRecord},
};
#[cfg(engine_owns = "conditions")]
use culprit_check_kit::own_conditions::{OwnCondition, OwnConditions};
use culprit_check_kit::{
    incident_limit::LoggedFailure,
    own_conditions::{LoggedStatement, RecordedMeaning, RecordedRun},
};
use culprit_model::{EngineId, MeasurementScope, Result};
#[cfg(engine_owns = "conditions")]
use culprit_protocol::own_rows::{Lends, RowView};
use culprit_protocol::{
    CollectionTarget, DiagnosticInputIneligibility, collector_fleet::MissingIdentity,
    derived_diagnosis::responsibility::Named, diagnostic_revision::Moment,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::LazyLock};
use ts_rs::TS;

culprit_knowledge_roster::engine_conditions! {
    /// The captures in which only one engine's records show a trouble.
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    #[engine_owners(owner = Self::owner)]
    pub enum EngineConditionSource;
    /// A trouble that only one engine's records show. Its fields already say which one it is.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum EngineCondition
}

/// The source and the key of a row.
type Place<'a> = (&'a str, &'a str);

/// An engine's answers about its conditions, without the types of its facts.
trait ConditionRules: Send + Sync {
    /// `None` if the capture can't hold any.
    fn family(&self, source: &CollectionDescription) -> Option<EngineConditionSource>;
    fn condition(
        &self,
        family: EngineConditionSource,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Option<EngineCondition>;
    fn meaning(
        &self,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
        place: usize,
    ) -> Result<Option<RecordedMeaning>>;
    fn left_out<'a>(
        &self,
        family: EngineConditionSource,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Result<BTreeSet<Place<'a>>>;
    fn cleared<'a>(
        &self,
        family: EngineConditionSource,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Option<&'a str>;
    fn is_over(&self, family: EngineConditionSource, source: &CollectionDescription, row: &Observation) -> bool;
    fn failure(&self, failed: LoggedFailure) -> Option<EngineCondition>;
    fn names(&self, condition: &EngineCondition, row: &Observation) -> Vec<Named>;
    fn moment(&self, condition: &EngineCondition, row: &Observation) -> Option<Moment>;
    fn logged_at(&self, row: &Observation) -> Option<Moment>;
    fn logged_statement(&self, row: &Observation) -> Option<LoggedStatement>;
    fn execution_lookup(
        &self,
        condition: &EngineCondition,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Option<EngineFact>;
    fn selects_execution(&self, selected: &EngineFact, target: &CollectionTarget) -> bool;
    fn recorded_run(
        &self,
        condition: &EngineCondition,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
    ) -> Option<RecordedRun>;
}

/// The engines whose records show a trouble. The generated list names them.
fn engines() -> &'static [(EngineId, Box<dyn ConditionRules>)] {
    static ENGINES: LazyLock<Vec<(EngineId, Box<dyn ConditionRules>)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(conditions, [EngineFact], placed).into());
    &ENGINES
}

fn rules_of(engine: &EngineId) -> Option<&'static dyn ConditionRules> {
    engines().iter().find(|(id, _)| id == engine).map(|(_, rules)| &**rules)
}

#[cfg(engine_owns = "conditions")]
fn placed<Own: 'static>(engine: EngineId, lifts: fn(Own) -> EngineFact) -> (EngineId, Box<dyn ConditionRules>)
where
    Of<Own>: ConditionRules,
{
    (engine, Box::new(Of { lifts }))
}

/// One engine's own facts, and how the host keeps one of them.
#[cfg(engine_owns = "conditions")]
struct Of<Own> {
    lifts: fn(Own) -> EngineFact,
}

#[cfg(engine_owns = "conditions")]
type Family<Own> = <<Own as OwnConditions<CollectionDescription, Observation>>::Condition as OwnCondition>::Family;

#[cfg(engine_owns = "conditions")]
impl<Own> ConditionRules for Of<Own>
where
    Own: OwnConditions<CollectionDescription, Observation> + 'static,
    EngineFact: Lends<Own>,
    Option<Own::Dataset>: From<NativeDataset>,
    for<'a> Option<&'a Family<Own>>: From<&'a EngineConditionSource>,
    for<'a> Option<&'a Own::Condition>: From<&'a EngineCondition>,
    EngineConditionSource: From<Family<Own>>,
    EngineCondition: From<Own::Condition>,
{
    fn family(&self, source: &CollectionDescription) -> Option<EngineConditionSource> {
        Own::family(&read_of(source)?).map(EngineConditionSource::from)
    }

    fn condition(
        &self,
        family: EngineConditionSource,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Option<EngineCondition> {
        let family = *Option::<&Family<Own>>::from(&family)?;
        Own::condition(family, &read_of(source)?, &view_of(row)).map(EngineCondition::from)
    }

    fn meaning(
        &self,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
        place: usize,
    ) -> Result<Option<RecordedMeaning>> {
        let Some(read) = read_of(source) else { return Ok(None) };
        let Some(family) = Own::family(&read) else { return Ok(None) };
        Own::meaning(family, &read, &views_of(records), place)
    }

    fn left_out<'a>(
        &self,
        family: EngineConditionSource,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Result<BTreeSet<Place<'a>>> {
        let Some((&family, read)) = Option::<&Family<Own>>::from(&family).zip(read_of(source)) else {
            return Ok(BTreeSet::new());
        };
        let place = |place: usize| {
            let row = records.get(place)?.operational()?;
            Some((row.source.as_str(), row.key.as_str()))
        };
        Ok(Own::left_out(family, &read, &views_of(records))?.into_iter().filter_map(place).collect())
    }

    fn cleared<'a>(
        &self,
        family: EngineConditionSource,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Option<&'a str> {
        let family = *Option::<&Family<Own>>::from(&family)?;
        Own::cleared(family, &read_of(source)?, &views_of(records))
    }

    fn is_over(&self, family: EngineConditionSource, source: &CollectionDescription, row: &Observation) -> bool {
        let family = Option::<&Family<Own>>::from(&family);
        family.zip(read_of(source)).is_some_and(|(&family, read)| Own::is_over(family, &read, &view_of(row)))
    }

    fn failure(&self, failed: LoggedFailure) -> Option<EngineCondition> {
        Own::failure(failed).map(EngineCondition::from)
    }

    fn names(&self, condition: &EngineCondition, row: &Observation) -> Vec<Named> {
        let condition = Option::<&Own::Condition>::from(condition);
        condition.map(|condition| Own::names(condition, &view_of(row))).unwrap_or_default()
    }

    fn moment(&self, condition: &EngineCondition, row: &Observation) -> Option<Moment> {
        Own::moment(Option::<&Own::Condition>::from(condition)?, &view_of(row))
    }

    fn logged_at(&self, row: &Observation) -> Option<Moment> {
        Own::logged_at(&view_of(row))
    }

    fn logged_statement(&self, row: &Observation) -> Option<LoggedStatement> {
        Own::logged_statement(&view_of(row))
    }

    fn execution_lookup(
        &self,
        condition: &EngineCondition,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Option<EngineFact> {
        let condition = Option::<&Own::Condition>::from(condition)?;
        Own::execution_lookup(condition, &read_of(source)?, &view_of(row)).map(self.lifts)
    }

    fn selects_execution(&self, selected: &EngineFact, target: &CollectionTarget) -> bool {
        selected.lend().is_some_and(|own: &Own| own.selects_execution(target))
    }

    fn recorded_run(
        &self,
        condition: &EngineCondition,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
    ) -> Option<RecordedRun> {
        Own::recorded_run(Option::<&Own::Condition>::from(condition)?, &read_of(source)?, &views_of(records))
    }
}

/// The operational rows as this engine sees them, and `None` in the place of any other.
#[cfg(engine_owns = "conditions")]
fn views_of<'a, Own>(records: &[&'a TelemetryRecord]) -> Vec<Option<RowView<'a, Own, Observation>>>
where
    EngineFact: Lends<Own>,
{
    records.iter().map(|record| Some(view_of(record.operational()?))).collect()
}

/// What the capture measures, or why it can't open a case. `None` if its engine finds no such trouble in it.
pub(super) fn qualify(
    source: &CollectionDescription,
) -> Option<Result<(EngineConditionSource, MeasurementScope), DiagnosticInputIneligibility>> {
    let family = rules_of(&source.target.engine())?.family(source)?;
    let measured = family.qualify(&source.target, &source.partition, &source.source).and_then(|measured| {
        let misses_its_start = source.partition.hidden_part() == Some(MissingIdentity::Epoch);
        if misses_its_start && !says_why_its_start_is_missing(source) {
            return Err(DiagnosticInputIneligibility::NativeEpochUnavailable);
        }
        Ok(measured)
    });
    Some(measured.map(|measured| (family, measured)))
}

/// An incident without the start of its server tells the person why it's missing. A capture that doesn't say it is broken.
fn says_why_its_start_is_missing(source: &CollectionDescription) -> bool {
    let snapshot = source.observation.snapshot();
    snapshot.is_some_and(|snapshot| snapshot.sources.iter().any(|read| read.hidden_start.is_some()))
}

/// What the engine of this capture says about the trouble in one of its rows. `None` if the words are the host's.
pub(crate) fn recorded_meaning(
    source: &CollectionDescription,
    records: &[&TelemetryRecord],
    place: usize,
) -> Result<Option<RecordedMeaning>> {
    rules_of(&source.target.engine()).map_or(Ok(None), |rules| rules.meaning(source, records, place))
}

/// What an entry of a server's log is that counts even once.
pub(crate) fn logged_failure(engine: &EngineId, failed: LoggedFailure) -> Option<EngineCondition> {
    rules_of(engine)?.failure(failed)
}

/// The jobs, limits, settings and maintenance that the row names as responsible for the condition.
pub(super) fn names(condition: &EngineCondition, source: &CollectionDescription, row: &Observation) -> Vec<Named> {
    rules_of(&source.target.engine()).map(|rules| rules.names(condition, row)).unwrap_or_default()
}

/// When the row says that the condition happened. `None` for everything that lasts.
pub(super) fn moment(condition: &EngineCondition, source: &CollectionDescription, row: &Observation) -> Option<Moment> {
    rules_of(&source.target.engine())?.moment(condition, row)
}

/// When the server wrote this entry of its log.
pub(super) fn logged_at(source: &CollectionDescription, row: &Observation) -> Option<Moment> {
    rules_of(&source.target.engine())?.logged_at(row)
}

/// The statement whose runs this row of a report counts.
pub(crate) fn logged_statement(engine: &EngineId, row: &Observation) -> Option<LoggedStatement> {
    rules_of(engine)?.logged_statement(row)
}

/// Whether this selects the record of an execution in this database.
pub(crate) fn selects_execution(selected: &EngineFact, target: &CollectionTarget) -> bool {
    rules_of(&target.engine()).is_some_and(|rules| rules.selects_execution(selected, target))
}

impl EngineCondition {
    /// Whether it happened to one execution that the server keeps a record of.
    pub(crate) fn has_execution_record(&self) -> bool {
        self.known().has_execution_record()
    }

    /// What a request selects to read that record. `None` if the row names no execution.
    pub(crate) fn execution_lookup(&self, source: &CollectionDescription, row: &Observation) -> Option<EngineFact> {
        rules_of(&source.target.engine())?.execution_lookup(self, source, row)
    }

    /// The record that such a request has read. `None` if this capture doesn't have it.
    pub(crate) fn recorded_run(
        &self,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
    ) -> Option<RecordedRun> {
        rules_of(&source.target.engine())?.recorded_run(self, source, records)
    }
}

impl EngineConditionSource {
    pub(super) fn condition(self, source: &CollectionDescription, row: &Observation) -> Option<EngineCondition> {
        rules_of(&source.target.engine())?.condition(self, source, row)
    }

    /// The rows that show nothing by themselves, because the rest of the capture says otherwise.
    pub(super) fn left_out<'a>(
        self,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Result<BTreeSet<Place<'a>>> {
        rules_of(&source.target.engine())
            .map_or_else(|| Ok(BTreeSet::new()), |rules| rules.left_out(self, source, records))
    }

    /// Whether this row shows that what it is about has no trouble any more.
    pub(super) fn is_over(self, source: &CollectionDescription, row: &Observation) -> bool {
        rules_of(&source.target.engine()).is_some_and(|rules| rules.is_over(self, source, row))
    }

    /// The source in which this complete read shows that the trouble is over.
    pub(super) fn cleared<'a>(
        self,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Option<&'a str> {
        rules_of(&source.target.engine())?.cleared(self, source, records)
    }
}

#[cfg(all(test, engine_owns = "conditions"))]
mod tests {
    use super::qualify;
    use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation};
    use culprit_model::{
        NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
        coverage::{HiddenStart, UnplacedAnswer},
    };
    use culprit_portable_roster::engine_ids::MSSQL;
    use culprit_protocol::{CollectionTarget, DiagnosticInputIneligibility, SourcePartition, StateSnapshotDescription};

    /// The worker queues of an elastic pool.
    fn capture(epoch: Option<&str>, says_why: bool) -> CollectionDescription {
        let pool = SharedResourceIdentity {
            engine: MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("server"),
            native: NativeIdentity::new("pool"),
        };
        let answer = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
        let hidden = says_why.then_some(HiddenStart { answer, ran_since: None });
        let schedulers = StateSourceCoverage::observed("schedulers".into(), 0, false).with_hidden_start(hidden);
        CollectionDescription {
            target: CollectionTarget::Shared(pool.clone()),
            partition: SourcePartition::InstanceLocal { member: Some(pool), epoch: epoch.map(str::to_owned) },
            source: "schedulers".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::observed("files".into(), 0, true), schedulers],
            }),
        }
    }

    /// The person who opens the incident reads why nobody knows since when the server runs.
    #[test]
    fn an_incident_without_the_start_of_its_server_needs_the_reason_for_that() {
        let ineligible = |source: &CollectionDescription| qualify(source).expect("it can show workers").err();
        assert_eq!(ineligible(&capture(Some("started"), false)), None);
        assert_eq!(ineligible(&capture(None, true)), None);
        assert_eq!(ineligible(&capture(None, false)), Some(DiagnosticInputIneligibility::NativeEpochUnavailable));
    }
}
