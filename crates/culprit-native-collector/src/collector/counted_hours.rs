//! The hours that PostgreSQL, YugabyteDB, MySQL and MariaDB count themselves, each read in one run of its server. The tests of
//! the queue and of the archive read the same ones.
use culprit_checks::query_family::recorded::TEXT_RULES;
use culprit_core::{
    Observation, ObservationBody,
    telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord},
};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeQueryIdentity, ResetMarker, SharedResourceIdentity, SourceContinuity,
    StateSourceCoverage, UtcInstant,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::UtcHour,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    workload::{
        family::{StatementId, WorkExtent},
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork},
    },
};
use culprit_mysql_knowledge::{digest_history::MYSQL_DIGEST_CAPTURE, instance::resource, reads::Flavor};
use culprit_postgres_knowledge::{instance::endpoint, paged_capture::POSTGRES_STATEMENT_COUNTERS_SOURCE};
use culprit_protocol::{CollectionTarget, RecordedHour, SourcePartition, StatementCounterSample};
use culprit_yugabyte_knowledge::statements::{SOURCE as NODE_STATEMENTS, node_member};

/// A server of each engine, and another one that answers at the same address with a database of the same name.
pub(super) struct Servers {
    pub own: SharedResourceIdentity,
    pub other: SharedResourceIdentity,
    counters: &'static str,
}

pub(super) fn servers() -> [Servers; 4] {
    let uuid = |end: &str| resource(Flavor::Mysql, &format!("3e11fa47-71ca-11e1-9e33-c80aa942956{end}")).unwrap();
    let uid = |start: &str| resource(Flavor::Mariadb, &format!("{start}bcdefghijklmnopqrstuvwxyzA=")).unwrap();
    let node = |first: &str| node_member(&format!("{first}123456789abcdef0123456789abcdef")).unwrap();
    let address = |own: &str| endpoint(own, "5432", "42").unwrap();
    let of = |[own, other]: [SharedResourceIdentity; 2], counters| Servers { own, other, counters };
    [
        of([address("10.0.0.1"), address("10.0.0.2")], POSTGRES_STATEMENT_COUNTERS_SOURCE),
        of([node("0"), node("1")], NODE_STATEMENTS),
        of([uuid("2"), uuid("3")], MYSQL_DIGEST_CAPTURE),
        of([uid("a"), uid("b")], MYSQL_DIGEST_CAPTURE),
    ]
}

/// The first hour has the number 0.
pub(super) fn hour(number: i64) -> UtcHour {
    UtcHour(UtcHour::containing(&UtcInstant::parse("2020-01-01T08:00:00Z").unwrap()).0 + number)
}

/// The only statement that the counters have.
pub(super) fn query() -> NativeQueryIdentity {
    let qualifiers = [("dbid".into(), "16384".into()), ("userid".into(), "41".into())];
    NativeQueryIdentity { query_id: "17".into(), qualifiers: qualifiers.into() }
}

pub(super) fn history(server: &SharedResourceIdentity) -> CollectedQueryPopulation {
    CollectedQueryPopulation::Population { identity: server.native.clone() }
}

impl Servers {
    pub fn database(&self) -> CollectionTarget {
        DatabaseIdentity::server(self.own.engine.clone(), "shop", "fixture.invalid", 5000, None).into()
    }

    /// What this server had counted at the end of the hour. `run` is when it was started.
    pub fn read(
        &self,
        server: &SharedResourceIdentity,
        run: &str,
        number: i64,
    ) -> (CollectionDescription, TelemetryRecord) {
        let at = hour(number).end().unwrap();
        let source = CollectionDescription {
            target: self.database(),
            partition: SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: Some(run.into()) },
            source: self.counters.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::StatementCounters,
                observed_from: at.to_string(),
                observed_until: at.to_string(),
                records: 1,
                sources: vec![StateSourceCoverage::collected("counters".into(), 1)],
            }),
        };
        let sample = StatementCounterSample {
            member: None,
            identity: query(),
            scope: MeasurementScope::Database,
            observed_at: at,
            reset: ResetMarker::Unknown,
            totals: vec![StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(900_000.0),
            }],
            distributions: vec![],
        };
        let key = sample.key().unwrap();
        let row = Observation::sample("counters", key, ObservationBody::StatementCounters(Box::new(sample)));
        (source, TelemetryRecord::Operational(row))
    }
}

/// What the analysis says about an hour of this server. In a busy one, the statement needed more than ever before.
pub(super) fn recorded(server: &SharedResourceIdentity, number: i64, is_busy: bool) -> RecordedHour {
    let hour = hour(number);
    let start = hour.start().unwrap();
    let busy = HeavyStatement {
        statement: StatementId::HashOnly { hash: "0123456789ABCDEF".into(), schema: None },
        text_rules: TEXT_RULES,
        hour: start.clone(),
        so_far: None,
        queries: vec![query()],
        work: vec![HeavyWork {
            measure: HeavyMeasure::Elapsed,
            own: 900,
            whole: 1_000,
            extent: WorkExtent::Exact,
            highest_before: 20,
            hours_read: 24,
            last: None,
            is_unusual: true,
        }],
    };
    let heavy = is_busy.then_some(busy).into_iter().collect();
    RecordedHour { heavy, ..RecordedHour::new(history(server), start, hour.end().unwrap()) }
}
