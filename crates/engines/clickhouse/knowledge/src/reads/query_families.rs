//! The statements that took the most time, processor time, memory or data.
use super::{
    Identity, Reach, RecipeKind, Window,
    declaration::{
        Answer, Approval, Asked, EveryRelease, HEALTH, ReadBy, Recipe, RowTime, SentRow, Servers, Statement,
        SystemRead, SystemRow, Turn, whole_time,
    },
    execution::ClickHouseExecution,
    instant, invalid_response,
    logged::{logged_client, saved_text},
    parse_utc,
};
use crate::{
    evidence::{
        ClickHouseLoggedWork, ClickHousePopulation, ClickHouseQueryResources, ClickHouseRequestIdentity, readable_id,
    },
    logged_hours::{full_parts, population_in_parts, work_in_parts},
};
use culprit_model::{
    NativeIdentity, ObservationBounds, Result, catalog_key, hide_secrets, plan::DefinitionPayload, redact::HiddenValues,
};
use culprit_protocol::{
    DefinitionContentKind,
    declared_reads::{NestedTexts, Texts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct QueryFamilies;

impl SystemRead for QueryFamilies {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.families",
            words: Some(catalog_key!("provider.clickhouse.scope")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/workload.sql")],
            max_rows: 128,
            reach: Reach::log(2_500_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: Approval::WithoutNumbers(
            EveryRelease,
            "on a large server its list of statements took 0.5 to 0.6 seconds alone and up to 1.5 beside load. A poll every \
             five minutes needed 1.1 to 2.4 seconds of processor time there",
        ),
        turn: Turn::Kept,
        asks: whole_time,
        binds: |_, time| Ok(vec![("first_part", full_parts(time).start.to_string())]),
    };
    type Sent = FamilyRow;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","family":"42","executions":2,"failures":0,"elapsed_ms":60,"max_ms":35,"rows_read":4,
            "bytes_read":8192,"rows_returned":2,"max_memory_bytes":4096,"cpu_samples":2,"total_cpu_us":3000,
            "latency_samples":2,"p95_ms":35.0,"first_started":"2026-01-02 03:01:15.000000",
            "last_started":"2026-01-02 03:01:30.000000","stddev_ms":5.0,"network_send_us":21500,
            "examples":[["query-1",1767322900000000,1767322900010000,10,1,8,0,0,128,{"SelectedParts":3},["demo.events"],
                "loader","nightly","::ffff:10.0.0.7","checkout"]],
            "sample_sql":"SELECT 1 FROM events WHERE name = 'value of a customer'","sample_complete":1,
            "population_executions":3,"population_elapsed_ms":70,"population_families":2,"parts":[1,1,25,35,1000,2000,0,0],
            "population_parts":[1,2,25,45,1000,2000,0,1,1,2],"bytes_written":4096},
        {"node":"node","family":"43","executions":1,"failures":1,"elapsed_ms":10,"max_ms":10,"rows_read":0,"bytes_read":0,
            "rows_returned":0,"max_memory_bytes":0,"cpu_samples":0,"total_cpu_us":0,"latency_samples":0,"p95_ms":null,
            "first_started":"2026-01-02 03:01:15.000000","last_started":"2026-01-02 03:01:15.000000","stddev_ms":0.0,
            "network_send_us":null,"examples":[],"sample_sql":"SELECT 'value of a cust","sample_complete":0,
            "population_executions":3,"population_elapsed_ms":70,"population_families":2,"parts":[0,1,0,10,0,0,0,1],
            "population_parts":[1,2,25,45,1000,2000,0,1,1,2],"bytes_written":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "family": "42", "elapsed_ms": 60, "bytes_read": 8192 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseQueryFamily {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resources: Option<Box<ClickHouseQueryResources>>,
    pub node: String,
    pub database: String,
    pub family: String,
    pub from: String,
    pub until: String,
    pub population: ClickHousePopulation,
    /// What it did in the same parts as its population.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ClickHouseLoggedWork>>", optional)]
    pub parts: Vec<ClickHouseLoggedWork>,
    pub first_seen: String,
    pub last_seen: String,
    pub sample: DefinitionPayload,
    pub executions: u64,
    pub failures: u64,
    pub elapsed_ms: u64,
    pub max_ms: u64,
    pub rows_read: u64,
    pub bytes_read: u64,
    pub rows_returned: u64,
}

/// Unnamed ClickHouse tuples arrive in their declared SQL column order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ExampleRow {
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub elapsed_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_bytes: u64,
    pub profile: std::collections::BTreeMap<String, u64>,
    pub tables: Vec<String>,
    pub user: String,
    pub application: String,
    pub host: String,
    pub endpoint: Option<String>,
}

impl ExampleRow {
    fn execution(&self, owner: &Identity, family: &str) -> ClickHouseExecution {
        ClickHouseExecution {
            tables: self.tables.clone(),
            endpoint: self.endpoint.clone(),
            focus: ClickHouseRequestIdentity {
                node: owner.node.clone(),
                database: owner.database.clone(),
                query_id: readable_id(&self.query_id),
                started_us: self.started_us,
                ended_us: self.ended_us,
            },
            family: family.into(),
            client: Some(logged_client(&self.user, &self.application, &self.host)),
            statement: None,
            outcome: "QueryFinish".into(),
            exception_code: 0,
            query_duration_ms: self.elapsed_ms,
            read_rows: self.read_rows,
            read_bytes: self.read_bytes,
            written_rows: self.written_rows,
            written_bytes: self.written_bytes,
            memory_usage: self.memory_bytes,
            profile: self.profile.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct FamilyRow {
    pub node: String,
    pub family: String,
    pub executions: u64,
    pub failures: u64,
    pub elapsed_ms: u64,
    pub max_ms: u64,
    pub rows_read: u64,
    pub bytes_read: u64,
    pub rows_returned: u64,
    pub first_started: String,
    pub last_started: String,
    pub sample_sql: String,
    pub sample_complete: u8,
    pub population_executions: u64,
    pub population_elapsed_ms: u64,
    pub population_families: u64,
    /// What it did in the full parts of an hour, as [`logged_hours`](crate::logged_hours) reads it.
    pub parts: Vec<u64>,
    pub population_parts: Vec<u64>,
    pub max_memory_bytes: u64,
    pub cpu_samples: u64,
    pub total_cpu_us: u64,
    pub latency_samples: u64,
    pub p95_ms: Option<f64>,
    pub stddev_ms: f64,
    pub network_send_us: Option<u64>,
    pub bytes_written: u64,
    pub examples: Vec<ExampleRow>,
}

impl SystemRow for ClickHouseQueryFamily {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["observation/sample"],
        // Only the answer about one run has its text.
        asked: &["observation/resources/examples/*/statement"],
        record: |row, fields| {
            fields.add(DefinitionContentKind::Sql, "observation/sample", &row.sample);
            for (run, example) in row.resources.iter().flat_map(|resources| resources.examples.iter().enumerate()) {
                if let Some(text) = &example.statement {
                    let at = format_args!("observation/resources/examples/{run}/statement");
                    fields.add(DefinitionContentKind::Sql, at, text);
                }
            }
        },
        mask: |row, grammar| {
            row.sample.redact_for_grammar(grammar);
            let runs = row.resources.iter_mut().flat_map(|resources| &mut resources.examples);
            runs.filter_map(|run| run.statement.as_mut()).for_each(|text| text.redact_for_grammar(grammar));
        },
    });
    const TIME: RowTime<Self> = RowTime::Before(|row, from| row.until == from);
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-family-window-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("family", &self.family)
            .qualified("from", &self.from)
            .qualified("until", &self.until)
    }

    fn is_valid(&self) -> bool {
        self.sample.is_valid()
            && self.resources.as_ref().is_none_or(|r| r.fits(self))
            && self.population.executions >= self.executions
            && self.population.elapsed_ms >= self.elapsed_ms
            && self.population.families > 0
            && self.population.executions >= self.population.families
            && self.max_ms <= self.elapsed_ms
            && culprit_model::parse_utc_instant(&self.first_seen)
                .is_ok_and(|a| culprit_model::parse_utc_instant(&self.last_seen).is_ok_and(|b| a <= b))
            && self.executions > 0
            && self.failures <= self.executions
            && self.family.parse::<u64>().is_ok()
            && ObservationBounds::new(&self.from, &self.until).is_some()
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.redact_statement();
        if let Some(resources) = &mut self.resources {
            resources.redact_examples();
        }
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

/// The archive has the statement without its values. A scan keeps the text of the same rows as it is.
impl SentRow for FamilyRow {
    type Row = ClickHouseQueryFamily;

    fn rows(sent: Vec<Self>, asked: &Asked<'_>, time: &Window) -> Result<Answer<Self::Row>> {
        sent.iter().map(|row| row.archive(asked.owner, time)).collect::<Result<_>>().map(Answer::of)
    }
}

impl FamilyRow {
    pub fn population(&self) -> ClickHousePopulation {
        ClickHousePopulation {
            executions: self.population_executions,
            elapsed_ms: self.population_elapsed_ms,
            families: self.population_families,
            parts: vec![],
        }
    }
    pub fn fact(&self, owner: &Identity, window: &Window, sample: DefinitionPayload) -> Result<ClickHouseQueryFamily> {
        if self.node != owner.node || self.executions == 0 || !self.stddev_ms.is_finite() || self.stddev_ms < 0.0 {
            return Err(invalid_response());
        }
        Ok(ClickHouseQueryFamily {
            resources: Some(Box::new(ClickHouseQueryResources {
                bytes_read: self.bytes_read,
                max_memory_bytes: self.max_memory_bytes,
                cpu_samples: self.cpu_samples,
                total_cpu_us: self.total_cpu_us,
                latency_samples: self.latency_samples,
                p95_ms: self.p95_ms,
                stddev_ms: self.stddev_ms,
                network_send_us: self.network_send_us,
                bytes_written: Some(self.bytes_written),
                examples: self.examples.iter().map(|e| e.execution(owner, &self.family)).collect(),
            })),
            node: self.node.clone(),
            database: owner.database.clone(),
            family: self.family.clone(),
            from: instant(window.start),
            until: instant(window.end),
            first_seen: instant(parse_utc(&self.first_started)?),
            last_seen: instant(parse_utc(&self.last_started)?),
            population: self.population(),
            parts: vec![],
            sample,
            executions: self.executions,
            failures: self.failures,
            elapsed_ms: self.elapsed_ms,
            max_ms: self.max_ms,
            rows_read: self.rows_read,
            bytes_read: self.bytes_read,
            rows_returned: self.rows_returned,
        })
    }
}

impl FamilyRow {
    pub fn archive(&self, owner: &Identity, window: &Window) -> Result<ClickHouseQueryFamily> {
        // Keep the numeric family without its statement if nobody can save that.
        let mut family = self.fact(owner, window, saved_text(&self.sample_sql, self.sample_complete, 1))?;
        let parts = full_parts(window).count();
        family.parts = work_in_parts(&self.parts, parts).ok_or_else(invalid_response)?;
        family.population.parts = population_in_parts(&self.population_parts, parts).ok_or_else(invalid_response)?;
        Ok(family)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evidence::{CLICKHOUSE_OPERATIONAL_SOURCE, CapturedWorkload, ClickHouseObservation},
        reads::{
            ReadScope, check_operational,
            tests::{FROM, fixture, roster, saved},
        },
    };
    use culprit_model::{StateSourceCoverage, plan::PayloadUnavailable};
    use culprit_protocol::SourcePartition;

    #[test]
    fn partial_cpu_coverage_does_not_report_a_family_total() {
        let work = ClickHouseQueryResources { cpu_samples: 1, total_cpu_us: 2500, ..Default::default() };
        assert_eq!(work.cpu_ms(2), None);
        assert_eq!(work.cpu_ms(1), Some(2.5));
    }

    #[test]
    fn retained_families_require_one_population_and_unique_families() {
        let family = |name| ClickHouseQueryFamily {
            resources: None,
            node: "node".into(),
            database: "demo".into(),
            family: String::from(name),
            from: "2026-01-02T02:04:00.000000Z".into(),
            until: FROM.into(),
            first_seen: "2026-01-02T02:04:00.000000Z".into(),
            last_seen: "2026-01-02T02:04:00.000000Z".into(),
            population: ClickHousePopulation { executions: 2, elapsed_ms: 0, families: 2, parts: vec![] },
            parts: vec![],
            sample: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            executions: 1,
            failures: 0,
            elapsed_ms: 0,
            max_ms: 0,
            rows_read: 0,
            bytes_read: 0,
            rows_returned: 0,
        };
        let first = family("1");
        let other = family("2");
        let check = |rows| {
            let read = saved(
                fixture().target("db.example.test", 8443).into(),
                SourcePartition::Target,
                ReadScope::Database,
                CLICKHOUSE_OPERATIONAL_SOURCE,
                rows,
                vec![StateSourceCoverage::collected(QueryFamilies::RECIPE.statement.source.into(), 2)],
            );
            check_operational(&read, &read.description.target, &read.description.partition, &roster()).is_ok()
        };
        assert!(check(vec![first.clone().into(), other.clone().into()]));
        assert!(!check(vec![first.clone().into(), first.clone().into()]));
        let workload = ClickHouseObservation::project_captured_workload(&[other.clone().into(), first.clone().into()])
            .unwrap()
            .unwrap()
            .workload;
        let resources = ClickHouseQueryResources { bytes_read: 17, ..Default::default() };
        let positioned =
            CapturedWorkload { workload: workload.clone(), resources: [("1".into(), resources.clone())].into() }
                .into_positioned()
                .unwrap();
        assert_eq!(positioned.workload.queries[0].id, "2");
        assert_eq!(positioned.costs, vec![(1, resources.clone())]);
        let orphan =
            CapturedWorkload { workload: workload.clone(), resources: [("different-family".into(), resources)].into() };
        assert!(orphan.into_positioned().is_err());
        let mut duplicate = workload;
        duplicate.queries.push(duplicate.queries[0].clone());
        assert!(CapturedWorkload { workload: duplicate, resources: Default::default() }.into_positioned().is_err());
        let without_its_population = ClickHouseQueryFamily { parts: vec![Default::default()], ..other.clone() };
        assert!(!check(vec![first.clone().into(), without_its_population.into()]));
        let different = ClickHouseQueryFamily {
            population: ClickHousePopulation { executions: 3, ..other.population.clone() },
            ..other
        };
        assert!(!check(vec![first.into(), different.into()]));
    }
}
