//! The newest failure of each kind. A kind is a statement and its error.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, HEALTH, MEASURED, ReadBy, Recipe, RowTime, SentRow, Servers, Statement, SystemRead, SystemRow,
        Turn, whole_time,
    },
    health::FailureKinds,
};
use crate::evidence::{ClickHouseIncident, ClickHouseRequestIdentity, project_relation, valid_profile};
use culprit_check_kit::incident_limit::FailureLimit;
use culprit_model::{
    NativeIdentity, Result, catalog_key, hide_secrets, ids::valid_evidence_key as valid_key, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct Failures;

impl SystemRead for Failures {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.exceptions",
            words: Some(catalog_key!("provider.clickhouse.source.failures")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/failures.sql")],
            max_rows: 128,
            reach: Reach::log(30_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: whole_time,
        binds: |_, _| {
            Ok(vec![
                ("least_failures", FailureLimit::STATEMENT.runs.to_string()),
                ("per_thousand", FailureLimit::STATEMENT.per_thousand.to_string()),
            ])
        },
    };
    type Sent = FailureRow;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","query_id":"query-1","initial_query_id":"query-1","family":"42",
            "started_us":1767322900000000,"ended_us":1767322900010000,"outcome":"ExceptionWhileProcessing",
            "exception_code":252,"exception_name":"TOO_MANY_PARTS","query_duration_ms":10,"read_rows":0,"read_bytes":0,
            "written_rows":0,"written_bytes":0,"memory_usage":128,"tables":["demo.events"],"total_tables":1,
            "counted":{"failures":7,"runs":12},"kinds":2,"enough_kinds":1,"profile":{"SelectedParts":3}},
        {"node":"node","database":"demo","query_id":"query-2","initial_query_id":"query-0","family":"43",
            "started_us":1767322900000000,"ended_us":1767322900010000,"outcome":"ExceptionBeforeStart",
            "exception_code":60,"exception_name":"UNKNOWN_TABLE","query_duration_ms":0,"read_rows":0,"read_bytes":0,
            "written_rows":0,"written_bytes":0,"memory_usage":0,"tables":[],"total_tables":0,
            "counted":{"failures":1,"runs":1},"kinds":2,"enough_kinds":1,"profile":{}}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "exception_name": "TOO_MANY_PARTS", "counted": { "failures": 7, "runs": 12 } })
    }
}

/// The server counted both in one pass over the time of the read, however few of the failures the read itself shows.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseCountedFailures {
    #[ts(type = "number")]
    pub failures: u64,
    /// With the runs that failed.
    #[ts(type = "number")]
    pub runs: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseFailure {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub initial_query_id: String,
    pub family: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub outcome: String,
    pub exception_code: u32,
    pub exception_name: String,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub tables: Vec<String>,
    pub total_tables: u64,
    /// How often this statement ran, and how often it failed with this error. `None` if nobody counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counted: Option<ClickHouseCountedFailures>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub profile: std::collections::BTreeMap<String, u64>,
}

impl ClickHouseFailure {
    pub fn request(&self) -> ClickHouseRequestIdentity {
        ClickHouseRequestIdentity {
            node: self.node.clone(),
            database: self.database.clone(),
            query_id: self.query_id.clone(),
            started_us: self.started_us,
            ended_us: self.ended_us,
        }
    }
}

/// A failed query, with what the read counted of all failures in the same time. A kind is a statement and its error.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FailureRow {
    #[serde(flatten)]
    pub failure: ClickHouseFailure,
    pub kinds: u64,
    /// So many of the kinds are frequent enough for an incident.
    pub enough_kinds: u64,
}

impl SystemRow for ClickHouseFailure {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| vec![&mut row.query_id, &mut row.initial_query_id];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-failure-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("query_id", &self.query_id)
            .qualified("started_us", self.started_us.to_string())
            .qualified("ended_us", self.ended_us.to_string())
    }

    fn is_valid(&self) -> bool {
        valid_profile(&self.profile)
            && self.ended_us >= self.started_us
            && self.started_us > 0
            && self.exception_code > 0
            && matches!(self.outcome.as_str(), "ExceptionWhileProcessing" | "ExceptionBeforeStart")
            && self.family.parse::<u64>().is_ok()
            && self.tables.len() <= 32
            && self.total_tables >= self.tables.len() as u64
            && self.counted.is_none_or(|counted| (1..=counted.runs).contains(&counted.failures))
            && valid_key(&self.exception_name)
            && self.tables.iter().all(|t| valid_key(t))
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        for table in &mut self.tables {
            project_relation(table, &self.database);
        }
        // An unknown exception maps to the catch-all incident. Cancellation is a recognized, non-incident outcome and must
        // remain so after replay.
        if ClickHouseIncident::from_exception_name(&self.exception_name) == Some(ClickHouseIncident::RejectedQuery) {
            self.exception_name = culprit_model::REDACTED_PLACEHOLDER.into();
        }
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

/// The read gives the newest failure of each kind first, and those that are enough for an incident before the others.
impl SentRow for FailureRow {
    type Row = ClickHouseFailure;

    fn rows(sent: Vec<Self>, _: &Asked<'_>, _: &Window) -> Result<Answer<Self::Row>> {
        let kinds = sent.first().map(|row| FailureKinds { all: row.kinds, enough: row.enough_kinds });
        Ok(Answer { kinds, ..Answer::of(sent.into_iter().map(|row| row.failure).collect()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{
        ClickHouseObservation, ItsOwnWork,
        tests::{failed_insert, worth_an_incident},
    };

    #[test]
    fn an_unknown_error_is_withheld_and_the_names_and_measurements_stay() {
        let mut row = failed_insert();
        row.exception_name = "PRIVATE_CLICKHOUSE_DETAIL".into();
        let mut message = row.summary_message();
        let original = message.render();
        for detail in [&row.exception_name, &row.node, &row.query_id, &row.database] {
            assert!(original.contains(detail));
        }
        culprit_model::redact::redact_recorded_message(&mut message, &str::to_owned);
        let withheld = culprit_model::REDACTED_PLACEHOLDER;
        let expected = original.replace(&row.exception_name, withheld);
        assert_eq!(message.render(), expected);
        assert_eq!(expected.matches(withheld).count(), 1);
        let shared = message.clone();
        culprit_model::redact::redact_recorded_message(&mut message, &str::to_owned);
        assert_eq!(message, shared);
    }

    #[test]
    fn typed_native_error_families_and_user_cancellation_have_distinct_outcomes() {
        use ClickHouseIncident::*;
        let original = failed_insert();
        for (error, expected) in [
            ("MEMORY_LIMIT_EXCEEDED", Some(MemoryLimit)),
            ("TOO_MANY_PARTS", Some(PartsLimit)),
            ("TOO_MANY_SIMULTANEOUS_QUERIES", Some(ConcurrencyLimit)),
            ("SOCKET_TIMEOUT", Some(Timeout)),
            ("CANNOT_SCHEDULE_TASK", Some(TaskSchedulingFailure)),
            ("DEADLOCK_AVOIDED", Some(DeadlockAvoided)),
            ("NOT_ENOUGH_SPACE", Some(DiskSpace)),
            ("KEEPER_EXCEPTION", Some(Keeper)),
            ("QUOTA_EXCEEDED", Some(QueryLimit)),
            ("NO_ACTIVE_REPLICAS", Some(ReplicaUnavailable)),
            ("NETWORK_ERROR", Some(NetworkFailure)),
            ("TABLE_IS_READ_ONLY", Some(ReadOnlyWrite)),
            ("UNKNOWN_TABLE", Some(RejectedQuery)),
            ("QUERY_WAS_CANCELLED", None),
        ] {
            let mut point =
                ClickHouseObservation::Failure(ClickHouseFailure { exception_name: error.into(), ..original.clone() });
            assert_eq!(point.incident(), expected, "{error}");
            let own_work = expected.map_or(ItsOwnWork::No, |incident| incident.declared().words.own_work);
            assert_eq!(own_work, ItsOwnWork::No, "{error}: it only met this");
            point.redact_for_sharing(&mut Default::default()).unwrap();
            assert_eq!(point.incident(), expected, "{error}");
            let ClickHouseObservation::Failure(row) = point else { unreachable!() };
            let visible = if expected == Some(RejectedQuery) { culprit_model::REDACTED_PLACEHOLDER } else { error };
            assert_eq!(row.exception_name, visible);
        }
    }

    #[test]
    fn a_failed_query_counts_by_how_often_its_kind_ran() {
        let failed = |exception_name: &str, counted: Option<(u64, u64)>| {
            let counted = counted.map(|(failures, runs)| ClickHouseCountedFailures { failures, runs });
            let exception_name = exception_name.into();
            ClickHouseObservation::Failure(ClickHouseFailure { exception_name, counted, ..failed_insert() })
        };
        let always = Some((12_801, 12_801));
        for (counted, rows, expected) in [
            (Some((4, 4)), 4, false),
            (Some((5, 5)), 1, true),
            (Some((5, 500)), 5, true),
            (Some((5, 501)), 5, false),
            (always, 1, true),
            (always, 128, true),
            (Some((4, 4)), 128, false),
            (None, 500, false),
        ] {
            assert_eq!(
                worth_an_incident(&failed("TOO_MANY_PARTS", counted), rows),
                expected,
                "{rows} rows of {counted:?}"
            );
        }
        assert!(worth_an_incident(&failed("NOT_ENOUGH_SPACE", Some((1, 9_000))), 1), "a full disk counts once");
    }

    #[test]
    fn a_failed_query_says_how_often_its_statement_failed_and_no_count_is_impossible() {
        let failed = |failures, runs| {
            let counted = Some(ClickHouseCountedFailures { failures, runs });
            ClickHouseObservation::Failure(ClickHouseFailure { counted, ..failed_insert() })
        };
        let summary = failed(320, 12_801).summary();
        assert!(
            summary.ends_with("In the time that was read, the statement failed this way in 320 of its 12,801 runs."),
            "{summary}"
        );
        for (failures, runs, possible) in [(1, 1, true), (0, 5, false), (6, 5, false)] {
            assert_eq!(failed(failures, runs).is_valid(), possible, "{failures} of {runs}");
        }
    }
}
