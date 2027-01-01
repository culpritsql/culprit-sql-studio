//! One execution that the log of queries has kept.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, EXPLAINS_AN_INCIDENT, MEASURED, ReadBy, Recipe, Recorded, RowTime, SentRow, Servers, Statement,
        SystemRead, SystemRow, Turn, whole_time,
    },
    invalid_response,
    logged::{logged_client, text_without_values},
    parameter,
};
use crate::evidence::{ClickHouseInvestigation, ClickHouseRequestIdentity, valid_clickhouse_endpoint, valid_profile};
use chrono::{DateTime, Utc};
use culprit_model::{
    NativeIdentity, Result, catalog_key,
    ids::valid_evidence_key as valid_key,
    plan::{ActivityClient, DefinitionPayload},
    redact::HiddenValues,
};
use culprit_protocol::{
    CollectionStop, DefinitionContentKind,
    declared_reads::{MaskedText, Texts},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

pub struct RecordedExecution;

impl SystemRead for RecordedExecution {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.execution",
            words: Some(catalog_key!("provider.clickhouse.source.execution")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/execution.sql")],
            max_rows: 1,
            reach: Reach::one_query(15_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::RecordedExecution],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::Kept,
        asks: whole_time,
        binds: |asked, _| {
            let Recorded { focus, .. } = asked.recorded.ok_or_else(invalid_response)?;
            let [began, ended] = focus.times();
            Ok(vec![
                ("query_id", focus.request.query_id.clone()),
                ("started_from", parameter(timestamp(*began.start())?)),
                ("started_until", parameter(timestamp(*began.end())?)),
                ("ended_from", parameter(timestamp(*ended.start())?)),
                ("ended_until", parameter(timestamp(*ended.end())?)),
            ])
        },
    };
    type Sent = ExecutionRow;
    const READ_BY: ReadBy = EXPLAINS_AN_INCIDENT;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","query_id":"query-1","initial_query_id":"query-1","outcome":"ExceptionWhileProcessing",
            "family":"42","started_us":1767322900000000,"ended_us":1767322900010000,"query_duration_ms":10,"read_rows":0,
            "read_bytes":0,"written_rows":0,"written_bytes":0,"result_rows":0,"memory_usage":128,"exception_code":252,
            "exception_name":"TOO_MANY_PARTS","endpoint":"checkout","tables":["demo.events"],
            "profile":{"SelectedParts":3},"user":"loader","application":"nightly","host":"::ffff:10.0.0.7",
            "statement":"INSERT INTO events SELECT 'value of a customer'","statement_complete":1,"statement_closed":1}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "outcome": "ExceptionWhileProcessing", "exception_code": 252, "endpoint": "checkout" })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseExecution {
    /// At most 32 table names from this exact terminal query log record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// Exact application label selected in the source connection's explicit allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub endpoint: Option<String>,
    pub focus: ClickHouseRequestIdentity,
    pub family: String,
    /// Who ran it. Only the answer about this one run says it, and not the example of a family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub client: Option<ActivityClient>,
    /// Its text, which only that answer has, too. The server has taken the values out of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<DefinitionPayload>,
    pub outcome: String,
    pub exception_code: u32,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub profile: std::collections::BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ExecutionRow {
    pub endpoint: Option<String>,
    pub node: String,
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub family: String,
    pub outcome: String,
    pub exception_code: u32,
    pub exception_name: String,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub profile: BTreeMap<String, u64>,
    pub tables: Vec<String>,
    pub user: String,
    /// What the client calls itself.
    pub application: String,
    /// Its host, or its address if it didn't say the host.
    pub host: String,
    /// Without its values, and nothing if the server can't read it to its end. There it wouldn't know what a value is.
    pub statement: String,
    pub statement_complete: u8,
    pub statement_closed: u8,
}

impl ExecutionRow {
    pub(super) fn observation(self, asked: &ClickHouseInvestigation) -> Result<ClickHouseExecution> {
        let focus = ClickHouseRequestIdentity {
            node: self.node,
            database: asked.request.database.clone(),
            query_id: self.query_id,
            started_us: self.started_us,
            ended_us: self.ended_us,
        };
        if !asked.is_about(&focus) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let client = logged_client(&self.user, &self.application, &self.host);
        let point = ClickHouseExecution {
            focus,
            client: Some(client),
            statement: Some(text_without_values(&self.statement, self.statement_complete, self.statement_closed)),
            tables: self.tables,
            endpoint: self.endpoint,
            family: self.family,
            outcome: self.outcome,
            exception_code: self.exception_code,
            query_duration_ms: self.query_duration_ms,
            read_rows: self.read_rows,
            read_bytes: self.read_bytes,
            written_rows: self.written_rows,
            written_bytes: self.written_bytes,
            memory_usage: self.memory_usage,
            profile: self.profile,
        };
        if !point.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(point)
    }
}

impl ClickHouseExecution {
    pub fn is_valid(&self) -> bool {
        self.tables.len() <= 32
            && self.tables.iter().all(|name| valid_key(name))
            && self.endpoint.as_deref().is_none_or(valid_clickhouse_endpoint)
            && self.focus.is_valid()
            && self.family.parse::<u64>().is_ok()
            && self.client.as_ref().is_none_or(ActivityClient::is_valid)
            && match self.outcome.as_str() {
                "QueryFinish" => self.exception_code == 0,
                "ExceptionBeforeStart" | "ExceptionWhileProcessing" => self.exception_code > 0,
                _ => false,
            }
            && valid_profile(&self.profile)
    }
}

impl SystemRow for ClickHouseExecution {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "observation/statement",
        text: |row| row.statement.as_ref(),
        mask: |row, _| row.redact_statement(),
    }]);
    const TIME: RowTime<Self> = RowTime::OfTheExecution(|row, focus, _, _| focus.is_about(&row.focus));
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        self.focus.identity()
    }

    fn is_valid(&self) -> bool {
        ClickHouseExecution::is_valid(self)
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.redact_for_sharing();
    }
}

impl SentRow for ExecutionRow {
    type Row = ClickHouseExecution;

    fn rows(sent: Vec<Self>, asked: &Asked<'_>, _: &Window) -> Result<Answer<Self::Row>> {
        let Recorded { focus, .. } = asked.recorded.ok_or_else(invalid_response)?;
        let rows = sent.into_iter().map(|row| row.observation(focus));
        rows.collect::<Result<_>>().map(Answer::of)
    }
}

/// A clock of the log, in microseconds.
pub(super) fn timestamp(us: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_micros(us).ok_or_else(invalid_response)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::tests::failed_insert;
    use crate::reads::{
        declaration::is_valid,
        failures::ClickHouseFailure,
        tests::{example, recorded_insert},
    };
    use culprit_model::plan::{ActivityClient, DefinitionPayload};

    #[test]
    fn a_row_of_another_execution_is_refused() {
        let [row] = example::<RecordedExecution>().try_into().unwrap();
        let request = ClickHouseRequestIdentity {
            node: row.node.clone(),
            database: "demo".into(),
            query_id: row.query_id.clone(),
            started_us: row.started_us,
            ended_us: row.ended_us,
        };
        let about = |request| ClickHouseInvestigation { request, ..recorded_insert() };
        assert!(is_valid(&row.clone().observation(&about(request.clone())).unwrap()));
        let other = ClickHouseRequestIdentity { ended_us: request.ended_us + 1, ..request };
        let refused = row.observation(&about(other)).unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    }

    pub(crate) fn finished_run(failure: &ClickHouseFailure) -> ClickHouseExecution {
        ClickHouseExecution {
            focus: failure.request(),
            tables: vec!["private.events_db.events".into(), "unrelated_db.checkout".into()],
            endpoint: Some("private_endpoint".into()),
            family: failure.family.clone(),
            client: Some(ActivityClient {
                user: Some("shop".into()),
                application: Some("checkout password=hunter2".into()),
                host: None,
            }),
            statement: Some(DefinitionPayload::for_native_display("SELECT * FROM checkout WHERE id = 41".into())),
            outcome: "QueryFinish".into(),
            exception_code: 0,
            query_duration_ms: 500,
            read_rows: 13,
            read_bytes: 4096,
            written_rows: 0,
            written_bytes: 0,
            memory_usage: 512,
            profile: Default::default(),
        }
    }

    #[test]
    fn a_run_with_one_wrong_part_is_refused_whichever_it_is() {
        let run = finished_run(&failed_insert());
        assert!(run.is_valid());
        let wrong: [fn(&mut ClickHouseExecution); 5] = [
            |run| run.tables = vec![String::new()],
            |run| run.endpoint = Some("no label".into()),
            |run| run.family = "no number".into(),
            |run| run.outcome = "QueryStart".into(),
            |run| run.exception_code = 252,
        ];
        for (number, spoil) in wrong.into_iter().enumerate() {
            let mut run = run.clone();
            spoil(&mut run);
            assert!(!run.is_valid(), "wrong part {number}");
        }
    }
}
