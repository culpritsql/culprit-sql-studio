//! The statements that ended while the node was in a trouble, and had the most of its threads or made the most new parts.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, HEALTH, MEASURED, Question, ReadBy, Recipe, RowTime, SentRow, Servers, Statement, SystemRead,
        SystemRow, Turn,
    },
    invalid_response,
    logged::{logged_client, text_without_values},
};
use crate::evidence::{ClickHouseNodeWork, NODE_WORK_MINUTES, NodeWorkKind};
use chrono::TimeDelta;
use culprit_model::{
    NativeIdentity, Result, catalog_key,
    coverage::WhyPartial,
    hide_secrets,
    plan::{ActivityClient, DefinitionPayload},
    redact::HiddenValues,
};
use culprit_protocol::{
    DefinitionContentKind,
    declared_reads::{MaskedText, Texts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct NodeStatements;

/// So many statements with the most threads and with the most new parts are enough to name who had them.
pub(super) const MOST: u32 = 8;

impl SystemRead for NodeStatements {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.node-statements",
            words: Some(catalog_key!("provider.clickhouse.source.node_statements")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/node_statements.sql")],
            max_rows: MOST,
            // It goes over the log twice, and both times count. A statement has two rows there, so this is enough for
            // 162,500 statements: five minutes of a node with 540 a second, or its last minute with 2,700 a second. With
            // more it names nobody. ClickHouse can notice that as late as in the second pass, and then a poll pays for
            // that and the last minute.
            reach: Reach::log(650_000),
        },
        version: 1,
        asked_for: &[RecipeKind::NodeHealth],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::Last,
        asks: while_the_node_is_in_trouble,
        binds: |_, _| Ok(vec![("row_limit", MOST.to_string())]),
    };
    type Sent = NodeStatementRow;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","family":"42","by_user":"reports","application":"nightly","host":"::ffff:10.0.0.7",
            "used_database":"sales","runs":12,"threads_ms":90000,"new_parts":0,"from_us":1767322800000000,
            "until_us":1767322980000000,"all_threads_ms":120000,"all_new_parts":300,
            "statement":"SELECT count() FROM events WHERE day = 'value of a customer'","statement_complete":1,
            "statement_closed":1},
        {"node":"node","family":"43","by_user":"loader","application":"","host":"::","used_database":"demo","runs":300,
            "threads_ms":3000,"new_parts":300,"from_us":1767322800000000,"until_us":1767322980000000,
            "all_threads_ms":120000,"all_new_parts":300,"statement":"","statement_complete":0,"statement_closed":1}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "family": "42", "runs": 12, "client": { "user": "reports", "host": "10.0.0.7" } })
    }
}

/// All runs of one statement by one user. What a run did before these minutes doesn't count.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseNodeStatement {
    pub node: String,
    /// The one that it used. If it used several, the one that its session had chosen.
    pub database: String,
    pub family: String,
    /// Who sent the newest run.
    pub client: ActivityClient,
    pub from_us: i64,
    pub until_us: i64,
    pub runs: u64,
    pub work: ClickHouseNodeWork,
    /// What all statements of the same read did, also those that it doesn't show.
    pub of_all: ClickHouseNodeWork,
    pub sample: DefinitionPayload,
}

/// All runs of one statement by one user, from the log or from the list of processes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct NodeStatementRow {
    pub node: String,
    pub family: String,
    pub by_user: String,
    pub application: String,
    pub host: String,
    pub used_database: String,
    pub runs: u64,
    pub threads_ms: u64,
    pub new_parts: u64,
    pub from_us: i64,
    pub until_us: i64,
    pub all_threads_ms: u64,
    pub all_new_parts: u64,
    pub statement: String,
    pub statement_complete: u8,
    pub statement_closed: u8,
}

impl SystemRow for ClickHouseNodeStatement {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "observation/sample",
        text: |row| Some(&row.sample),
        mask: |row, grammar| row.sample.redact_for_grammar(grammar),
    }]);
    const TIME: RowTime<Self> = RowTime::OfTheNode(ClickHouseNodeStatement::fits_capture);
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        self.identity_as("clickhouse-node-statement-v1")
    }

    fn is_valid(&self) -> bool {
        self.family.parse::<u64>().is_ok()
            && self.client.is_valid()
            && self.sample.is_valid()
            && self.from_us > 0
            && self.until_us >= self.from_us
            && self.runs > 0
            && [NodeWorkKind::Threads, NodeWorkKind::NewParts]
                .iter()
                .all(|kind| kind.of(&self.work) <= kind.of(&self.of_all))
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.sample.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
        self.client.hide_secrets();
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

impl ClickHouseNodeStatement {
    pub(super) fn identity_as(&self, name: &str) -> NativeIdentity {
        let identity = NativeIdentity::new(name)
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("family", &self.family)
            .qualified("until", self.until_us.to_string());
        match &self.client.user {
            Some(user) => identity.qualified("user", &**user),
            None => identity,
        }
    }

    /// Its last run ended, or still ran, in the minutes before the capture or while it was taken.
    pub(super) fn fits_capture(&self, observed_from: &str, observed_until: &str) -> bool {
        let at = |clock| culprit_model::parse_utc_instant(clock).ok();
        let (Some(from), Some(until)) = (at(observed_from), at(observed_until)) else { return false };
        let since = from - TimeDelta::minutes(i64::from(NODE_WORK_MINUTES));
        (since.timestamp_micros()..=until.timestamp_micros()).contains(&self.until_us)
    }
}

/// A node in trouble is asked who was at work. A quiet one isn't asked.
pub(super) fn while_the_node_is_in_trouble(asked: &Asked<'_>) -> Question {
    if asked.found().any(|row| row.asks_for_work().is_some()) {
        Question::about(asked.window.at_most(TimeDelta::minutes(i64::from(NODE_WORK_MINUTES))))
    } else {
        Question::NotAsked
    }
}

impl NodeStatementRow {
    fn statement(self) -> ClickHouseNodeStatement {
        ClickHouseNodeStatement {
            node: self.node,
            database: self.used_database,
            family: self.family,
            client: logged_client(&self.by_user, &self.application, &self.host),
            from_us: self.from_us,
            until_us: self.until_us,
            runs: self.runs,
            work: ClickHouseNodeWork { threads_ms: self.threads_ms, new_parts: self.new_parts },
            of_all: ClickHouseNodeWork { threads_ms: self.all_threads_ms, new_parts: self.all_new_parts },
            sample: text_without_values(&self.statement, self.statement_complete, self.statement_closed),
        }
    }
}

impl SentRow for NodeStatementRow {
    type Row = ClickHouseNodeStatement;

    fn rows(sent: Vec<Self>, asked: &Asked<'_>, _: &Window) -> Result<Answer<Self::Row>> {
        if sent.iter().any(|row| row.node != asked.owner.node) {
            return Err(invalid_response());
        }
        // The server's list shows a statement that is about to end without its database. It can have run for an hour, so
        // the answer says that one is missing.
        let (rows, unknown): (Vec<_>, Vec<_>) = sent.into_iter().partition(|row| !row.used_database.is_empty());
        let part = (!unknown.is_empty()).then_some(WhyPartial::NotUnderstood);
        Ok(Answer { part, ..Answer::of(rows.into_iter().map(Self::statement).collect()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::ClickHouseObservation;
    use crate::reads::declaration::is_valid;
    use crate::test_capture::{exchanged_text, node_statement, too_long_a_name};

    #[test]
    fn a_statement_at_work_with_one_wrong_part_is_refused_whichever_it_is() {
        let ClickHouseObservation::NodeStatement(row) = node_statement(1, "etl", [40, 2], [40, 2]) else {
            unreachable!()
        };
        assert!(is_valid(&row), "it had all of the work");
        let wrong: [fn(&mut ClickHouseNodeStatement); 9] = [
            |row| row.family = "no number".into(),
            |row| row.client = too_long_a_name(),
            |row| row.sample = exchanged_text(),
            |row| row.from_us = 0,
            |row| row.until_us = row.from_us - 1,
            |row| row.runs = 0,
            |row| row.work.threads_ms += 1,
            |row| row.work.new_parts += 1,
            |row| row.of_all = ClickHouseNodeWork::default(),
        ];
        for (number, spoil) in wrong.into_iter().enumerate() {
            let mut row = row.clone();
            spoil(&mut row);
            assert!(!is_valid(&row), "wrong part {number}");
        }
    }

    #[test]
    fn a_statement_at_work_ended_in_the_five_minutes_before_the_look_or_while_it_was_taken() {
        let ClickHouseObservation::NodeStatement(row) = node_statement(1, "etl", [40, 2], [40, 2]) else {
            unreachable!()
        };
        let (from, until) = ("2026-01-02T03:04:00Z", "2026-01-02T03:04:02Z");
        let from_us = culprit_model::parse_utc_instant(from).unwrap().timestamp_micros();
        let fits = |after_us: i64| {
            ClickHouseNodeStatement { until_us: from_us + after_us, ..row.clone() }.fits_capture(from, until)
        };
        let five_minutes = 5 * 60 * 1_000_000;
        assert_eq!([-five_minutes, 0, 2_000_000].map(fits), [true; 3]);
        assert_eq!([-five_minutes - 1, 2_000_001].map(fits), [false; 2]);
    }
}
