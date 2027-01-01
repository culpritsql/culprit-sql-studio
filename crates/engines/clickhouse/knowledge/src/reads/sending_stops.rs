//! Who stopped the sending of a distributed table. The queue says that it's stopped, and only the log of queries has the
//! statement.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, HEALTH, MEASURED, Question, ReadBy, Recipe, RowTime, SentRow, Servers, Statement, SystemRead,
        SystemRow, Turn, is_valid,
    },
    distribution_queue::DistributionQueue,
    invalid_response,
    logged::{logged_client, text_without_values},
};
use crate::evidence::{ClickHouseIncident, ClickHouseObservation};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{
    NativeIdentity, Result, catalog_key,
    coverage::WhyPartial,
    hide_secrets,
    ids::valid_evidence_key as valid_key,
    plan::{ActivityClient, DefinitionPayload},
    redact::HiddenValues,
};
use culprit_protocol::{
    DefinitionContentKind,
    declared_reads::{MaskedText, Texts},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// ClickHouse forgets a stop when it restarts. Few keep their log of queries for longer than this.
const LOOKS_BACK: TimeDelta = TimeDelta::days(7);
/// One for each table that the list of queues can have.
const MOST: u32 = DistributionQueue::RECIPE.statement.max_rows;

pub struct SendingStops;

impl SystemRead for SendingStops {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.sending-stops",
            words: Some(catalog_key!("provider.clickhouse.source.sending_stops")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/sending_stops.sql")],
            max_rows: MOST,
            reach: Reach::log(30_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::Last,
        asks: while_a_table_is_stopped,
        binds: |_, _| Ok(vec![("row_limit", MOST.to_string())]),
    };
    type Sent = SendingStopRow;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","is_read":1,"of_table":"everywhere","is_stop":1,"query_id":"query-7","family":"77",
            "started_us":1767322900000000,"ended_us":1767322900010000,"by_user":"operator","application":"console",
            "host":"::ffff:10.0.0.9","statement":"SYSTEM STOP DISTRIBUTED SENDS everywhere","statement_complete":1,
            "statement_closed":1},
        {"node":"node","is_read":1,"of_table":"","is_stop":1,"query_id":"query-6","family":"78",
            "started_us":1767322800000000,"ended_us":1767322800010000,"by_user":"operator","application":"console",
            "host":"::","statement":"SYSTEM STOP DISTRIBUTED SENDS","statement_complete":1,"statement_closed":1}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "everywhere", "query_id": "query-7", "client": { "user": "operator" } })
    }
}

/// The newest statement about the sending of one table, if it stopped it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseSendingStop {
    pub node: String,
    /// The one of the table.
    pub database: String,
    pub table: String,
    /// The client chooses it. Absent if it's nothing that a report can show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_id: Option<String>,
    pub started_us: i64,
    pub ended_us: i64,
    pub family: String,
    pub client: ActivityClient,
    pub sample: DefinitionPayload,
}

/// The newest statement that stopped or started the sending of one table.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct SendingStopRow {
    pub node: String,
    /// 0 if it mentions the sending of distributed tables and nobody could read all of its text.
    pub is_read: u8,
    /// Empty if it's about every table of the server.
    pub of_table: String,
    pub is_stop: u8,
    pub query_id: String,
    pub family: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub by_user: String,
    pub application: String,
    pub host: String,
    pub statement: String,
    pub statement_complete: u8,
    pub statement_closed: u8,
}

impl SystemRow for ClickHouseSendingStop {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "observation/sample",
        text: |row| Some(&row.sample),
        mask: |row, grammar| row.sample.redact_for_grammar(grammar),
    }]);
    const TIME: RowTime<Self> = RowTime::Before(|row, from| {
        culprit_model::parse_utc_instant(from).is_ok_and(|clock| row.ended_us < clock.timestamp_micros())
    });
    const SHOWN: &'static [&'static str] = &["table"];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-sending-stop-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("start", self.started_us.to_string())
            .qualified("end", self.ended_us.to_string())
    }

    fn is_valid(&self) -> bool {
        valid_key(&self.table)
            && self.query_id.as_deref().is_none_or(valid_key)
            && self.started_us > 0
            && self.ended_us >= self.started_us
            && DateTime::<Utc>::from_timestamp_micros(self.ended_us).is_some()
            && self.family.parse::<u64>().is_ok()
            && self.client.is_valid()
            && self.sample.is_valid()
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.sample.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
        self.client.hide_secrets();
        hide_secrets(self.query_id.as_mut());
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

impl ClickHouseObservation {
    /// The table whose rows somebody keeps from going out.
    pub(crate) fn stopped_table(&self) -> Option<&str> {
        match self {
            Self::DistributedQueue(row) if self.incident() == Some(ClickHouseIncident::DistributedSendBlocked) => {
                Some(&row.table)
            }
            _ => None,
        }
    }
}

/// A database without a stopped table isn't asked.
fn while_a_table_is_stopped(asked: &Asked<'_>) -> Question {
    if stopped_tables(asked).is_empty() {
        return Question::NotAsked;
    }
    let end = asked.window.end;
    let looks_back = LOOKS_BACK.min(TimeDelta::seconds(i64::from(asked.owner.uptime_s)));
    Question::about(Window { start: end - looks_back, end })
}

fn stopped_tables<'a>(asked: &Asked<'a>) -> BTreeSet<&'a str> {
    asked.found().filter_map(|row| row.stopped_table()).collect()
}

impl SendingStopRow {
    /// `None` if a part is wrong without which it names nobody.
    pub(super) fn stop(&self, database: &str, table: &str) -> Option<ClickHouseSendingStop> {
        let stop = ClickHouseSendingStop {
            node: self.node.clone(),
            database: database.into(),
            table: table.into(),
            // The client chooses it, so it can be anything.
            query_id: Some(self.query_id.clone()).filter(|id| valid_key(id)),
            started_us: self.started_us,
            ended_us: self.ended_us,
            family: self.family.clone(),
            client: logged_client(&self.by_user, &self.application, &self.host),
            sample: text_without_values(&self.statement, self.statement_complete, self.statement_closed),
        };
        is_valid(&stop).then_some(stop)
    }
}

/// The answer has the newest statement about each table, the newest one about all of them, and the newest one that nobody
/// could read. That one can be about any table, so it hides who stopped those whose own statement is older.
impl SentRow for SendingStopRow {
    type Row = ClickHouseSendingStop;

    fn rows(sent: Vec<Self>, asked: &Asked<'_>, _: &Window) -> Result<Answer<Self::Row>> {
        if sent.iter().any(|row| row.node != asked.owner.node) {
            return Err(invalid_response());
        }
        let about = |table: &str| sent.iter().find(|row| row.is_read != 0 && row.of_table == table);
        let not_understood = sent.iter().find(|row| row.is_read == 0).map(|row| row.ended_us);
        let mut stops = Vec::new();
        let mut lacks_one = false;
        for table in stopped_tables(asked) {
            let row = [about(table), about("")].into_iter().flatten().max_by_key(|row| row.ended_us);
            if not_understood.is_some_and(|at| row.is_none_or(|row| row.ended_us <= at)) {
                lacks_one = true;
            } else if let Some(row) = row.filter(|row| row.is_stop != 0) {
                let stop = row.stop(&asked.owner.database, table);
                lacks_one |= stop.is_none();
                stops.extend(stop);
            }
        }
        Ok(Answer { part: lacks_one.then_some(WhyPartial::NotUnderstood), ..Answer::of(stops) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::ClickHouseObservation;
    use crate::reads::declaration::is_valid;
    use crate::test_capture::{exchanged_text, sending_stop, too_long_a_name};

    #[test]
    fn a_stop_with_one_wrong_part_is_refused_whichever_it_is() {
        let ClickHouseObservation::SendingStop(row) = sending_stop("events", "ops") else { unreachable!() };
        assert!(is_valid(&row));
        assert!(is_valid(&ClickHouseSendingStop { query_id: None, ..row.clone() }), "it still says who it was");
        let wrong: [fn(&mut ClickHouseSendingStop); 8] = [
            |row| row.query_id = Some(String::new()),
            |row| row.node.clear(),
            |row| row.started_us = 0,
            |row| row.ended_us = row.started_us - 1,
            |row| row.table.clear(),
            |row| row.family = "no number".into(),
            |row| row.client = too_long_a_name(),
            |row| row.sample = exchanged_text(),
        ];
        for (number, spoil) in wrong.into_iter().enumerate() {
            let mut row = row.clone();
            spoil(&mut row);
            assert!(!is_valid(&row), "wrong part {number}");
        }
    }
}
