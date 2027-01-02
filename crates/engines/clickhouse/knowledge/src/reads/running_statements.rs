//! The statements that still run while the node is in a trouble. The log doesn't have them yet.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, HEALTH, MEASURED, ReadBy, Recipe, RowTime, SentRow, Servers, Statement, SystemRead, SystemRow,
        Turn,
    },
    node_statements::{ClickHouseNodeStatement, MOST, NodeStatementRow, while_the_node_is_in_trouble},
};
use culprit_model::{NativeIdentity, Result, catalog_key, redact::HiddenValues};
use culprit_protocol::{
    DefinitionContentKind,
    declared_reads::{MaskedText, Texts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct RunningStatements;

impl SystemRead for RunningStatements {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.processes.node-statements",
            words: Some(catalog_key!("provider.clickhouse.source.running_statements")),
            delivers: &[],
            right: "SELECT ON system.processes",
            sql: &[include_str!("sql/running_statements.sql")],
            max_rows: MOST,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::NodeHealth],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::Last,
        asks: while_the_node_is_in_trouble,
        binds: |_, _| Ok(vec![("row_limit", MOST.to_string())]),
    };
    type Sent = RunningStatementRow;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","family":"44","by_user":"reports","application":"dashboard","host":"reports.example.test",
            "used_database":"sales","runs":1,"threads_ms":240000,"new_parts":0,"from_us":1767321000000000,
            "until_us":1767323040000000,"all_threads_ms":241000,"all_new_parts":1,
            "statement":"SELECT sum(price) FROM orders WHERE buyer = 'value of a customer'","statement_complete":1,
            "statement_closed":1},
        {"node":"node","family":"45","by_user":"loader","application":"","host":"::","used_database":"demo","runs":2,
            "threads_ms":1000,"new_parts":1,"from_us":1767323039000000,"until_us":1767323040000000,
            "all_threads_ms":241000,"all_new_parts":1,"statement":"","statement_complete":0,"statement_closed":1}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "family": "44", "runs": 1, "client": { "user": "reports", "application": "dashboard" } })
    }
}

/// A statement like those of the log, that still ran.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(transparent)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseRunningStatement(pub ClickHouseNodeStatement);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunningStatementRow(pub NodeStatementRow);

impl SystemRow for ClickHouseRunningStatement {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "observation/sample",
        text: |row| Some(&row.0.sample),
        mask: |row, grammar| row.0.sample.redact_for_grammar(grammar),
    }]);
    const TIME: RowTime<Self> = RowTime::OfTheNode(|row, from, until| row.0.fits_capture(from, until));
    const SHOWN: &'static [&'static str] = <ClickHouseNodeStatement as SystemRow>::SHOWN;
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        self.0.identity_as("clickhouse-running-statement-v1")
    }

    fn is_valid(&self) -> bool {
        SystemRow::is_valid(&self.0)
    }

    fn hide(&mut self, hidden: &mut HiddenValues) {
        self.0.hide(hidden);
    }
}

impl SentRow for RunningStatementRow {
    type Row = ClickHouseRunningStatement;

    fn rows(sent: Vec<Self>, asked: &Asked<'_>, time: &Window) -> Result<Answer<Self::Row>> {
        let Answer { rows, part, kinds } =
            NodeStatementRow::rows(sent.into_iter().map(|Self(row)| row).collect(), asked, time)?;
        Ok(Answer { rows: rows.into_iter().map(ClickHouseRunningStatement).collect(), part, kinds })
    }
}
