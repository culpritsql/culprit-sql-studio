//! The statements that sessions keep prepared: which thread has each, how often it ran and how long that took.
use crate::{
    invalid,
    own_scans::ServerAnalysis,
    reads::{
        Approval, DatasetRead, DeclaredRecipe, Flavor, Found, MaskedText, OnStandby, PointRead, ReadId, ReadRow,
        Recipe, Repeats, Saved, Shared, Texts, at_most,
        capture::{recipes::rights::INSTRUMENTS, resources::unsupported},
        native::{
            self,
            instance::{Identity, Platform},
        },
        one_statement,
        session::{QueryRead, Rec},
    },
};
use culprit_model::{
    Counter, EngineOwners, MeasurementScope, ObservationBounds, Result, SharedResourceIdentity,
    derived_diagnosis::EvidenceUse,
    plan::{DefinitionPayload, digest},
};
use culprit_protocol::{DefinitionContentKind, RecipePurpose, saved_scan::ScanUse};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Those that ran longest come first.
const QUERY: &str = "SELECT STATEMENT_ID AS statement_id, OWNER_THREAD_ID AS thread_id, SQL_TEXT AS sql_text,
 COUNT_EXECUTE AS executions, SUM_TIMER_EXECUTE DIV 1000 AS execution_ns
 FROM performance_schema.prepared_statements_instances ORDER BY SUM_TIMER_EXECUTE DESC LIMIT ?";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlPreparedStatement {
    pub statement_id: String,
    pub thread_id: String,
    pub sql: DefinitionPayload,
    pub executions: Counter,
    pub execution_ns: Counter,
}

impl ReadRow for MysqlPreparedStatement {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "sql",
        text: |statement| Some(&statement.sql),
        mask: |statement, grammar| statement.sql.redact_for_grammar(grammar),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    /// Each session counts its own statements.
    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.thread_id, &self.statement_id)).map(|bytes| digest(&bytes)).map_err(|_| invalid())
    }

    fn is_valid(&self) -> bool {
        [&self.statement_id, &self.thread_id].iter().all(|id| id.parse::<u64>().is_ok()) && self.sql.is_valid()
    }
}

pub struct PreparedStatements;

impl DeclaredRecipe for PreparedStatements {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.prepared-statements"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::EverySeconds(3600),
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: at_most::<1_000>,
        statements: |_| Ok(vec![QUERY.into()]),
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let statement = |thread: u64, sql: &str| {
            [
                ("statement_id", 1u64.into()),
                ("thread_id", thread.into()),
                ("sql_text", sql.into()),
                ("executions", 3u64.into()),
                ("execution_ns", 1_200u64.into()),
            ]
        };
        let statements = [
            statement(41, "SELECT * FROM orders WHERE customer = 'value of a customer' AND id = ?"),
            statement(42, "SELECT 1"),
        ];
        crate::reads::Recording::of_both(|server| server.says(QUERY, statements.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "statement_id": "1", "thread_id": "41", "execution_ns": "1200" })
    }
}

impl DatasetRead for PreparedStatements {
    type Row = MysqlPreparedStatement;
    const SAVED: Saved =
        Saved { source: "performance_schema.prepared_statements_instances", capture: "mysql-prepared-statements" };
    // It names a statement that the list of digests has lost.
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);
}

impl PointRead for PreparedStatements {
    type Proof = Identity;
    const PRODUCTS: &'static [Flavor] = &[Flavor::Mysql, Flavor::Mariadb];

    fn require(platform: &Platform) -> Result<()> {
        platform.performance_schema.then_some(()).ok_or_else(unsupported)
    }

    async fn rows(reader: &mut impl QueryRead, _: &Identity, limit: usize) -> Result<Found<MysqlPreparedStatement>> {
        one_statement(reader, QUERY, limit, decode).await
    }

    fn belongs(_: &MysqlPreparedStatement, _: &SharedResourceIdentity, _: &ObservationBounds) -> bool {
        true
    }
}

fn decode(row: &Rec) -> Result<MysqlPreparedStatement> {
    let count = |field| native::integer(row, field);
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    Ok(MysqlPreparedStatement {
        statement_id: count("statement_id")?.to_string(),
        thread_id: count("thread_id")?.to_string(),
        sql: DefinitionPayload::sql_with_grammar(&native::text(row, "sql_text")?, grammar),
        executions: Counter::new(count("executions")?),
        execution_ns: Counter::new(count("execution_ns")?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_sessions_can_prepare_the_same_statement() {
        let statement = |thread: u64| {
            let row = [
                ("statement_id", 1u64.into()),
                ("thread_id", thread.into()),
                ("sql_text", "SELECT 1".into()),
                ("executions", 3u64.into()),
                ("execution_ns", 1_200u64.into()),
            ];
            decode(&Rec::from_values(row.into())).unwrap()
        };
        assert!(statement(7).is_valid());
        assert_ne!(statement(7).key().unwrap(), statement(8).key().unwrap());
    }
}
