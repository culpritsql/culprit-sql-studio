//! Row-level security: which tables hide or refuse rows, and by which rule.
use super::bounded_rows;
use crate::{
    catalog::{expression, object_identity, sql::expression_projection},
    row::{NativeRow, boolean, integer, invalid_data, narrow, text},
    session::{FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, source_failure},
    subject::{
        DatabaseAuthority, Identity,
        observation::{DatabaseObservation, DatabasePoint, ObservedDatabase, PointCapture},
    },
};
use culprit_model::{
    ErrorCode, GrammarProfile, Result, SourceState, StateSourceCoverage,
    catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES},
    plan::digest,
    time::ObservationWindow,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const SOURCE: &str = "security predicates";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlSecurityPredicate {
    pub policy: MssqlObjectIdentity,
    pub policy_name: String,
    pub predicate_id: u32,
    pub schema: String,
    pub table: String,
    /// `FILTER` hides rows from a read. `BLOCK` refuses a write.
    pub predicate_type: String,
    pub enabled: bool,
    pub definition: CatalogExpression,
}

impl MssqlSecurityPredicate {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.policy, self.predicate_id)).map(|bytes| digest(&bytes)).map_err(|_| invalid_data())
    }

    pub fn is_valid(&self) -> bool {
        self.policy.is_valid()
            && [&self.policy_name, &self.schema, &self.table, &self.predicate_type]
                .into_iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && self.definition.is_valid()
    }

    fn decode(row: &NativeRow, limit: usize, grammar: &GrammarProfile) -> Result<Self> {
        let predicate = Self {
            policy: object_identity(row, "policy_id", "created_without_offset")?,
            policy_name: text(row, "policy_name")?,
            predicate_id: narrow(integer(row, "predicate_id")?)?,
            schema: text(row, "schema_name")?,
            table: text(row, "table_name")?,
            predicate_type: text(row, "predicate_type")?,
            enabled: boolean(row, "is_enabled")?,
            definition: expression::decode(row, true, "definition", limit, grammar)?.ok_or_else(invalid_data)?,
        };
        predicate.is_valid().then_some(predicate).ok_or_else(invalid_data)
    }
}

fn expression_limit(budget: &CollectionBudget) -> usize {
    MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize)
}

pub fn select_sql(budget: &CollectionBudget) -> String {
    let definition = expression_projection("p.predicate_definition", "definition", expression_limit(budget));
    format!(
        r#"
SELECT TOP (@P1) DB_ID() AS database_id,policy.object_id AS policy_id,policy.name AS policy_name,
 CONVERT(varchar(40),policy.create_date,126) AS created_without_offset,p.security_predicate_id AS predicate_id,
 s.name AS schema_name,t.name AS table_name,p.predicate_type_desc AS predicate_type,policy.is_enabled,{definition}
FROM sys.security_predicates p
JOIN sys.security_policies policy ON policy.object_id=p.object_id
JOIN sys.tables t ON t.object_id=p.target_object_id
JOIN sys.schemas s ON s.schema_id=t.schema_id
ORDER BY policy.object_id,p.security_predicate_id OPTION(MAXDOP 1)
"#
    )
}

pub struct SecurityPredicateFrame {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub window: ObservationWindow,
    /// A local read targets a writable connected database.
    pub local: bool,
    pub coverage: StateSourceCoverage,
    pub predicates: Vec<MssqlSecurityPredicate>,
}

/// The predicates of the selected database.
#[derive(Clone, Copy)]
pub struct SecurityPredicatesRequest;

pub struct SecurityPredicates {
    budget: CollectionBudget,
}

impl FrozenRequest for SecurityPredicatesRequest {
    type Capture = PointCapture<SecurityPredicates>;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Self::Capture> {
        Ok(PointCapture::new(SecurityPredicates { budget }, host, port))
    }
}

#[async_trait::async_trait]
impl DatabasePoint for SecurityPredicates {
    type Rows = (StateSourceCoverage, Vec<MssqlSecurityPredicate>);
    type Frame = SecurityPredicateFrame;

    fn authority(&self) -> DatabaseAuthority {
        DatabaseAuthority::Catalog
    }

    async fn read<S: SqlServerSession>(&self, io: &mut S, database: &DatabaseObservation) -> Result<Self::Rows> {
        if !database.metadata_visible {
            return Ok((StateSourceCoverage::unavailable(SOURCE.into(), ErrorCode::PermissionDenied, None), vec![]));
        }
        database.owner.admit(io).await?;
        let most = (self.budget.max_snapshot_rows as usize).min(MAX_BUFFERED_FAMILY_ROWS);
        let rows = match bounded_rows(io, &select_sql(&self.budget), most).await {
            Ok(rows) => rows,
            Err(error) => return Ok((source_failure(SOURCE.into(), error)?, vec![])),
        };
        let engine = io.engine();
        let mut predicates = Vec::with_capacity(rows.len());
        for row in &rows {
            let predicate = MssqlSecurityPredicate::decode(row, expression_limit(&self.budget), engine.grammar())?;
            if let Identity::CatalogDatabase(owner) = &database.owner
                && owner.database_id() != predicate.policy.database_id
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            predicates.push(predicate);
        }
        Ok((StateSourceCoverage::observed(SOURCE.into(), narrow(predicates.len())?, true), predicates))
    }

    fn frame(&self, observed: &ObservedDatabase, (mut coverage, predicates): Self::Rows) -> Result<Self::Frame> {
        if !observed.metadata_visible && matches!(coverage.state, SourceState::Empty | SourceState::Collected) {
            coverage.state = SourceState::Partial;
            coverage.complete_scope = false;
            coverage.error_code = Some(ErrorCode::PermissionDenied);
        }
        Ok(SecurityPredicateFrame {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            window: observed.window.clone(),
            local: matches!(observed.owner, Identity::CatalogDatabase(_)),
            coverage,
            predicates,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn a_predicate_keeps_its_rule_and_hides_the_values_in_it() {
        let rule = "([security].[visible]([tenant],(42)))";
        let row = NativeRow::of(&[
            ("database_id", Val::Int(5)),
            ("policy_id", Val::Int(100)),
            ("policy_name", Val::Text("tenants".into())),
            ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
            ("predicate_id", Val::Int(1)),
            ("schema_name", Val::Text("dbo".into())),
            ("table_name", Val::Text("orders".into())),
            ("predicate_type", Val::Text("FILTER".into())),
            ("is_enabled", Val::Int(1)),
            ("definition_bytes", Val::Int(rule.encode_utf16().count() as i64 * 2)),
            ("definition_value", Val::Text(rule.into())),
        ]);
        let engine = crate::test_support::engine();
        let mut predicate = MssqlSecurityPredicate::decode(&row, 4096, engine.grammar()).unwrap();
        predicate.definition.redact(engine.grammar());
        let shown = serde_json::to_string(&predicate).unwrap();
        assert!(shown.contains("[visible]") && !shown.contains("42"), "{shown}");
    }
}
