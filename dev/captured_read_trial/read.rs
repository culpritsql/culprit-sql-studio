//! Row-level security: which tables hide or refuse rows, and by which rule.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::{
    capture_recipes::{CaptureLimit, limits},
    catalog::{EDITIONS, expression, object_identity, sql::expression_projection},
    dataset::DatabaseAnalysis,
    reads::{
        Asked, Cost, DatasetRead, DeclaredRecipe, Found, MaskedText, OnStandby, PointRead, Process, Proof, ReadId,
        ReadRow, Recipe, Repeats, Saved, Shared, Texts, WithoutRights, one_statement,
    },
    rights,
    row::{NativeRow, RowError, boolean, code, invalid_data, text},
    safety::{Admission, DeclaredSql, Owner},
    session::SqlServerSession,
    subject::DatabaseAuthority,
};
use culprit_model::{
    GrammarProfile, MeasurementScope, Result,
    catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES},
    derived_diagnosis::EvidenceUse,
    plan::digest,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{
    CollectionBudget, DefinitionContentKind, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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

impl ReadRow for MssqlSecurityPredicate {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Expression,
        at: "definition/payload",
        text: |predicate| Some(&predicate.definition.payload),
        mask: |predicate, grammar| predicate.definition.redact(grammar),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.policy, self.predicate_id)).map(|bytes| digest(&bytes)).map_err(|_| invalid_data())
    }

    fn is_valid(&self) -> bool {
        self.policy.is_valid()
            && [&self.policy_name, &self.schema, &self.table, &self.predicate_type]
                .into_iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && self.definition.is_valid()
    }
}

pub struct SecurityPredicates;

impl DeclaredRecipe for SecurityPredicates {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.security-predicates"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::Source(limits::catalog),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, budget| Ok(vec![sql(longest(budget))]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&["sys.security_predicates"], vec![recorded()])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "policy_name": "tenants", "table": "orders", "predicate_type": "FILTER" })
    }
}

impl DatasetRead for SecurityPredicates {
    type Row = MssqlSecurityPredicate;
    const SAVED: Saved =
        Saved { source: "security-predicates", capture: "security-predicate-state", process: Process::IfKnown };
    // After somebody switched a policy on, every statement on its tables has a filter that its text doesn't show.
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

#[async_trait::async_trait]
impl PointRead for SecurityPredicates {
    const PROOF: Proof = Proof::Database(DatabaseAuthority::Catalog);
    async fn rows<S: SqlServerSession>(io: &mut S, asked: &Asked<'_>) -> Result<Option<Found<MssqlSecurityPredicate>>> {
        let (longest, engine) = (longest(asked.budget()), io.engine());
        one_statement(io, asked, &sql(longest), |row| decode(row, longest, engine.grammar())).await
    }
}

fn longest(budget: &CollectionBudget) -> usize {
    MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize)
}

fn sql(longest: usize) -> String {
    let definition = expression_projection("p.predicate_definition", "definition", longest);
    format!(
        r#"SELECT /* culprit */ TOP (@P1) DB_ID() AS database_id,policy.object_id AS policy_id,policy.name AS policy_name,
 CONVERT(varchar(40),policy.create_date,126) AS created_without_offset,p.security_predicate_id AS predicate_id,
 s.name AS schema_name,t.name AS table_name,p.predicate_type_desc AS predicate_type,policy.is_enabled,{definition}
FROM sys.security_predicates p
JOIN sys.security_policies policy ON policy.object_id=p.object_id
JOIN sys.tables t ON t.object_id=p.target_object_id
JOIN sys.schemas s ON s.schema_id=t.schema_id
ORDER BY policy.object_id,p.security_predicate_id OPTION(MAXDOP 1)"#
    )
}

fn decode(row: &NativeRow, longest: usize, grammar: &GrammarProfile) -> Result<MssqlSecurityPredicate, RowError> {
    let predicate = MssqlSecurityPredicate {
        policy: object_identity(row, "policy_id", "created_without_offset")?,
        policy_name: text(row, "policy_name")?,
        predicate_id: code(row, "predicate_id")?,
        schema: text(row, "schema_name")?,
        table: text(row, "table_name")?,
        predicate_type: text(row, "predicate_type")?,
        enabled: boolean(row, "is_enabled")?,
        definition: expression::decode(row, true, "definition", longest, grammar)?.ok_or_else(invalid_data)?,
    };
    if !predicate.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(predicate)
}

/// What the server answered.
#[cfg(any(test, feature = "native-test-support"))]
fn recorded() -> NativeRow {
    use crate::row::Val;
    let rule = format!("([security].[visible]([tenant],N'{CUSTOMER_VALUE}'))");
    NativeRow::of(&[
        ("database_id", Val::Int(crate::reads::RECORDED_DATABASE)),
        ("policy_id", Val::Int(100)),
        ("policy_name", Val::Text("tenants".into())),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("predicate_id", Val::Int(1)),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("orders".into())),
        ("predicate_type", Val::Text("FILTER".into())),
        ("is_enabled", Val::Int(1)),
        ("definition_bytes", Val::Int(rule.encode_utf16().count() as i64 * 2)),
        ("definition_value", Val::Text(rule)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{Val, replace};

    #[test]
    fn a_rule_that_is_too_long_leaves_its_predicate_without_it() {
        let engine = crate::test_support::engine();
        let read = |row: &NativeRow, longest| decode(row, longest, engine.grammar());
        let whole = read(&recorded(), 4096).unwrap();
        assert!(whole.definition.native_sha256.is_some());
        let longer = replace(&recorded(), &[("definition_value", Val::Null)]);
        let cut = read(&longer, 8).unwrap();
        assert!(cut.definition.native_sha256.is_none());
        assert_eq!(cut.key().unwrap(), whole.key().unwrap());
        let nameless = replace(&recorded(), &[("policy_name", Val::Text(String::new()))]);
        assert!(read(&nameless, 4096).is_err());
    }
}
