//! Row-level security: which policies hide or refuse the rows of a table, and by which rule.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    family::{
        declared::Recipe,
        rights::OPEN,
        row_helpers::{flag_strict, integer, list, text},
    },
    instance::Metadata,
    own_scans::DatabaseAnalysis,
    reads::declaration::{DeclaredRecipe, ListRead, PAGES},
};
use culprit_model::{
    EngineOwners, GrammarProfile, MeasurementScope, Result,
    catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES},
    derived_diagnosis::EvidenceUse,
    error_detail::CollectionStop,
    locate_error,
    plan::digest,
};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::declared_reads::test_support::CUSTOMER_VALUE;
use culprit_protocol::{
    DefinitionContentKind, RecipePurpose,
    declared_reads::{Approval, MaskedText, OnStandby, ReadId, ReadRow, Repeats, Shared, Texts},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{LIST_SEPARATOR, Row},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(deny_unknown_fields)]
pub struct PostgresRowPolicy {
    pub database_oid: String,
    pub policy_oid: String,
    pub name: String,
    pub schema: String,
    pub table: String,
    pub command: String,
    /// A restrictive policy takes rows away from what the permissive ones allow.
    pub permissive: bool,
    pub roles: Vec<String>,
    /// Which rows a statement sees.
    pub visible: Option<CatalogExpression>,
    /// Which rows a statement may write.
    pub written: Option<CatalogExpression>,
}

impl ReadRow for PostgresRowPolicy {
    const TEXTS: Texts<Self> = Texts::Masked(&[
        MaskedText {
            kind: DefinitionContentKind::Expression,
            at: "visible/payload",
            text: |policy| policy.visible.as_ref().map(|rule| &rule.payload),
            mask: |policy, grammar| policy.visible.iter_mut().for_each(|rule| rule.redact(grammar)),
        },
        MaskedText {
            kind: DefinitionContentKind::Expression,
            at: "written/payload",
            text: |policy| policy.written.as_ref().map(|rule| &rule.payload),
            mask: |policy, grammar| policy.written.iter_mut().for_each(|rule| rule.redact(grammar)),
        },
    ]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.database_oid, &self.policy_oid))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn is_valid(&self) -> bool {
        let named = |name: &String| !name.is_empty() && name.len() <= 2048;
        [&self.database_oid, &self.policy_oid].iter().all(|oid| oid.parse::<u32>().is_ok())
            && [&self.name, &self.schema, &self.table].into_iter().all(named)
            && ["ALL", "SELECT", "INSERT", "UPDATE", "DELETE"].contains(&self.command.as_str())
            && self.roles.iter().all(named)
            && self.visible.iter().chain(&self.written).all(CatalogExpression::is_valid)
    }
}

pub struct RowPolicies;

impl DeclaredRecipe for RowPolicies {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.row-policies"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("Nobody has measured it."),
        on_standby: OnStandby::Answers,
        sources: &["row-policies"],
        limit: PAGES,
        rights: OPEN,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);

    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        let rule = format!("(tenant = '{CUSTOMER_VALUE}'::text)");
        let policy = |oid, name, visible, written| {
            row(&[
                ("policy_oid", Some(oid)),
                ("policy_name", Some(name)),
                ("schema_name", Some("public")),
                ("table_name", Some("orders")),
                ("command", Some("ALL")),
                ("permissive", Some("t")),
                ("roles", Some("public")),
                ("visible", visible),
                ("written", written),
            ])
        };
        let policies =
            [policy("17001", "own rows", Some(&*rule), None), policy("17002", "no moves", None, Some(&*rule))];
        Answers::default().to(["FROM pg_policy "], policies)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "no moves", "permissive": true })
    }
}

impl ListRead for RowPolicies {
    type Row = PostgresRowPolicy;

    fn sql(_: &Metadata, limit: usize) -> String {
        format!(
            "SELECT /* culprit */ p.oid::text AS policy_oid, p.polname AS policy_name, n.nspname AS schema_name,
 c.relname AS table_name,
 CASE p.polcmd WHEN 'r' THEN 'SELECT' WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' ELSE 'ALL' END AS command,
 p.polpermissive AS permissive,
 (SELECT string_agg(COALESCE(r.rolname, 'public'), '{LIST_SEPARATOR}' ORDER BY r.rolname)
    FROM unnest(p.polroles) member LEFT JOIN pg_roles r ON r.oid = member) AS roles,
 pg_get_expr(p.polqual, p.polrelid) AS visible,
 pg_get_expr(p.polwithcheck, p.polrelid) AS written
 FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 ORDER BY p.oid LIMIT {limit}"
        )
    }

    fn decode(row: &Row, server: &Metadata, grammar: &GrammarProfile) -> Result<PostgresRowPolicy> {
        let rule = |column| {
            row.text(column)
                .map(|rule| CatalogExpression::sql_for_grammar(&rule, grammar, MAX_CATALOG_EXPRESSION_BYTES))
        };
        let policy = PostgresRowPolicy {
            database_oid: server.database_oid.to_string(),
            policy_oid: integer(row, "policy_oid")?.to_string(),
            name: text(row, "policy_name")?,
            schema: text(row, "schema_name")?,
            table: text(row, "table_name")?,
            command: text(row, "command")?,
            permissive: flag_strict(row, "permissive")?,
            roles: list(row, "roles"),
            visible: rule("visible"),
            written: rule("written"),
        };
        policy.is_valid().then_some(policy).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_needs_a_table_and_a_command_that_the_server_knows() {
        let policy = PostgresRowPolicy {
            database_oid: "16384".into(),
            policy_oid: "17001".into(),
            name: "own rows".into(),
            schema: "public".into(),
            table: "orders".into(),
            command: "ALL".into(),
            permissive: true,
            roles: vec!["public".into()],
            visible: None,
            written: None,
        };
        assert!(policy.is_valid());
        assert!(!PostgresRowPolicy { table: String::new(), ..policy.clone() }.is_valid());
        assert!(!PostgresRowPolicy { command: "MERGE".into(), ..policy }.is_valid());
    }
}
