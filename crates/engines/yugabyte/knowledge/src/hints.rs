//! Owner-supplied YSQL planning comment and existing-index experiment policy.

use culprit_model::{
    Result, SqlIdent,
    plan::{PlanKind, PortablePlan},
};

/// Exclude diagnostic statements from the evictable plan history.
pub const PLAN_HISTORY_SKIP_COMMENT: &str = "/* __YB_STAT_PLANS_SKIP */";

/// Probe installed metadata without loading an extension or changing server configuration.
pub const HINT_EXTENSION_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_hint_plan') AS installed";

/// Run a comparison against an already catalog-qualified index. A planner hint does not create an index.
pub struct IndexHint {
    pub schema: SqlIdent,
    pub relation: SqlIdent,
    pub alias: Option<SqlIdent>,
    pub index: SqlIdent,
}

impl IndexHint {
    /// The caller checks statement shape, authorization and direct-session ownership before applying this hint.
    pub fn sql(&self, checked_statement: &str, extension_installed: bool) -> Result<String> {
        let target = self.alias.as_ref().unwrap_or(&self.relation);
        if !extension_installed || !simple_identifier(target) || !simple_identifier(&self.index) {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        Ok(format!("/*+ IndexScan({target} {}) */ {checked_statement}", self.index))
    }

    /// The returned plan must prove that this exact index was used on the intended relation.
    pub fn verified(&self, plan: &PortablePlan) -> bool {
        plan.engine == culprit_yugabyte_portable::ID
            && plan.kind == PlanKind::Estimated
            && plan.nodes().iter().any(|node| {
                node.names.index.as_ref() == Some(&self.index)
                    && node.names.relation.as_ref().is_some_and(|relation| {
                        relation.schema.as_ref() == Some(&self.schema) && relation.relation == self.relation
                    })
                    && self.alias.as_ref().is_none_or(|alias| node.names.alias.as_ref() == Some(alias))
            })
    }
}

fn simple_identifier(name: &SqlIdent) -> bool {
    let name = name.as_str();
    !name.is_empty()
        && name.len() <= 63
        && name.as_bytes().first().is_some_and(|b| b.is_ascii_lowercase() || *b == b'_')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_only_accept_safe_existing_index_operands_and_a_confirmed_extension() {
        let mut hint = IndexHint {
            schema: SqlIdent::new("public").unwrap(),
            relation: SqlIdent::new("orders").unwrap(),
            alias: Some(SqlIdent::new("o").unwrap()),
            index: SqlIdent::new("orders_key").unwrap(),
        };
        assert!(hint.sql("SELECT * FROM orders o", false).is_err());
        assert_eq!(
            hint.sql("SELECT * FROM orders o", true).unwrap(),
            "/*+ IndexScan(o orders_key) */ SELECT * FROM orders o"
        );
        hint.index = SqlIdent::new("unsafe */ name").unwrap();
        assert!(hint.sql("SELECT * FROM orders o", true).is_err());
    }
}
