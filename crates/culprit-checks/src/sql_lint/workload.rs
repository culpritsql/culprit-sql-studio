//! Evidence for DDL that would break active statements.
use std::sync::LazyLock;

use culprit_check_kit::{
    sql_lint::{
        MAX_LINT_SQL_BYTES, SqlLintCatalog, SqlLintLimitation, SqlLintRefusal, SqlLintWorkload, try_contains_identifier,
    },
    statement_handle::{ApplicationPlan, TableTarget},
};
use culprit_model::{
    CheckPlans, Profile, SourceOutcome,
    dialect::GrammarProfile,
    finding::QueryRef,
    plan::{NativePlanFacts, PlanWire, PortablePlan},
    workload::Workload,
};

use crate::workload_evidence::RecordedStatements;

struct ActiveStatement<'a> {
    id: &'a str,
    text: &'a str,
    grammar: &'static GrammarProfile,
    plan: Option<&'a PortablePlan>,
}

struct ActiveQueries<'a, Load> {
    catalog: &'a SqlLintCatalog<'a>,
    queries: LazyLock<Vec<ActiveStatement<'a>>, Load>,
}

/// Admit the workload only when a migration actually needs it. Every affected
/// table and column shares one history window and one plan decision per row.
pub fn observe<'a, F: NativePlanFacts, C: Sync, V: Sync, W: Sync>(
    catalog: &'a SqlLintCatalog<'a>,
    workload: Option<&'a Workload<PlanWire<F>, C, V, W>>,
    sources: &'a [SourceOutcome],
    profile: &'a Profile,
    plans: CheckPlans<'a>,
) -> impl SqlLintWorkload + 'a {
    ActiveQueries {
        catalog,
        queries: LazyLock::new(move || {
            let history = RecordedStatements::new(workload, sources);
            history
                .queries()
                .iter()
                .filter_map(|query| {
                    let reading = ApplicationPlan::for_query(query, profile, Some(plans))?;
                    (!history.is_history(query)).then_some(ActiveStatement {
                        id: &query.id,
                        text: &query.text,
                        grammar: reading.grammar,
                        plan: reading.portable(),
                    })
                })
                .collect()
        }),
    }
}

impl<'a, Load> SqlLintWorkload for ActiveQueries<'a, Load>
where
    Load: FnOnce() -> Vec<ActiveStatement<'a>> + Send + Sync,
{
    fn active_queries_touching(&self, schema: &str, table: &str, column: Option<&str>) -> Vec<QueryRef> {
        self.active_queries_touching_with_limitations(schema, table, column, &mut Vec::new())
    }

    fn active_queries_touching_with_limitations(
        &self,
        schema: &str,
        table: &str,
        column: Option<&str>,
        limitations: &mut Vec<SqlLintLimitation>,
    ) -> Vec<QueryRef> {
        let target = TableTarget::from_catalog(
            &self.catalog.server.database,
            schema,
            table,
            self.catalog.tables.iter().map(|row| (row.schema, row.name)),
        );
        self.queries
            .iter()
            .filter(|query| query.touches(&target, column, limitations))
            .map(|query| QueryRef { id: query.id.to_owned(), plan_node: None, note: None })
            .collect()
    }
}

impl ActiveStatement<'_> {
    fn touches(&self, target: &TableTarget, column: Option<&str>, limitations: &mut Vec<SqlLintLimitation>) -> bool {
        if self.plan.is_none() && self.text.len() > MAX_LINT_SQL_BYTES {
            limitations.push(SqlLintLimitation::WorkloadQueryTooLarge {
                bytes: self.text.len(),
                max_bytes: MAX_LINT_SQL_BYTES,
            });
            return false;
        }
        if target.access(self.text, self.plan, self.grammar).is_none() {
            return false;
        }
        let Some(column) = column else { return true };
        match try_contains_identifier(self.text, column, self.grammar) {
            Ok(found) => return found,
            Err(SqlLintRefusal::InputTooLarge { bytes, max_bytes }) => {
                limitations.push(SqlLintLimitation::WorkloadQueryTooLarge { bytes, max_bytes });
            }
            Err(SqlLintRefusal::TooManyStatements { max_statements }) => {
                limitations.push(SqlLintLimitation::TooManyStatements { max_statements });
            }
        }
        false
    }
}
