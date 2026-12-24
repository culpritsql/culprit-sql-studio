//! Evidence for DDL that would break active statements.
use std::sync::{LazyLock, Mutex, PoisonError};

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

/// Remembers each answer. A review is worded a second time for its recipes, and that search would find the same.
pub(super) struct SearchedOnce<'a> {
    workload: &'a dyn SqlLintWorkload,
    answers: Mutex<Vec<Answer>>,
}

struct Answer {
    asked: (String, String, Option<String>),
    queries: Vec<QueryRef>,
    limitations: Vec<SqlLintLimitation>,
}

impl<'a> SearchedOnce<'a> {
    pub(super) fn new(workload: &'a dyn SqlLintWorkload) -> Self {
        Self { workload, answers: Mutex::default() }
    }
}

impl SqlLintWorkload for SearchedOnce<'_> {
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
        let asked = (schema.to_owned(), table.to_owned(), column.map(str::to_owned));
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let known = answers.iter().position(|answer| answer.asked == asked).unwrap_or_else(|| {
            let mut limitations = Vec::new();
            let queries =
                self.workload.active_queries_touching_with_limitations(schema, table, column, &mut limitations);
            answers.push(Answer { asked, queries, limitations });
            answers.len() - 1
        });
        limitations.extend(answers[known].limitations.iter().cloned());
        answers[known].queries.clone()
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::profile::PROFILE;

    /// Text that is too long to read says so. It doesn't count as a statement that leaves the column alone.
    #[test]
    fn a_statement_is_searched_up_to_the_length_that_is_read() {
        let target = TableTarget::from_catalog("orders", "app", "orders", [("app", "orders")].into_iter());
        let search = |bytes: usize| {
            let mut text = "SELECT total FROM app.orders --".to_owned();
            text.push_str(&"x".repeat(bytes - text.len()));
            let statement = ActiveStatement { id: "orders", text: &text, grammar: PROFILE.grammar, plan: None };
            let mut limitations = Vec::new();
            (statement.touches(&target, Some("total"), &mut limitations), limitations)
        };
        assert_eq!(search(MAX_LINT_SQL_BYTES), (true, Vec::new()));
        let bytes = MAX_LINT_SQL_BYTES + 1;
        let too_long = SqlLintLimitation::WorkloadQueryTooLarge { bytes, max_bytes: MAX_LINT_SQL_BYTES };
        assert_eq!(search(bytes), (false, vec![too_long]));
    }
}
