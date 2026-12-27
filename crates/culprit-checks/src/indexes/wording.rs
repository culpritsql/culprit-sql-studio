use super::*;
use culprit_check_kit::index_findings::write_cost::IndexWriteCost;
pub const WHAT_CHANGED_COMMAND: &str = "culprit changes <connection> --since <ship time>";

/// A proposal keeps measured write costs separate from additional costs declared
/// by the admitted engine until the finding is rendered in its requested language.
pub struct NewIndexAdvice {
    sql: Option<culprit_model::AdviceSql>,
    writes: Option<IndexWriteCost>,
    engine_cost: Option<Message>,
}

impl NewIndexAdvice {
    pub fn observe(
        server: culprit_model::ResolvedServer<'_>,
        policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
        target: culprit_check_kit::IndexTarget<'_>,
        keys: &[String],
        include: &[String],
        writes: Option<IndexWriteCost>,
    ) -> Self {
        let engine_cost = policies.new_index_cost(server, target.kind);
        Self { sql: target.create(server, keys, include, None), writes, engine_cost }
    }

    pub(super) fn has_sql(&self) -> bool {
        self.sql.is_some()
    }

    pub fn fix(&self, summary: String) -> Fix {
        let cost = match (self.writes.as_ref().map(IndexWriteCost::for_new_index), &self.engine_cost) {
            (Some(cost), Some(engine)) => Some([cost, engine.render()].join(" ")),
            (None, Some(engine)) => Some(engine.render()),
            (cost, None) => cost,
        };
        Fix { summary, sql: self.sql.clone().map(Into::into), cost }
    }

    pub fn missing_table(table: &str) -> Fix {
        Fix { summary: t!("common.new_index.table_gone", table = table), sql: None, cost: None }
    }
}

pub struct BetweenScans(Option<Message>);

impl BetweenScans {
    pub fn new(source: Option<Message>) -> Self {
        Self(source)
    }

    pub fn applies(&self) -> bool {
        self.0.is_some()
    }

    pub fn verify(&self, queries: &str, between: &str) -> Option<String> {
        let source = self.0.as_ref()?.render();
        Some(
            [
                t!("queries.verify.running_totals", source = source, queries = queries),
                t!("queries.verify.what_changed", command = WHAT_CHANGED_COMMAND, between = between),
            ]
            .join(" "),
        )
    }
}
