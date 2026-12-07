//! Publish typed SQL fields using the policy for the owner that supplied them.

use std::borrow::Cow;

use crate::{
    AdviceDisclosure, AdvicePresentation, AdviceSql, Dialect, Engine, EngineId, GrammarProfile, SuggestedSql,
    sql::redact_sql_for_grammar,
};

/// Implement this at a composition boundary with a current, verified query grant.
/// A request's choice of output format or redaction option never supplies this witness.
pub trait QueryAccess {
    fn allows_original_sql(&self, owner: &EngineId) -> bool;
}

/// Disclosure applies to each field before it enters a public response.
#[derive(Clone, Copy)]
pub struct SqlDisclosure {
    grammar: &'static GrammarProfile,
    dialect: Option<&'static dyn Dialect>,
    original_owner: Option<Engine>,
}

/// Distinguish SQL syntax from a value whose spelling may never have been quoted.
pub enum SqlFragment<'a> {
    Statement(&'a str),
    Literal(&'a str),
}

impl SqlDisclosure {
    pub fn redacted(grammar: &'static GrammarProfile) -> Self {
        Self { grammar, dialect: None, original_owner: None }
    }

    pub fn redacted_with(dialect: &'static dyn Dialect, grammar: &'static GrammarProfile) -> Self {
        Self { grammar, dialect: Some(dialect), original_owner: None }
    }

    pub fn redacted_for_engine(engine: Engine) -> Self {
        Self { grammar: engine.grammar(), dialect: Some(engine.dialect()), original_owner: None }
    }

    pub fn at_publication(engine: Engine, access: &impl QueryAccess) -> Self {
        Self {
            grammar: engine.grammar(),
            dialect: Some(engine.dialect()),
            original_owner: access.allows_original_sql(&engine.id()).then_some(engine),
        }
    }

    /// A snapshot's grant does not authorize fragments from a different plan owner.
    pub fn for_owner(self, owner: &EngineId, grammar: &'static GrammarProfile) -> Self {
        let same_owner = self.original_owner.filter(|engine| &engine.id() == owner);
        Self {
            grammar,
            dialect: same_owner.map(|engine| engine.dialect()).or(self.dialect),
            original_owner: same_owner,
        }
    }

    pub fn for_owner_with(
        self,
        owner: &EngineId,
        dialect: &'static dyn Dialect,
        grammar: &'static GrammarProfile,
    ) -> Self {
        Self {
            grammar,
            dialect: Some(dialect),
            original_owner: self.original_owner.filter(|engine| &engine.id() == owner),
        }
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.grammar
    }

    pub fn dialect(self) -> Option<&'static dyn Dialect> {
        self.dialect
    }

    pub fn advice_presentation(self) -> Option<AdvicePresentation> {
        self.dialect.map(|dialect| AdvicePresentation::new(self, dialect, self.grammar))
    }

    pub fn present_advice(self, sql: &AdviceSql) -> Option<String> {
        let dialect = self.dialect?;
        crate::present_advice(sql, self, dialect, self.grammar).ok()
    }

    pub fn present_suggested(self, sql: &SuggestedSql) -> Option<String> {
        let dialect = self.dialect?;
        crate::present_suggested(sql, self, dialect, self.grammar).ok()
    }

    pub fn redact_advice(self, sql: &AdviceSql) -> Option<AdviceSql> {
        let dialect = self.dialect?;
        sql.redact(self, dialect, self.grammar).ok()
    }

    pub fn redact_suggested(self, sql: &SuggestedSql) -> Option<SuggestedSql> {
        let dialect = self.dialect?;
        sql.redact(self, dialect, self.grammar).ok()
    }

    pub fn disclosure_level(self) -> AdviceDisclosure {
        AdviceDisclosure::from(self)
    }

    pub fn allows_original(self) -> bool {
        self.original_owner.is_some()
    }

    pub fn sql<'a>(self, sql: &'a str) -> Cow<'a, str> {
        self.project(SqlFragment::Statement(sql))
    }

    pub fn project<'a>(self, fragment: SqlFragment<'a>) -> Cow<'a, str> {
        match (self.allows_original(), fragment) {
            (true, SqlFragment::Statement(text) | SqlFragment::Literal(text)) => Cow::Borrowed(text),
            (false, SqlFragment::Statement(text)) => Cow::Owned(mask_statement(text, self.grammar)),
            (false, SqlFragment::Literal(_)) => Cow::Borrowed("?"),
        }
    }

    /// Legacy text can have lost the boundaries of its SQL arguments. Withhold an
    /// opaque field until its producer supplies structured wording.
    pub fn opaque(self, text: &str) -> &str {
        if self.allows_original() || text.is_empty() { text } else { "…" }
    }
}

/// Keep the final analysis, operator identities and measurements from the admitted
/// plan. The native companion, arbitrary properties and untyped view are private.
pub fn publish_plan<F: crate::plan::NativePlanFacts>(
    wire: &crate::plan::PlanWire<F>,
    policy: SqlDisclosure,
) -> crate::Result<crate::plan::PlanWire<F>> {
    let policy = policy.for_owner(wire.engine_id(), policy.grammar);
    if policy.allows_original() {
        return Ok(wire.clone());
    }
    let mut plan = wire.portable().clone();
    plan.statement = plan.statement.as_deref().map(|sql| policy.sql(sql).into_owned());
    plan.raw = None;
    plan.props.clear();
    plan.view = None;
    plan.facts = crate::plan::PlanFacts {
        constants_redacted: true,
        estimated_cost_unavailable: plan.facts.estimated_cost_unavailable,
        elapsed_ms: plan.facts.elapsed_ms,
        cpu_ms: plan.facts.cpu_ms,
        memory_granted_kb: plan.facts.memory_granted_kb,
        memory_max_used_kb: plan.facts.memory_max_used_kb,
        ..Default::default()
    };
    project_plan_node(&mut plan.root, policy);
    if let Some(insights) = &mut plan.insights {
        project_insights(insights, policy);
    }
    crate::plan::PlanWire::from_parts(plan, None)
}

pub fn project_insights(insights: &mut crate::plan::PlanInsights, policy: SqlDisclosure) {
    insights.note = insights.note.as_deref().map(|text| policy.opaque(text).into());
    for item in &mut insights.items {
        item.title = policy.opaque(&item.title).into();
        item.detail = policy.opaque(&item.detail).into();
        item.fix = policy.opaque(&item.fix).into();
        item.verify = policy.opaque(&item.verify).into();
        item.fix_sql = item.fix_sql.as_deref().map(|sql| policy.sql(sql).into_owned());
    }
}

fn project_plan_node(node: &mut crate::plan::PlanNode, policy: SqlDisclosure) {
    node.op = format!("{:?}", node.kind);
    node.detail = node.detail.as_deref().map(|text| policy.opaque(text).into());
    node.predicate = node.predicate.as_deref().map(|sql| policy.sql(sql).into_owned());
    node.seek_predicate = node.seek_predicate.as_deref().map(|sql| policy.sql(sql).into_owned());
    node.props.clear();
    node.facts = crate::plan::PlanNodeFacts {
        estimated_rows_unavailable: node.facts.estimated_rows_unavailable,
        join_kind: node.facts.join_kind,
        bitmap_operation: node.facts.bitmap_operation,
        relation_kind: node.facts.relation_kind,
        ..Default::default()
    };
    for child in &mut node.children {
        project_plan_node(child, policy);
    }
}

fn mask_statement(text: &str, grammar: &GrammarProfile) -> String {
    redact_sql_for_grammar(text, grammar)
}
