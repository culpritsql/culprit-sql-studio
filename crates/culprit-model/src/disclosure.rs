//! Publish typed SQL fields using the policy for the owner that supplied them.

use std::{borrow::Cow, ops::Range};

use crate::{
    Engine, EngineId, GrammarProfile,
    sql::{
        redact_sql_in_mode_for_grammar,
        scanner::{RawSpan, ScanOptions, scan_spans},
    },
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
    original_owner: Option<Engine>,
}

/// Distinguish SQL syntax from a value whose spelling may never have been quoted.
pub enum SqlFragment<'a> {
    Statement(&'a str),
    Literal(&'a str),
}

impl SqlDisclosure {
    pub fn redacted(grammar: &'static GrammarProfile) -> Self {
        Self { grammar, original_owner: None }
    }

    pub fn at_publication(engine: Engine, access: &impl QueryAccess) -> Self {
        Self { grammar: engine.grammar(), original_owner: access.allows_original_sql(&engine.id()).then_some(engine) }
    }

    /// A snapshot's grant does not authorize fragments from a different plan owner.
    pub fn for_owner(self, owner: &EngineId, grammar: &'static GrammarProfile) -> Self {
        Self { grammar, original_owner: self.original_owner.filter(|engine| &engine.id() == owner) }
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
    let ordinary = redact_sql_in_mode_for_grammar(text, grammar, false);
    if grammar.ansi_quotes_sql_mode && redact_sql_in_mode_for_grammar(text, grammar, true) != ordinary {
        return "…".into();
    }

    // Boolean and NULL tokens are data in a typed SQL slot. The sharing redactor
    // also runs on prose and has different rules for these words.
    let mut literals: Vec<Range<usize>> = Vec::new();
    let double_quote_can_hold_values = grammar.modes.iter().any(|mode| mode.double_quote == crate::DoubleQuote::String);
    scan_spans(&ordinary, ScanOptions::for_redact(grammar, grammar.default_double_quote), |span| {
        let literal = match span {
            RawSpan::Word(raw) if ["true", "false", "null"].iter().any(|literal| raw.eq_ignore_ascii_case(literal)) => {
                Some(raw)
            }
            RawSpan::QuotedIdentifier { raw, open: '"', .. } if double_quote_can_hold_values => Some(raw),
            _ => None,
        };
        if let Some(raw) = literal {
            let from = raw.as_ptr() as usize - ordinary.as_ptr() as usize;
            literals.push(from..from + raw.len());
        }
        true
    });
    let mut masked = ordinary;
    for literal in literals.into_iter().rev() {
        masked.replace_range(literal, "?");
    }
    masked
}
