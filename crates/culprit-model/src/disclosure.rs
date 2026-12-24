//! Publish typed SQL fields using the policy for the owner that supplied them.

use std::borrow::Cow;

use crate::{
    AdviceDisclosure, AdvicePresentation, AdviceSql, Dialect, Engine, EngineId, GrammarProfile, LocalizedText,
    PlanPolicy, SuggestedSql,
    i18n::ReportText,
    sql::{redact_expression_for_grammar, redact_sql_for_grammar},
};

/// An admitted engine or plan policy that pairs one owner's identity, dialect, and grammar.
pub trait SqlOwner: Copy {
    fn owner_id(self) -> &'static EngineId;
    fn sql_dialect(self) -> &'static dyn Dialect;
    fn sql_grammar(self) -> &'static GrammarProfile;
    fn sql_plan_profile(self) -> &'static crate::PlanProfile;
}

impl SqlOwner for Engine {
    fn owner_id(self) -> &'static EngineId {
        self.spec().id
    }

    fn sql_dialect(self) -> &'static dyn Dialect {
        self.dialect()
    }

    fn sql_grammar(self) -> &'static GrammarProfile {
        self.grammar()
    }

    fn sql_plan_profile(self) -> &'static crate::PlanProfile {
        self.spec().plan
    }
}

impl SqlOwner for PlanPolicy {
    fn owner_id(self) -> &'static EngineId {
        self.id
    }

    fn sql_dialect(self) -> &'static dyn Dialect {
        self.dialect()
    }

    fn sql_grammar(self) -> &'static GrammarProfile {
        self.grammar()
    }

    fn sql_plan_profile(self) -> &'static crate::PlanProfile {
        self.plan_profile()
    }
}

/// Implement this at a composition boundary with a current, verified query grant.
/// A request's choice of output format or redaction option never supplies this witness.
pub trait QueryAccess {
    fn allows_original_sql(&self, owner: &EngineId) -> bool;
}

/// Disclosure applies to each field before it enters a public response.
///
/// Always carries a matched `(owner, dialect, grammar)` tuple from a single admitted owner.
#[derive(Clone, Copy)]
pub struct SqlDisclosure {
    owner: &'static EngineId,
    dialect: &'static dyn Dialect,
    grammar: &'static GrammarProfile,
    plan: &'static crate::PlanProfile,
    original_owner: Option<Engine>,
}

/// Distinguish SQL syntax from a value whose spelling may never have been quoted.
pub enum SqlFragment<'a> {
    Statement(&'a str),
    Expression(&'a str),
    Literal(&'a str),
}

impl SqlDisclosure {
    pub fn redacted(owner: impl SqlOwner) -> Self {
        Self {
            owner: owner.owner_id(),
            dialect: owner.sql_dialect(),
            grammar: owner.sql_grammar(),
            plan: owner.sql_plan_profile(),
            original_owner: None,
        }
    }

    pub fn at_publication(engine: Engine, access: &impl QueryAccess) -> Self {
        Self {
            owner: engine.spec().id,
            dialect: engine.dialect(),
            grammar: engine.grammar(),
            plan: engine.spec().plan,
            original_owner: access.allows_original_sql(&engine.id()).then_some(engine),
        }
    }

    /// Switch to `owner`'s matched dialect and grammar. A snapshot's grant never authorizes
    /// fragments from a different owner.
    pub fn for_owner(self, owner: impl SqlOwner) -> Self {
        let target_id = owner.owner_id();
        let same_owner = self.original_owner.filter(|engine| engine.spec().id == target_id);
        Self {
            owner: target_id,
            dialect: owner.sql_dialect(),
            grammar: owner.sql_grammar(),
            plan: owner.sql_plan_profile(),
            original_owner: same_owner,
        }
    }

    pub fn owner(self) -> &'static EngineId {
        self.owner
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.grammar
    }

    pub fn dialect(self) -> &'static dyn Dialect {
        self.dialect
    }

    pub fn plan_profile(self) -> &'static crate::PlanProfile {
        self.plan
    }

    pub fn advice_presentation(self) -> AdvicePresentation {
        AdvicePresentation {
            engine: Some(self.owner),
            plan: Some(self.plan),
            disclosure: self.disclosure_level(),
            dialect: self.dialect,
            grammar: self.grammar,
        }
    }

    pub fn present_advice(self, sql: &AdviceSql) -> crate::Result<String> {
        self.advice_presentation().present_advice(sql)
    }

    pub fn present_suggested(self, sql: &SuggestedSql) -> crate::Result<String> {
        self.advice_presentation().present_suggested(sql)
    }

    pub fn redact_advice(self, sql: &AdviceSql) -> crate::Result<AdviceSql> {
        sql.redact(self.disclosure_level(), self.dialect, self.grammar)
    }

    pub fn redact_suggested(self, sql: &SuggestedSql) -> crate::Result<SuggestedSql> {
        sql.redact(self.disclosure_level(), self.dialect, self.grammar)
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

    pub fn expression<'a>(self, sql: &'a str) -> Cow<'a, str> {
        self.project(SqlFragment::Expression(sql))
    }

    pub fn project<'a>(self, fragment: SqlFragment<'a>) -> Cow<'a, str> {
        match (self.allows_original(), fragment) {
            (true, SqlFragment::Statement(text) | SqlFragment::Expression(text) | SqlFragment::Literal(text)) => {
                Cow::Borrowed(text)
            }
            (false, SqlFragment::Statement(text)) => Cow::Owned(mask_statement(text, self.grammar)),
            (false, SqlFragment::Expression(text)) => Cow::Owned(mask_expression(text, self.grammar)),
            (false, SqlFragment::Literal(_)) => Cow::Borrowed("?"),
        }
    }

    /// A procedure or relation label can carry a leading server and database qualifier.
    pub fn object_name(self, name: &str) -> Option<String> {
        if self.allows_original() {
            return Some(name.to_owned());
        }
        crate::sql::redact_identifier_chain_for_grammar(name, self.grammar)
    }

    /// Index and trigger labels have at most two parts.
    pub fn plan_schema_object(self, name: &str) -> Option<String> {
        if self.allows_original() {
            return Some(name.to_owned());
        }
        crate::plan::sanitize_scanner_identifier(name, self.grammar, 2, false)
    }

    /// The operator's name that the engine declares. A table or a condition that follows it isn't part of the name.
    pub fn operator_name(self, op: &str) -> Option<&str> {
        if self.allows_original() { Some(op) } else { crate::plan::declared_operator(op, self.plan.plan_operators) }
    }

    /// What every output calls a step of a plan: its operator's name, or its kind when the engine declares no such name.
    pub fn plan_step(self, node: &crate::plan::PlanNode) -> &str {
        self.operator_name(&node.op).unwrap_or_else(|| node.kind.public_operator())
    }

    /// Summary views use the same validated labels as a full plan projection.
    pub fn plan_labels(self, node: &crate::plan::PlanNode) -> (Option<String>, Option<String>) {
        if self.allows_original() {
            (node.object.clone(), node.index.clone())
        } else {
            use crate::plan::{
                format_plan_ident_for_grammar, format_plan_relation_for_grammar, is_valid_decoded_plan_ident,
                sanitize_plan_relation_name,
            };
            let (object, index) = node.projected_labels(self.grammar, self.plan);
            let relation = node
                .names
                .relation
                .as_ref()
                .and_then(sanitize_plan_relation_name)
                .map(|name| format_plan_relation_for_grammar(&name, self.grammar));
            let typed_index = node
                .names
                .index
                .as_ref()
                .filter(|name| is_valid_decoded_plan_ident(name.as_str()))
                .map(|name| format_plan_ident_for_grammar(name.as_str(), self.grammar));
            (relation.or(object), typed_index.or(index))
        }
    }

    pub fn plan_index_hint<'a>(self, hint: &'a crate::plan::PlanIndexHint) -> Cow<'a, crate::plan::PlanIndexHint> {
        let mut result = Cow::Borrowed(hint);
        if !self.allows_original() {
            crate::plan::sanitize_plan_index_hint(result.to_mut());
        }
        result
    }

    /// Legacy text can have lost the boundaries of its SQL arguments. Withhold an
    /// opaque field until its producer supplies structured wording.
    pub fn opaque(self, text: &str) -> &str {
        if self.allows_original() || text.is_empty() { text } else { "…" }
    }

    /// A saved sentence as this reader may see it: our words and the names in them, or nothing when the words are an
    /// engine's.
    pub fn sentence(self, text: &LocalizedText) -> Option<String> {
        if self.allows_original() {
            return Some(text.text().to_owned());
        }
        text.source()?.shared(self.grammar()).map(|shown| shown.render())
    }

    /// As [`Self::sentence`], for a report that keeps the recipe of its words only in memory.
    pub fn report_text(self, text: &ReportText) -> ReportText {
        if self.allows_original() || text.is_empty() {
            return text.clone();
        }
        match text.source().and_then(|recipe| recipe.shared(self.grammar())) {
            Some(shown) => shown.into(),
            None => ReportText::display_only(self.opaque(text)),
        }
    }
}

/// Keep the final analysis, operator identities and measurements from the admitted
/// plan. The native companion, arbitrary properties and untyped view are private.
pub fn publish_plan<F: crate::plan::NativePlanFacts>(
    wire: &crate::plan::PlanWire<F>,
    policy: SqlDisclosure,
) -> crate::Result<crate::plan::PlanWire<F>> {
    if policy.owner() != wire.engine_id() {
        return Err(crate::invalid_source());
    }
    if policy.allows_original() {
        return Ok(wire.clone());
    }
    let mut plan = wire.portable().clone();
    plan.statement = plan.statement.as_deref().map(|sql| policy.sql(sql).into_owned());
    plan.raw = None;
    plan.props.clear();
    plan.view = None;
    let names = plan.facts.virtual_indexes.iter();
    plan.facts = crate::plan::PlanFacts {
        constants_redacted: true,
        estimated_cost_unavailable: plan.facts.estimated_cost_unavailable,
        elapsed_ms: plan.facts.elapsed_ms,
        cpu_ms: plan.facts.cpu_ms,
        memory_granted_kb: plan.facts.memory_granted_kb,
        memory_max_used_kb: plan.facts.memory_max_used_kb,
        virtual_indexes: names.filter_map(|name| policy.plan_schema_object(name)).collect(),
        ..Default::default()
    };
    for hint in &mut plan.index_hints {
        crate::plan::sanitize_plan_index_hint(hint);
    }
    project_plan_node(&mut plan.root, policy);
    if let Some(insights) = &mut plan.insights {
        project_insights(insights, policy)?;
    }
    crate::plan::PlanWire::from_parts(plan, None)
}

pub fn project_insights(insights: &mut crate::plan::PlanInsights, policy: SqlDisclosure) -> crate::Result<()> {
    if policy.allows_original() {
        return Ok(());
    }
    if let Some(note) = &mut insights.note {
        *note = policy.report_text(note);
    }
    for item in &mut insights.items {
        for text in [&mut item.title, &mut item.detail, &mut item.fix, &mut item.verify] {
            *text = policy.report_text(text);
        }
        item.fix_sql = item.fix_sql.as_ref().map(|sql| policy.redact_advice(sql)).transpose()?;
        if let Some(hint) = &mut item.index_hint {
            crate::plan::sanitize_plan_index_hint(hint);
        }
    }
    Ok(())
}

fn project_plan_node(node: &mut crate::plan::PlanNode, policy: SqlDisclosure) {
    node.redact_names(policy.grammar, policy.plan);
    node.op = policy.plan_step(node).to_owned();
    node.detail = node.detail.as_deref().map(|text| policy.opaque(text).into());
    node.predicate = node.predicate.as_deref().map(|sql| policy.expression(sql).into_owned());
    node.seek_predicate = node.seek_predicate.as_deref().map(|sql| policy.expression(sql).into_owned());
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

fn mask_expression(text: &str, grammar: &GrammarProfile) -> String {
    redact_expression_for_grammar(text, grammar)
}
