//! Portable cross-finding refinement rules over admitted catalog, workload, and typed proofs.
//!
//! Each rule fixes, once for every check and engine, what no single check can see on its own:
//! two checks describing one cause, or a finding that rests on statements whose cost is behind them.

mod before_index_change;
pub mod coverage;
pub mod indexes;
pub mod lifecycle;
pub mod maintenance;
pub mod merge;
pub mod presentation;
pub mod queries;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod where_to_change;
pub mod writes;

use crate::table_catalog::TableCatalogIndex;
use culprit_model::catalog::TableMatch;
use std::cell::OnceCell;
use std::collections::HashMap;

use crate::workload_evidence::RecordedStatements;
use culprit_check_kit::engine_policy::PlanAnalysisPolicy;
use culprit_check_kit::evidence::query_is_history;
use culprit_check_kit::maintenance::RetentionSlotProof;
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::statement_handle::{Handle, first_verb, statement_handle_of, write_destination};
use culprit_model::catalog::{ColumnInfo, IndexStat, Setting, TableStat};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{
    Finding, FindingCause, FindingFacts, FindingRole, FixActionKind, SubjectKind, WorkloadDependency,
};
use culprit_model::plan::{NativePlanFacts, PlanWire, PortablePlan};
use culprit_model::refinement::{RefinementDecision, WhereToChange};
use culprit_model::resources::SizeBaseline;
use culprit_model::waits::WaitStat;
use culprit_model::workload::{PlanVariant, QueryCosts, QueryStat, Workload};
use culprit_model::{CheckPlans, FindingId, Profile, ServerInfo, SnapshotBase};
use culprit_plans::insights::PlanInput;
use culprit_protocol::derived_diagnosis::DerivedCase;

use crate::regression::PlanVariantTiming;
use culprit_check_kit::sql_lint::{
    MAX_LINT_SQL_BYTES, MAX_LINT_TOKENS_PER_STATEMENT, TokenizeError, try_tokenize_bounded,
};

/// Maximum SQL statement or fix byte length lexed during refinement.
/// When exceeded, refinement fails cautiously without downgrading a finding or clearing its fix.
pub const MAX_REFINE_SQL_BYTES: usize = MAX_LINT_SQL_BYTES;

/// Maximum tokens accepted when lexing a fix statement during refinement.
pub const MAX_REFINE_TOKENS: usize = MAX_LINT_TOKENS_PER_STATEMENT;

/// Maximum byte length accepted for a table name parsed during refinement catalog checks.
pub const MAX_REFINE_TABLE_NAME_BYTES: usize = 512;

/// Why refinement skipped a bounded check cautiously rather than downgrading or clearing a finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefineLimitation {
    SqlTooLarge { bytes: usize, max_bytes: usize },
    TooManyTokens { max_tokens: usize },
    TableNameTooLarge { bytes: usize, max_bytes: usize },
}

/// Access the portable finding facts carried by a finding.
pub trait PortableFacts: culprit_model::finding::RecordedFindingMessages {
    fn portable(&self) -> &FindingFacts;
    fn portable_mut(&mut self) -> &mut FindingFacts;

    /// Who or what is responsible, once a report says it. The case then has the statement that a check gave with the facts.
    fn case(&self) -> Option<&DerivedCase>;
}

impl PortableFacts for FindingFacts {
    fn portable(&self) -> &FindingFacts {
        self
    }

    fn portable_mut(&mut self) -> &mut FindingFacts {
        self
    }

    fn case(&self) -> Option<&DerivedCase> {
        None
    }
}

/// A finding whose portable fields and facts can be read and updated in place by refinement.
pub trait RefinableFinding: Clone {
    type Facts: PortableFacts;

    fn finding(&self) -> &Finding<Self::Facts>;
    fn finding_mut(&mut self) -> &mut Finding<Self::Facts>;

    fn facts(&self) -> &FindingFacts {
        self.finding().facts.portable()
    }

    fn facts_mut(&mut self) -> &mut FindingFacts {
        self.finding_mut().facts.portable_mut()
    }
}

impl RefinableFinding for Finding<FindingFacts> {
    type Facts = FindingFacts;

    fn finding(&self) -> &Finding<Self::Facts> {
        self
    }

    fn finding_mut(&mut self) -> &mut Finding<Self::Facts> {
        self
    }
}

/// Prepend a typed catalog message ahead of a finding's summary text and recorded summary message together.
pub(crate) fn prepend_summary_parts(
    summary: &mut String,
    messages: &mut culprit_model::finding::FindingMessages,
    lead: culprit_model::i18n::Message,
) {
    let rendered = lead.render();
    *summary = [rendered, std::mem::take(summary)].join(" ");
    if let Some(existing) = messages.summary.take() {
        messages.summary = Some(culprit_model::i18n::Message::prepend_paragraph(lead, existing));
    }
}

/// Append a typed catalog message after a finding's summary text and recorded summary message together.
pub(crate) fn append_summary_parts(
    summary: &mut String,
    messages: &mut culprit_model::finding::FindingMessages,
    tail: culprit_model::i18n::Message,
) {
    let rendered = tail.render();
    let trimmed = summary.trim_end();
    if trimmed.len() != summary.len() {
        summary.truncate(trimmed.len());
    }
    if !summary.is_empty() {
        summary.push(' ');
    }
    summary.push_str(&rendered);
    if let Some(existing) = messages.summary.take() {
        messages.summary = Some(culprit_model::i18n::Message::append_paragraph(existing, tail));
    }
}

/// Append a typed catalog message to a refinable finding's summary and recorded summary message together.
pub(crate) fn append_summary_message<F: RefinableFinding>(f: &mut F, tail: culprit_model::i18n::Message) {
    let finding = f.finding_mut();
    append_summary_parts(&mut finding.summary, &mut finding.facts.portable_mut().messages, tail);
}

/// Replace a finding's title text and recorded title message together.
pub(crate) fn replace_title_parts(
    title: &mut String,
    messages: &mut culprit_model::finding::FindingMessages,
    replacement: culprit_model::i18n::Message,
) {
    *title = replacement.render();
    messages.title = Some(replacement);
}

/// Replace a finding's summary and its recipe together.
pub(crate) fn replace_summary<F: RefinableFinding>(f: &mut F, replacement: culprit_model::i18n::Message) {
    let finding = f.finding_mut();
    finding.summary = replacement.render();
    finding.facts.portable_mut().messages.summary = Some(replacement);
}

/// Replace the summary of a finding's fix and its recipe together.
pub(crate) fn replace_fix_summary<F: RefinableFinding>(f: &mut F, replacement: culprit_model::i18n::Message) {
    let finding = f.finding_mut();
    if let Some(fix) = finding.fix.as_mut() {
        fix.summary = replacement.render();
        finding.facts.portable_mut().messages.fix_summary = Some(replacement);
    }
}

/// Add a caveat ahead of the others.
pub(crate) fn prepend_caveat<Facts: PortableFacts>(finding: &mut Finding<Facts>, caveat: culprit_model::i18n::Message) {
    let caveat = finding.facts.portable_mut().messages.say(caveat);
    finding.caveats.insert(0, caveat);
}

/// Add a caveat after the others.
pub(crate) fn append_caveat<Facts: PortableFacts>(finding: &mut Finding<Facts>, caveat: culprit_model::i18n::Message) {
    let caveat = finding.facts.portable_mut().messages.say(caveat);
    finding.caveats.push(caveat);
}

/// Add a measured figure and keep its label's recipe.
pub(crate) fn add_metric<Facts: PortableFacts>(
    finding: &mut Finding<Facts>,
    metric: impl Fn() -> culprit_model::Metric,
) {
    let label = culprit_model::i18n::recipe(|| metric().label);
    finding.facts.portable_mut().messages.other.push(label);
    finding.metrics.push(metric());
}

/// Wrap a finding's fix summary and recorded `fix_summary` together with a catalog envelope.
pub(crate) fn wrap_fix_summary_parts<F: RefinableFinding>(
    f: &mut F,
    wrap_text: impl FnOnce(String) -> String,
    wrap_recorded: impl FnOnce(culprit_model::i18n::Message) -> culprit_model::i18n::Message,
) {
    let finding = f.finding_mut();
    if let Some(fix) = finding.fix.as_mut() {
        let previous = std::mem::take(&mut fix.summary);
        fix.summary = wrap_text(previous);
        let messages = &mut finding.facts.portable_mut().messages;
        if let Some(recorded) = messages.fix_summary.take() {
            messages.fix_summary = Some(wrap_recorded(recorded));
        }
    } else {
        finding.facts.portable_mut().messages.fix_summary = None;
    }
}

/// Prepend a verify step ahead of `verify` and shift recorded `messages.verify` in sync when present.
pub(crate) fn prepend_verify_message<F: RefinableFinding>(f: &mut F, lead: culprit_model::i18n::Message) {
    let finding = f.finding_mut();
    finding.verify.insert(0, lead.render());
    let recorded = &mut finding.facts.portable_mut().messages.verify;
    if !recorded.is_empty() {
        recorded.insert(0, lead);
    }
}

/// Replace a finding's verify steps and their recipes together.
pub(crate) fn replace_verify<F: RefinableFinding>(f: &mut F, step: culprit_model::i18n::Message) {
    let finding = f.finding_mut();
    finding.verify = vec![step.render()];
    finding.facts.portable_mut().messages.verify = vec![step];
}

/// Copy matching verify steps from `source` onto `target`, keeping recorded `messages.verify` aligned by index.
pub(crate) fn extend_verify_from<F: RefinableFinding>(
    target: &mut F,
    source: &F,
    mut keep: impl FnMut(&str, &[String]) -> bool,
) {
    let src_finding = source.finding();
    let src_messages = &source.facts().messages.verify;
    let dst_finding = target.finding_mut();
    for (src_idx, line) in src_finding.verify.iter().enumerate() {
        if !keep(line, &dst_finding.verify) {
            continue;
        }
        let dst_idx = dst_finding.verify.len();
        dst_finding.verify.push(line.clone());
        if let Some(recorded) = src_messages.get(src_idx) {
            let dst_messages = &mut dst_finding.facts.portable_mut().messages.verify;
            while dst_messages.len() < dst_idx {
                let existing = dst_finding.verify[dst_messages.len()].as_str();
                dst_messages.push(culprit_model::i18n::Message::from(existing));
            }
            dst_messages.push(recorded.clone());
        }
    }
}

/// Copy matching metrics from `source` onto `target`, keeping recorded `metric_texts` aligned by index.
pub(crate) fn extend_metrics_from<F: RefinableFinding>(
    target: &mut F,
    source: &F,
    mut keep: impl FnMut(&culprit_model::Metric, &[culprit_model::Metric]) -> bool,
) {
    let src_finding = source.finding();
    let src_texts = &source.facts().messages.metric_texts;
    let dst_finding = target.finding_mut();
    dst_finding.facts.portable_mut().messages.other.extend_from_slice(&source.facts().messages.other);
    for (src_idx, metric) in src_finding.metrics.iter().enumerate() {
        if !keep(metric, &dst_finding.metrics) {
            continue;
        }
        let dst_idx = dst_finding.metrics.len();
        dst_finding.metrics.push(metric.clone());
        if let Some(recorded) = u32::try_from(src_idx).ok().and_then(|i| src_texts.get(&i))
            && let Ok(dst_key) = u32::try_from(dst_idx)
        {
            dst_finding.facts.portable_mut().messages.metric_texts.insert(dst_key, recorded.clone());
        }
    }
}

/// A query plan value that can expose its admitted portable plan to refinement.
pub trait RefinePlan {
    fn admitted_input(&self, plans: Option<CheckPlans<'_>>) -> Option<PlanInput<'_>>;
}

impl RefinePlan for PortablePlan {
    fn admitted_input(&self, plans: Option<CheckPlans<'_>>) -> Option<PlanInput<'_>> {
        let engine = plans?.roster().resolve(&self.engine).ok()?;
        PlanInput::for_policy(self, engine.plan_policy()).ok()
    }
}

impl<F: NativePlanFacts> RefinePlan for PlanWire<F> {
    fn admitted_input(&self, plans: Option<CheckPlans<'_>>) -> Option<PlanInput<'_>> {
        let view = plans?.plan_view(self).ok().flatten()?;
        Some(view.into())
    }
}

pub(crate) fn admitted_query_plan<'a, P: RefinePlan, C, V, W>(
    q: &'a QueryStat<P, C, V, W>,
    plans: Option<CheckPlans<'_>>,
) -> Option<&'a PortablePlan> {
    q.plan.as_ref()?.admitted_input(plans).map(PlanInput::wire)
}

fn normalized_catalog_ident(catalog: &str, grammar: &GrammarProfile) -> String {
    if grammar.catalog_identifier_case_may_be_ambiguous { catalog.to_ascii_lowercase() } else { catalog.to_owned() }
}

#[cfg(test)]
fn names_table_for_grammar(object: &str, schema: &str, table: &str, grammar: &GrammarProfile) -> bool {
    TableCatalogIndex::from_names([(schema, table)], grammar).find_target(object, grammar).is_some()
}

/// A host may keep more about a table than its catalog row.
pub trait RefineTable {
    fn table_stat(&self) -> &TableStat;

    fn hot_updates(&self) -> Option<f64> {
        self.table_stat().storage.as_ref().and_then(|storage| storage.hot_updates)
    }

    fn identity(&self) -> (&str, &str) {
        let table = self.table_stat();
        (&table.schema, &table.name)
    }
}

impl RefineTable for TableStat {
    fn table_stat(&self) -> &TableStat {
        self
    }
}

/// Plan variant timing and read metrics used by query refinement.
pub trait RefinePlanVariant: PlanVariantTiming {
    fn logical_reads(&self) -> Option<f64>;
}

impl<R> RefinePlanVariant for PlanVariant<R> {
    fn logical_reads(&self) -> Option<f64> {
        self.logical_reads
    }
}

/// Typed proofs supplied by the host for refinement rules that cross native and portable boundaries.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RefinementInputs {
    /// Positive retention correlation: replication slots uniquely holding back a complete cleanup horizon.
    pub retention_slots: Vec<RetentionSlotProof>,
    /// Installed-recommendation match: whether native tuning advice qualifies against the active workload population.
    pub matched_tuning_population: bool,
}

/// Borrowed snapshot data read by portable refinement rules.
pub struct RefineSnapshot<
    'a,
    P: RefinePlan = PortablePlan,
    C = QueryCosts,
    V = PlanVariant,
    W = WaitStat,
    Tb: RefineTable = TableStat,
> {
    server: &'a ServerInfo,
    tables: &'a [Tb],
    /// Somebody may have begun to build one of these since.
    invalid_indexes: Vec<&'a IndexStat>,
    columns: &'a [ColumnInfo],
    sizes_before: Option<&'a SizeBaseline>,
    where_to_change: Option<WhereToChange>,
    taken_at: &'a str,
    statements: RecordedStatements<'a, P, C, V, W>,
}

impl<'a> RefineSnapshot<'a> {
    /// Borrow portable refinement fields from an admitted SnapshotBase.
    pub fn from_base(base: &'a SnapshotBase) -> Self {
        let fields = base.fields();
        Self::new(
            &fields.server,
            &fields.tables,
            &fields.indexes,
            &fields.columns,
            fields.taken_at.as_str(),
            fields.workload.as_ref(),
            &fields.sources,
        )
        .grown_since(fields.sizes_before.as_ref())
        .settings(&fields.settings)
    }
}

type LinkedQueries<'a, Query> = Option<Vec<&'a Query>>;
type SuccessorResult<'a, Query> = Result<Option<&'a Query>, RefineLimitation>;

impl<'a, P: RefinePlan, C, V, W, Tb: RefineTable> RefineSnapshot<'a, P, C, V, W, Tb> {
    pub fn new(
        server: &'a ServerInfo,
        tables: &'a [Tb],
        indexes: impl IntoIterator<Item = &'a IndexStat>,
        columns: &'a [ColumnInfo],
        taken_at: &'a str,
        workload: Option<&'a Workload<P, C, V, W>>,
        sources: &[culprit_model::SourceOutcome],
    ) -> Self {
        let invalid = indexes.into_iter().filter(|index| index.state == Some(culprit_model::IndexState::Invalid));
        Self {
            server,
            tables,
            invalid_indexes: invalid.collect(),
            columns,
            sizes_before: None,
            where_to_change: None,
            taken_at,
            statements: RecordedStatements::new(workload, sources),
        }
    }

    /// The sizes of an earlier read. Without one, no rule can say that a table has grown.
    pub fn grown_since(self, sizes_before: Option<&'a SizeBaseline>) -> Self {
        Self { sizes_before, ..self }
    }

    /// Without the settings, no rule can say that the scan read a replica.
    pub fn settings(self, settings: &[Setting]) -> Self {
        Self { where_to_change: WhereToChange::of(settings), ..self }
    }

    fn complete_queries(&self, finding: &impl RefinableFinding) -> LinkedQueries<'a, QueryStat<P, C, V, W>> {
        self.statements.linked(finding.finding().queries.iter().map(|q| q.id.as_str()))
    }

    /// The finding's stated share only when its listed statements account for it.
    fn share_of_listed(&self, finding: &impl RefinableFinding) -> Option<f64> {
        let share = finding.finding().impact.db_time_share?;
        let theirs = self.statements.share(finding.finding().queries.iter().map(|q| q.id.as_str()))?;
        ((theirs - share).abs() <= 0.0005).then_some(share)
    }
}

pub type RebuildPlanInsights<'a, F> = dyn Fn(&[usize], &FindingId) -> Option<F> + 'a;
/// Optional host hooks keeping engine-owned thresholds and callbacks outside the portable check crate.
pub struct RefineHost<'a, F> {
    /// Minimum dead-row share relative to bloat share for dead rows to explain bloat, when supported by the engine.
    pub dead_explains_bloat: Option<f64>,
    /// Labels, plan grammar and wait attribution for the admitted workload.
    pub statement_rules: Option<&'static PlanAnalysisPolicy>,
    pub history: IntervalHistoryPolicy,
    /// Re-run plan insights on a subset of original query positions when an automatic-index finding splits.
    pub rebuild_plan_insights: Option<&'a RebuildPlanInsights<'a, F>>,
    /// Engine-declared predicate recognizing engine-native maintenance fixes that already refresh statistics.
    pub fix_refreshes_statistics: Option<fn(&str, &GrammarProfile) -> bool>,
}

impl<F> RefineHost<'_, F> {
    /// Pure portable defaults without Core callbacks.
    pub fn portable() -> Self {
        Self {
            dead_explains_bloat: None,
            statement_rules: None,
            history: IntervalHistoryPolicy::NONE,
            rebuild_plan_insights: None,
            fix_refreshes_statistics: None,
        }
    }
}

/// Complete borrowed execution context for one refinement pass.
pub struct RefineContext<
    'a,
    F,
    P: RefinePlan = PortablePlan,
    C = QueryCosts,
    V = PlanVariant,
    W = WaitStat,
    Tb: RefineTable = TableStat,
> {
    snapshot: RefineSnapshot<'a, P, C, V, W, Tb>,
    profile: &'static Profile,
    plans: Option<CheckPlans<'a>>,
    inputs: &'a RefinementInputs,
    host: RefineHost<'a, F>,
    catalog: OnceCell<TableCatalogIndex>,
    active_writes: OnceCell<WriteSuccessorIndex>,
}

impl<'a, F> RefineContext<'a, F> {
    pub fn from_base(
        base: &'a SnapshotBase,
        profile: &'static Profile,
        plans: Option<CheckPlans<'a>>,
        inputs: &'a RefinementInputs,
    ) -> Self {
        Self::new(RefineSnapshot::from_base(base), profile, plans, inputs, RefineHost::portable())
    }
}

impl<'a, F, P: RefinePlan, C, V, W, Tb: RefineTable> RefineContext<'a, F, P, C, V, W, Tb> {
    pub fn new(
        snapshot: RefineSnapshot<'a, P, C, V, W, Tb>,
        profile: &'static Profile,
        plans: Option<CheckPlans<'a>>,
        inputs: &'a RefinementInputs,
        host: RefineHost<'a, F>,
    ) -> Self {
        Self { snapshot, profile, plans, inputs, host, catalog: OnceCell::new(), active_writes: OnceCell::new() }
    }

    fn catalog(&self) -> &TableCatalogIndex {
        self.catalog.get_or_init(|| TableCatalogIndex::build(self.snapshot.tables, self.profile.grammar()))
    }

    /// Catalog observations are already decoded. A grammar-aware lookup rejects
    /// ambiguities, then the original spelling must match both components.
    fn observed_table(&self, finding: &impl RefinableFinding) -> Option<usize> {
        let (schema, name) = table_subject(finding)?;
        let grammar = self.profile.grammar();
        let TableMatch::Unique(position) = self
            .catalog()
            .lookup(Some(normalized_catalog_ident(schema, grammar)), normalized_catalog_ident(name, grammar))?
        else {
            return None;
        };
        (self.snapshot.tables[position].identity() == (schema, name)).then_some(position)
    }

    fn successor(&self, query: &QueryStat<P, C, V, W>) -> SuccessorResult<'a, QueryStat<P, C, V, W>> {
        let Some(workload) = self.snapshot.statements.workload else { return Ok(None) };
        let target = self.catalog().write_target(
            query,
            admitted_query_plan(query, self.plans),
            &self.snapshot.server.database,
            self.profile.grammar(),
        )?;
        let Some(target) = target else { return Ok(None) };
        let successors =
            self.active_writes.get_or_init(|| self.snapshot.active_writes(self.catalog(), self.profile, self.plans));
        Ok(successors.find_for(target, query, workload))
    }

    pub(crate) fn query_handle_of(&self, q: &QueryStat<P, C, V, W>) -> Handle {
        let grammar = self.profile.grammar();
        self.host
            .statement_rules
            .map_or_else(|| statement_handle_of(&q.text, grammar), |rules| rules.statement_handle_of(&q.text, grammar))
    }

    pub(crate) fn query_handle(&self, q: &QueryStat<P, C, V, W>) -> String {
        self.query_handle_of(q).words()
    }
}

/// Every built-in refinement rule, in canonical pipeline order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefinePolicy {
    Indexes(indexes::Policy),
    Coverage(coverage::Policy),
    Queries(queries::Policy),
    Writes(writes::Policy),
    Maintenance(maintenance::Policy),
    Lifecycle(lifecycle::Policy),
    BeforeIndexChange,
    WhereToChange,
    Presentation(presentation::Policy),
}

/// Built-in refinement policies in the exact order the pipeline runs them.
pub const BUILTIN_POLICIES: &[RefinePolicy] = &[
    // One cause, one finding.
    RefinePolicy::Indexes(indexes::Policy::MissingScan),
    RefinePolicy::Indexes(indexes::Policy::PlanRequest),
    RefinePolicy::Coverage(coverage::Policy::Rewrite),
    RefinePolicy::Coverage(coverage::Policy::SpillSort),
    RefinePolicy::Coverage(coverage::Policy::ForeignKey),
    RefinePolicy::Indexes(indexes::Policy::AutomaticForeignKey),
    RefinePolicy::Indexes(indexes::Policy::Histogram),
    RefinePolicy::Coverage(coverage::Policy::Regression),
    RefinePolicy::Queries(queries::Policy::PlanStory),
    RefinePolicy::Queries(queries::Policy::ScanRegression),
    RefinePolicy::Queries(queries::Policy::RunSpread),
    RefinePolicy::Writes(writes::Policy::DeadRows),
    RefinePolicy::Writes(writes::Policy::ColdUpdates),
    RefinePolicy::Writes(writes::Policy::LargeValues),
    RefinePolicy::Maintenance(maintenance::Policy::Compiles),
    RefinePolicy::Maintenance(maintenance::Policy::Statistics),
    RefinePolicy::Maintenance(maintenance::Policy::Slot),
    RefinePolicy::Coverage(coverage::Policy::Heavy),
    RefinePolicy::Coverage(coverage::Policy::Statement),
    // Statements whose cost is behind them.
    RefinePolicy::Lifecycle(lifecycle::Policy::Stopped),
    RefinePolicy::Lifecycle(lifecycle::Policy::Creation),
    RefinePolicy::Lifecycle(lifecycle::Policy::Once),
    RefinePolicy::Lifecycle(lifecycle::Policy::Gone),
    RefinePolicy::Lifecycle(lifecycle::Policy::Verification),
    RefinePolicy::Lifecycle(lifecycle::Policy::IndexWork),
    // After the last rule that takes a fix away.
    RefinePolicy::BeforeIndexChange,
    RefinePolicy::WhereToChange,
    RefinePolicy::Presentation(presentation::Policy::AbsoluteCost),
    // Wording.
    RefinePolicy::Presentation(presentation::Policy::Names),
    RefinePolicy::Presentation(presentation::Policy::Caveats),
];

impl RefinePolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Indexes(policy) => policy.label(),
            Self::Coverage(policy) => policy.label(),
            Self::Queries(policy) => policy.label(),
            Self::Writes(policy) => policy.label(),
            Self::Maintenance(policy) => policy.label(),
            Self::Lifecycle(policy) => policy.label(),
            Self::BeforeIndexChange => "what to end or to look at before an index changes",
            Self::WhereToChange => "a fix that can't run where the scan was says where it can",
            Self::Presentation(policy) => policy.label(),
        }
    }

    pub fn apply<F, P, C, V, W, Tb>(
        self,
        cx: &RefineContext<'_, F, P, C, V, W, Tb>,
        findings: &mut Vec<F>,
    ) -> Vec<RefinementDecision>
    where
        F: RefinableFinding,
        P: RefinePlan,
        C: AsRef<QueryCosts>,
        V: RefinePlanVariant,
        W: crate::heavy_query::ExaminedWait,
        Tb: RefineTable,
    {
        match self {
            Self::Indexes(policy) => indexes::apply(policy, cx, findings),
            Self::Coverage(policy) => coverage::apply(policy, cx, findings),
            Self::Queries(policy) => queries::apply(policy, cx, findings),
            Self::Writes(policy) => writes::apply(policy, cx, findings),
            Self::Maintenance(policy) => maintenance::apply(policy, cx, findings),
            Self::Lifecycle(policy) => lifecycle::apply(policy, cx, findings),
            Self::BeforeIndexChange => before_index_change::apply(cx, findings),
            Self::WhereToChange => where_to_change::apply(cx, findings),
            Self::Presentation(policy) => presentation::apply(policy, cx, findings),
        }
    }
}

/// Run the built-in policies over one immutable set of observations. Each rule's findings
/// and decisions must be admitted together before the next rule can consume them.
pub fn refine_all<F, P, C, V, W, Tb>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut Vec<F>,
    roster: &culprit_model::Roster,
) -> culprit_model::Result<Vec<RefinementDecision>>
where
    F: RefinableFinding + culprit_model::EngineOwners<culprit_model::EngineId>,
    P: RefinePlan,
    C: AsRef<QueryCosts>,
    V: RefinePlanVariant,
    W: crate::heavy_query::ExaminedWait,
    Tb: RefineTable,
{
    let mut trace = Vec::new();
    for &policy in BUILTIN_POLICIES {
        let decisions = policy.apply(cx, findings);
        roster.admit_value(&(&*findings, &decisions))?;
        trace.extend(decisions);
    }
    Ok(trace)
}

/// Findings that do not explain elapsed time: observed runtime differences measure statement populations without
/// establishing their cause, and native spill warnings establish resource work without measuring its delay. An
/// optimizer guess, estimated index benefit or forced-plan inventory also cannot explain a heavy query away.
/// Native plan recommendations retain their independently evidenced regression or forced-plan scan.
pub(crate) fn does_not_explain_elapsed_time<F: RefinableFinding>(matched_tuning_population: bool, f: &F) -> bool {
    let facts = f.facts();
    facts.runtime_variation.is_some()
        || facts.cause == Some(FindingCause::Spill)
        || matches!(facts.refine_role, Some(FindingRole::MissingHistogram | FindingRole::StaleStats))
        || (facts.refine_role == Some(FindingRole::TuningAdvice)
            && (!matched_tuning_population
                || (facts.recommended_plan.is_none() && facts.cause != Some(FindingCause::ForcedPlanScan))))
}

/// Quoted database qualifier prefix (`<quoted_db>.<open_quote>`) and replacement quote under `grammar`.
pub(crate) fn database_prefix(database: &str, grammar: &GrammarProfile) -> Option<(String, String)> {
    if database.is_empty() {
        return None;
    }
    let quoted = grammar.quote_strict(database).ok()?;
    let open = quoted.chars().next()?;
    Some((format!("{quoted}.{open}"), open.to_string()))
}

/// Strip a leading quoted database qualifier under `grammar` from display prose while leaving fix scripts untouched.
pub fn without_database(text: &str, database: &str, grammar: &GrammarProfile) -> String {
    let Some((prefix, open)) = database_prefix(database, grammar) else {
        return text.to_string();
    };
    text.replace(&prefix, &open)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct WriteTarget {
    pub(crate) verb: &'static str,
    pub(crate) table: usize,
}

impl WriteTarget {
    /// Both sides are catalog rows, so use their recorded identity without
    /// reinterpreting their case or splitting their names as SQL text.
    pub(crate) fn indexes(
        self,
        snapshot: &culprit_model::SnapshotBaseFields,
    ) -> impl Iterator<Item = &culprit_model::catalog::IndexStat> {
        let table = &snapshot.tables[self.table];
        snapshot.indexes.iter().filter(move |index| index.schema == table.schema && index.table == table.name)
    }
}

impl TableCatalogIndex {
    pub(crate) fn build<Tb: RefineTable>(tables: &[Tb], grammar: &GrammarProfile) -> Self {
        Self::from_names(tables.iter().map(RefineTable::identity), grammar)
    }

    fn from_names<'a>(names: impl IntoIterator<Item = (&'a str, &'a str)>, grammar: &GrammarProfile) -> Self {
        Self::new(
            names.into_iter().map(|(schema, name)| {
                (normalized_catalog_ident(schema, grammar), normalized_catalog_ident(name, grammar))
            }),
        )
    }

    /// Return a local lookup key only when all supplied qualifiers identify this database.
    fn local_key(
        database: &str,
        name: &culprit_model::PlanRelationName,
        grammar: &GrammarProfile,
    ) -> Option<(Option<String>, String)> {
        if name.catalog.as_ref().is_some_and(|catalog| catalog.as_str() != database || name.schema.is_none()) {
            return None;
        }
        let schema = name.schema.as_ref().map(|schema| normalized_catalog_ident(schema.as_str(), grammar));
        Some((schema, normalized_catalog_ident(name.relation.as_str(), grammar)))
    }

    pub(crate) fn unique_table_name(&self, name: &str, grammar: &GrammarProfile) -> bool {
        matches!(self.lookup(None, normalized_catalog_ident(name, grammar)), Some(TableMatch::Unique(_)))
    }

    /// A plan supplies decoded identifiers. Do not split dots inside a quoted component.
    pub(crate) fn plan_relation(
        &self,
        database: &str,
        name: &culprit_model::PlanRelationName,
        grammar: &GrammarProfile,
    ) -> Option<usize> {
        let (schema, table) = Self::local_key(database, name, grammar)?;
        let TableMatch::Unique(position) = self.lookup(schema, table)? else { return None };
        Some(position)
    }

    /// A missing catalog, an ambiguous match or a foreign database cannot prove absence.
    fn missing_relation(
        &self,
        database: &str,
        name: &culprit_model::PlanRelationName,
        grammar: &GrammarProfile,
    ) -> Result<Option<String>, RefineLimitation> {
        let within_bound = |bytes| {
            if bytes > MAX_REFINE_TABLE_NAME_BYTES {
                Err(RefineLimitation::TableNameTooLarge { bytes, max_bytes: MAX_REFINE_TABLE_NAME_BYTES })
            } else {
                Ok(())
            }
        };
        // Apply the source bound before allocating a label. Quoting can expand
        // an otherwise valid name, so the final display also has a bound.
        let bytes = name
            .catalog
            .iter()
            .chain(&name.schema)
            .fold(name.relation.as_str().len(), |bytes, part| bytes + 1 + part.as_str().len());
        within_bound(bytes)?;
        let Some((schema, table)) = Self::local_key(database, name, grammar) else { return Ok(None) };
        let label = culprit_model::plan::format_plan_relation_for_grammar(name, grammar);
        within_bound(label.len())?;
        Ok((!self.is_empty() && self.lookup(schema, table).is_none()).then_some(label))
    }

    #[cfg(test)]
    fn find_target(&self, raw: &str, grammar: &GrammarProfile) -> Option<usize> {
        if raw.len() > MAX_REFINE_TABLE_NAME_BYTES {
            return None;
        }
        let parts = culprit_check_kit::sql_lint::identifier_parts_for_grammar(raw, grammar)?;
        let (name, prefix) = parts.split_last()?;
        let schema = prefix.last().map(|schema| normalized_catalog_ident(schema, grammar));
        self.lookup(schema, normalized_catalog_ident(name, grammar))?.position()
    }

    /// Every modification in the plan must resolve to one and the same catalog row.
    pub(crate) fn write_target<P, C, V, W>(
        &self,
        query: &QueryStat<P, C, V, W>,
        plan: Option<&PortablePlan>,
        database: &str,
        grammar: &GrammarProfile,
    ) -> Result<Option<WriteTarget>, RefineLimitation> {
        if query.text.len() > MAX_REFINE_SQL_BYTES {
            return Err(RefineLimitation::SqlTooLarge { bytes: query.text.len(), max_bytes: MAX_REFINE_SQL_BYTES });
        }
        let Some((_, verb)) = first_verb(&query.text, grammar) else { return Ok(None) };
        let destination =
            write_destination(&query.text, plan, grammar, |name| self.plan_relation(database, name, grammar));
        Ok(destination.map(|table| WriteTarget { verb, table }))
    }
}

/// Candidate positions stay in workload order for deterministic tie-breaking.
#[derive(Default)]
pub(crate) struct WriteSuccessorIndex {
    candidates: HashMap<WriteTarget, Vec<usize>>,
}

impl WriteSuccessorIndex {
    pub(crate) fn build<'a, P: 'a, C: 'a, V: 'a, W: 'a>(
        catalog: &TableCatalogIndex,
        database: &str,
        grammar: &GrammarProfile,
        workload: &'a Workload<P, C, V, W>,
        complete: bool,
        inputs: impl Iterator<Item = (usize, &'a QueryStat<P, C, V, W>, Option<&'a PortablePlan>)>,
    ) -> Self {
        let mut index = Self::default();
        for (position, query, plan) in inputs {
            if query.executions <= 0.0 || query_is_history(Some(workload), query, complete) {
                continue;
            }
            if let Ok(Some(target)) = catalog.write_target(query, plan, database, grammar) {
                index.candidates.entry(target).or_default().push(position);
            }
        }
        index
    }

    /// The most active other statement writing this table with the same verb, excluding earlier statements.
    pub(crate) fn find_for<'a, P, C, V, W>(
        &self,
        target: WriteTarget,
        query: &QueryStat<P, C, V, W>,
        workload: &'a Workload<P, C, V, W>,
    ) -> Option<&'a QueryStat<P, C, V, W>> {
        let started = query.first_seen.as_deref().and_then(parse_epoch_seconds);
        self.candidates
            .get(&target)?
            .iter()
            .filter_map(|&position| workload.queries.get(position))
            .filter(|candidate| candidate.id != query.id)
            .filter(|candidate| {
                candidate
                    .first_seen
                    .as_deref()
                    .and_then(parse_epoch_seconds)
                    .zip(started)
                    .is_none_or(|(theirs, ours)| theirs >= ours)
            })
            .max_by(|a, b| a.executions.total_cmp(&b.executions))
    }
}

impl<P: RefinePlan, C, V, W, Tb: RefineTable> RefineSnapshot<'_, P, C, V, W, Tb> {
    fn active_writes(
        &self,
        catalog: &TableCatalogIndex,
        profile: &Profile,
        plans: Option<CheckPlans<'_>>,
    ) -> WriteSuccessorIndex {
        let Some(workload) = self.statements.workload else { return WriteSuccessorIndex::default() };
        let inputs = self
            .statements
            .queries()
            .iter()
            .enumerate()
            .filter(|(_, q)| q.text.len() <= MAX_REFINE_SQL_BYTES && !profile.is_monitoring_text(&q.text))
            .map(|(position, q)| (position, q, admitted_query_plan(q, plans)));
        WriteSuccessorIndex::build(
            catalog,
            &self.server.database,
            profile.grammar(),
            workload,
            self.statements.complete,
            inputs,
        )
    }
}

/// A finding is about queries when its subject is one or its check declares statement dependence.
pub(crate) fn about_queries<F: RefinableFinding>(f: &F) -> bool {
    let finding = f.finding();
    !finding.queries.is_empty()
        && match f.facts().workload_dependency {
            Some(WorkloadDependency::CurrentStatements) => true,
            Some(WorkloadDependency::Independent) => false,
            None => finding.subject.kind == SubjectKind::Query,
        }
}

/// Whether fix SQL creates something in the database (an index or statistics, not an event watch or setting).
/// A text over [`MAX_REFINE_SQL_BYTES`] or [`MAX_REFINE_TOKENS`] is a limitation, not an answer.
pub fn try_creates_something_for<F: RefinableFinding>(
    f: &F,
    grammar: &GrammarProfile,
) -> std::result::Result<bool, RefineLimitation> {
    if let Some(kind) = f.facts().fix_kind {
        return Ok(matches!(kind, FixActionKind::CreateIndex | FixActionKind::AlterIndex));
    }
    match f.finding().fix.as_ref().and_then(|fix| fix.sql.as_ref()) {
        Some(culprit_model::SuggestedSql::Statement { text, .. }) => try_creates_something(text, grammar),
        Some(culprit_model::SuggestedSql::Advice(_)) => Ok(creates_index_advice(f.facts())),
        None => Ok(false),
    }
}

fn creates_index_advice(facts: &FindingFacts) -> bool {
    match facts.fix_kind {
        Some(kind) => kind == FixActionKind::CreateIndex,
        None => facts.index_advice == Some(culprit_model::finding::IndexAdviceRole::Add),
    }
}

pub fn try_creates_something(sql: &str, grammar: &GrammarProfile) -> std::result::Result<bool, RefineLimitation> {
    let tokens = match try_tokenize_bounded(sql, grammar, MAX_REFINE_SQL_BYTES, MAX_REFINE_TOKENS) {
        Ok(tokens) => tokens,
        Err(TokenizeError::InputTooLarge { bytes, max_bytes }) => {
            return Err(RefineLimitation::SqlTooLarge { bytes, max_bytes });
        }
        Err(TokenizeError::TooManyTokens { max_tokens }) => {
            return Err(RefineLimitation::TooManyTokens { max_tokens });
        }
        Err(TokenizeError::OpaqueIdentifier) => return Ok(false),
    };
    let mut has_alter_target = false;
    let mut has_alter_action = false;
    let mut prev: Option<&str> = None;
    for token in &tokens {
        let word = token.as_str();
        if let Some(previous) = prev {
            if previous.eq_ignore_ascii_case("create") && !word.eq_ignore_ascii_case("event") {
                return Ok(true);
            }
            if previous.eq_ignore_ascii_case("alter")
                && (word.eq_ignore_ascii_case("table") || word.eq_ignore_ascii_case("index"))
            {
                has_alter_target = true;
            }
        }
        if !has_alter_action
            && (word.eq_ignore_ascii_case("add")
                || word.eq_ignore_ascii_case("rebuild")
                || word.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("include")))
        {
            has_alter_action = true;
        }
        prev = Some(word);
    }
    Ok(has_alter_target && has_alter_action)
}

/// Whether the index a missing-index request creates (`missing_keys`, in its DDL's order) serves a scan filtering on
/// `scan_keys`: the index leads with a column the scan filters on.
pub fn missing_index_serves_scan(missing_keys: &[String], scan_keys: &[String]) -> bool {
    missing_keys.first().is_some_and(|lead| scan_keys.iter().any(|k| k.eq_ignore_ascii_case(lead)))
}

/// A table subject has a catalog owner. The label must agree with that
/// owner, but cannot distinguish identifiers that contain a dot.
pub(crate) fn table_subject(finding: &impl RefinableFinding) -> Option<(&str, &str)> {
    let subject = &finding.finding().subject;
    if subject.kind != SubjectKind::Table {
        return None;
    }
    let facts = finding.facts();
    let (schema, table) = if facts.refine_role == Some(FindingRole::UnindexedForeignKey) {
        crate::table_catalog::foreign_key_table(&facts.catalog_refs)?
    } else {
        crate::table_catalog::table_reference(&facts.catalog_refs)?
    };
    let name = subject.name.strip_prefix(schema)?.strip_prefix('.')?;
    (name == table).then_some((schema, table))
}

#[cfg(test)]
mod tests;
