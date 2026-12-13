//! Portable cross-finding refinement rules over admitted catalog, workload, and typed proofs.
//!
//! Each rule fixes, once for every check and engine, what no single check can see on its own:
//! two checks describing one cause, or a finding that rests on statements whose cost is behind them.

pub mod coverage;
pub mod indexes;
pub mod lifecycle;
pub mod maintenance;
pub mod merge;
pub mod presentation;
pub mod queries;
pub mod writes;

use crate::table_catalog::{TableCatalogIndex, TableMatch};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::workload_evidence::RecordedStatements;
use culprit_check_kit::evidence::query_is_history;
use culprit_check_kit::maintenance::RetentionSlotProof;
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::statement_handle::{Handle, first_verb, statement_handle_of, write_destination};
use culprit_model::catalog::{ColumnInfo, TableStat};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{
    Finding, FindingCause, FindingFacts, FindingRole, FixActionKind, SubjectKind, WorkloadDependency,
};
use culprit_model::plan::{NativePlanFacts, PlanWire, PortablePlan};
use culprit_model::refinement::RefinementDecision;
use culprit_model::resources::SizeBaseline;
use culprit_model::sql::{
    main_statement,
    scanner::{RawSpan, ScanOptions, scan_spans},
};
use culprit_model::waits::WaitStat;
use culprit_model::workload::{PlanVariant, QueryCosts, QueryStat, Workload};
use culprit_model::{CheckPlans, FindingId, Profile, ServerInfo, SnapshotBase};

use crate::regression::PlanVariantTiming;
use culprit_check_kit::sql_lint::{
    MAX_LINT_SQL_BYTES, MAX_LINT_TOKENS_PER_STATEMENT, TokenizeError, try_tokenize_bounded, unquote_ident_for_grammar,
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
pub trait PortableFacts {
    fn portable(&self) -> &FindingFacts;
    fn portable_mut(&mut self) -> &mut FindingFacts;
}

impl PortableFacts for FindingFacts {
    fn portable(&self) -> &FindingFacts {
        self
    }

    fn portable_mut(&mut self) -> &mut FindingFacts {
        self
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
    if messages.title.is_some() {
        messages.title = Some(replacement);
    }
}

/// Replace a finding's summary wholesale with plain text, clearing any stale recorded summary message.
pub(crate) fn replace_summary_text<F: RefinableFinding>(f: &mut F, replacement: String) {
    let finding = f.finding_mut();
    finding.summary = replacement;
    finding.facts.portable_mut().messages.summary = None;
}

/// Replace a finding's fix summary with plain text, clearing any stale recorded `fix_summary`.
pub(crate) fn replace_fix_summary_text<F: RefinableFinding>(f: &mut F, replacement: String) {
    let finding = f.finding_mut();
    if let Some(fix) = finding.fix.as_mut() {
        fix.summary = replacement;
    }
    finding.facts.portable_mut().messages.fix_summary = None;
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

/// Replace a finding's verify steps with plain text, clearing any stale recorded `messages.verify`.
pub(crate) fn replace_verify_text<F: RefinableFinding>(f: &mut F, lines: Vec<String>) {
    let finding = f.finding_mut();
    finding.verify = lines;
    finding.facts.portable_mut().messages.verify.clear();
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
    fn admitted_portable(&self, plans: Option<CheckPlans<'_>>) -> Option<&PortablePlan>;
}

impl RefinePlan for PortablePlan {
    fn admitted_portable(&self, plans: Option<CheckPlans<'_>>) -> Option<&PortablePlan> {
        plans?.roster().resolve(&self.engine).ok()?;
        Some(self)
    }
}

impl<F: NativePlanFacts> RefinePlan for PlanWire<F> {
    fn admitted_portable(&self, plans: Option<CheckPlans<'_>>) -> Option<&PortablePlan> {
        plans?.plan_view(self).ok().flatten().map(|view| view.wire().portable())
    }
}

pub(crate) fn admitted_query_plan<'a, P: RefinePlan, C, V, W>(
    q: &'a QueryStat<P, C, V, W>,
    plans: Option<CheckPlans<'_>>,
) -> Option<&'a PortablePlan> {
    q.plan.as_ref()?.admitted_portable(plans)
}

fn unescape_quoted_identifier(body: &str, close: char, backslash_escapes: bool) -> Option<String> {
    if !backslash_escapes {
        let doubled = format!("{close}{close}");
        return Some(body.replace(&doubled, &close.to_string()));
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let escaped = chars.next()?;
            if escaped == '\\' || escaped == close {
                out.push(escaped);
            } else if matches!(escaped, 'a' | 'b' | 'e' | 'f' | 'n' | 'r' | 't' | 'v' | '0' | 'x' | 'u' | 'U') {
                // Fail closed on C/hex/Unicode escape sequences rather than misdecoding them.
                return None;
            } else {
                out.push(escaped);
            }
        } else if c == close && chars.peek() == Some(&close) {
            chars.next();
            out.push(close);
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn refine_identifier_parts(value: &str, grammar: &GrammarProfile) -> Option<Vec<(String, bool)>> {
    let mut parts = Vec::new();
    let mut expect_ident = true;
    let mut failed = false;
    scan_spans(value, ScanOptions::for_editor(grammar), |span| match span {
        RawSpan::Whitespace(_) => true,
        RawSpan::Word(word) if expect_ident => {
            if word.is_empty() {
                failed = true;
                return false;
            }
            parts.push((word.to_owned(), false));
            expect_ident = false;
            true
        }
        RawSpan::QuotedIdentifier { open, close, body, closed, .. } if expect_ident => {
            if !closed {
                failed = true;
                return false;
            }
            let backslash_escapes = match open {
                '`' => grammar.backtick_identifier_backslash_escapes,
                '"' => grammar.double_quoted_identifier_backslash_escapes,
                _ => false,
            };
            let Some(unescaped) = unescape_quoted_identifier(body, close, backslash_escapes) else {
                failed = true;
                return false;
            };
            if unescaped.trim().is_empty() {
                failed = true;
                return false;
            }
            parts.push((unescaped, true));
            expect_ident = false;
            true
        }
        RawSpan::Punct(".") if !expect_ident => {
            expect_ident = true;
            true
        }
        _ => {
            failed = true;
            false
        }
    });
    if failed || expect_ident || parts.is_empty() {
        return None;
    }
    Some(parts)
}

fn normalized_refine_ident(spelling: &str, was_quoted: bool, grammar: &GrammarProfile) -> String {
    if grammar.catalog_identifier_case_may_be_ambiguous || (!was_quoted && grammar.lowercase_bare_catalog_identifiers) {
        spelling.to_ascii_lowercase()
    } else {
        spelling.to_owned()
    }
}

fn normalized_catalog_ident(catalog: &str, grammar: &GrammarProfile) -> String {
    if grammar.catalog_identifier_case_may_be_ambiguous { catalog.to_ascii_lowercase() } else { catalog.to_owned() }
}

#[cfg(test)]
fn names_table_for_grammar(object: &str, schema: &str, table: &str, grammar: &GrammarProfile) -> bool {
    TableCatalogIndex::from_names([(schema, table)], grammar).find_target(object, grammar).is_some()
}

/// Table catalog fields read by portable refinement rules.
pub trait RefineTable {
    fn schema(&self) -> &str;
    fn name(&self) -> &str;
    fn rows(&self) -> Option<f64>;
    fn dead_rows(&self) -> Option<f64>;
    fn updates(&self) -> Option<f64>;
    fn hot_updates(&self) -> Option<f64>;

    fn qualified(&self) -> String {
        format!("{}.{}", self.schema(), self.name())
    }
}

impl RefineTable for TableStat {
    fn schema(&self) -> &str {
        &self.schema
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn rows(&self) -> Option<f64> {
        self.rows
    }

    fn dead_rows(&self) -> Option<f64> {
        self.dead_rows
    }

    fn updates(&self) -> Option<f64> {
        self.updates
    }

    fn hot_updates(&self) -> Option<f64> {
        self.storage.as_ref().and_then(|storage| storage.hot_updates)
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
    /// HOT-update populations: lowercased `schema.table` -> non-HOT (`updates - hot_updates`) counts.
    pub cold_updates: BTreeMap<String, f64>,
    /// Installed-recommendation match: whether native tuning advice qualifies against the active workload population.
    pub matched_tuning_population: bool,
}

impl RefinementInputs {
    /// Compute non-HOT update populations (`updates - hot_updates`) from catalog table statistics.
    pub fn cold_updates_from_tables<Tb: RefineTable>(tables: &[Tb]) -> BTreeMap<String, f64> {
        let mut seen = BTreeSet::new();
        let mut out = BTreeMap::new();
        for table in tables {
            let key = table.qualified().to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(cold) = table.updates().zip(table.hot_updates()).map(|(updates, hot)| updates - hot) {
                out.insert(key, cold);
            }
        }
        out
    }

    /// Build portable refinement inputs directly from a `SnapshotBase`.
    pub fn from_base(base: &SnapshotBase) -> Self {
        Self {
            retention_slots: Vec::new(),
            cold_updates: Self::cold_updates_from_tables(&base.fields().tables),
            matched_tuning_population: false,
        }
    }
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
    columns: &'a [ColumnInfo],
    sizes_before: Option<&'a SizeBaseline>,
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
            &fields.columns,
            fields.sizes_before.as_ref(),
            fields.taken_at.as_str(),
            fields.workload.as_ref(),
            &fields.sources,
        )
    }
}

type LinkedQueries<'a, Query> = Option<Vec<&'a Query>>;
type SuccessorResult<'a, Query> = Result<Option<&'a Query>, RefineLimitation>;

impl<'a, P: RefinePlan, C, V, W, Tb: RefineTable> RefineSnapshot<'a, P, C, V, W, Tb> {
    pub fn new(
        server: &'a ServerInfo,
        tables: &'a [Tb],
        columns: &'a [ColumnInfo],
        sizes_before: Option<&'a SizeBaseline>,
        taken_at: &'a str,
        workload: Option<&'a Workload<P, C, V, W>>,
        sources: &[culprit_model::SourceOutcome],
    ) -> Self {
        Self { server, tables, columns, sizes_before, taken_at, statements: RecordedStatements::new(workload, sources) }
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
pub type TitleWithCost<'a> =
    dyn Fn(usize, f64, &culprit_model::i18n::Message) -> Option<culprit_model::i18n::Message> + 'a;

/// Optional host hooks keeping engine-owned thresholds and callbacks outside the portable check crate.
pub struct RefineHost<'a, F> {
    /// Minimum dead-row share relative to bloat share for dead rows to explain bloat.
    pub dead_explains_bloat: f64,
    /// Build a short human statement handle from statement text.
    pub statement_handle: fn(&str) -> Handle,
    /// Re-run plan insights on a subset of original query positions when an automatic-index finding splits.
    pub rebuild_plan_insights: Option<&'a RebuildPlanInsights<'a, F>>,
    /// Restate a heavy-query title with absolute cost in place of its time share.
    pub title_with_cost: Option<&'a TitleWithCost<'a>>,
    /// Engine-declared predicate recognizing engine-native maintenance fixes that already refresh statistics.
    pub fix_refreshes_statistics: Option<fn(&str, &GrammarProfile) -> bool>,
}

impl<F> RefineHost<'_, F> {
    /// Pure portable defaults without Core callbacks.
    pub fn portable() -> Self {
        Self {
            dead_explains_bloat: 0.9,
            statement_handle: statement_handle_of,
            rebuild_plan_insights: None,
            title_with_cost: None,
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
        (self.host.statement_handle)(&q.text)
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
    RefinePolicy::Writes(writes::Policy::DeadRows),
    RefinePolicy::Writes(writes::Policy::ColdUpdates),
    RefinePolicy::Writes(writes::Policy::LargeValues),
    RefinePolicy::Maintenance(maintenance::Policy::Compiles),
    RefinePolicy::Maintenance(maintenance::Policy::Statistics),
    RefinePolicy::Maintenance(maintenance::Policy::Slot),
    RefinePolicy::Coverage(coverage::Policy::Heavy),
    // Statements whose cost is behind them.
    RefinePolicy::Lifecycle(lifecycle::Policy::Stopped),
    RefinePolicy::Lifecycle(lifecycle::Policy::Creation),
    RefinePolicy::Lifecycle(lifecycle::Policy::Once),
    RefinePolicy::Lifecycle(lifecycle::Policy::Gone),
    RefinePolicy::Lifecycle(lifecycle::Policy::Verification),
    RefinePolicy::Lifecycle(lifecycle::Policy::IndexWork),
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
        Tb: RefineTable,
    {
        match self {
            Self::Indexes(policy) => indexes::apply(policy, cx, findings),
            Self::Coverage(policy) => coverage::apply(policy, cx, findings),
            Self::Queries(policy) => queries::apply(policy, cx, findings),
            Self::Writes(policy) => writes::apply(policy, cx, findings),
            Self::Maintenance(policy) => maintenance::apply(policy, cx, findings),
            Self::Lifecycle(policy) => lifecycle::apply(policy, cx, findings),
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

/// Whether two table references refer to the same table under `grammar`.
/// When both include a schema qualifier, both schema and table must match; otherwise the table leaf must match.
pub(crate) fn same_table_ref(a: &str, b: &str, grammar: &GrammarProfile) -> bool {
    match (refine_identifier_parts(a, grammar), refine_identifier_parts(b, grammar)) {
        (Some(pa), Some(pb)) => match (pa.as_slice(), pb.as_slice()) {
            ([.., (sa, saq), (ta, taq)], [.., (sb, sbq), (tb, tbq)]) => {
                normalized_refine_ident(sa, *saq, grammar) == normalized_refine_ident(sb, *sbq, grammar)
                    && normalized_refine_ident(ta, *taq, grammar) == normalized_refine_ident(tb, *tbq, grammar)
            }
            ([.., (ta, taq)], [.., (tb, tbq)]) => {
                normalized_refine_ident(ta, *taq, grammar) == normalized_refine_ident(tb, *tbq, grammar)
            }
            _ => false,
        },
        _ => table_leaf_for_grammar(a, grammar) == table_leaf_for_grammar(b, grammar),
    }
}

pub(crate) fn table_leaf_for_grammar(name: &str, grammar: &GrammarProfile) -> String {
    if let Some(parts) = refine_identifier_parts(name, grammar)
        && let Some((leaf, _)) = parts.last()
    {
        return leaf.to_ascii_lowercase();
    }
    unquote_ident_for_grammar(name, grammar).rsplit('.').next().unwrap_or(name).to_ascii_lowercase()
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
        Self::from_names(tables.iter().map(|t| (t.schema(), t.name())), grammar)
    }

    fn from_names<'a>(names: impl IntoIterator<Item = (&'a str, &'a str)>, grammar: &GrammarProfile) -> Self {
        Self::new(
            names.into_iter().map(|(schema, name)| {
                (normalized_catalog_ident(schema, grammar), normalized_catalog_ident(name, grammar))
            }),
        )
    }

    #[cfg(test)]
    fn find_parts(&self, parts: &[(String, bool)], grammar: &GrammarProfile) -> Option<TableMatch> {
        let ((name, quoted), prefix) = parts.split_last()?;
        let schema = prefix.last().map(|(schema, quoted)| normalized_refine_ident(schema, *quoted, grammar));
        self.lookup(schema, normalized_refine_ident(name, *quoted, grammar))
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
        match self.find_parts(&refine_identifier_parts(raw, grammar)?, grammar)? {
            TableMatch::Unique(position) => Some(position),
            TableMatch::Ambiguous => None,
        }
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
        let Some((_, verb)) = first_verb(main_statement(&query.text)) else { return Ok(None) };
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
/// Fails cautiously (`false`) when `sql` exceeds [`MAX_REFINE_SQL_BYTES`] or [`MAX_REFINE_TOKENS`].
pub fn creates_something_for<F: RefinableFinding>(f: &F, grammar: &GrammarProfile) -> bool {
    try_creates_something_for(f, grammar).unwrap_or(false)
}

/// Like [`creates_something_for`], surfacing a typed limitation when fix SQL exceeds refine bounds.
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

pub fn creates_something(sql: &str, grammar: &GrammarProfile) -> bool {
    try_creates_something(sql, grammar).unwrap_or(false)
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

/// A finding's affected table, even when its displayed subject is a particular index.
pub(crate) fn finding_table<F: RefinableFinding>(f: &F) -> String {
    f.facts().table.as_deref().unwrap_or(&f.finding().subject.name).to_ascii_lowercase()
}

/// The position of the finding that establishes `cause` on `table` (`schema.table`, lowercased).
pub(crate) fn position_on<F: RefinableFinding>(findings: &[F], cause: FindingCause, table: &str) -> Option<usize> {
    findings.iter().position(|f| f.facts().cause == Some(cause) && finding_table(f) == table)
}

pub(crate) fn leaf(table: &str) -> &str {
    table.rsplit('.').next().unwrap_or(table)
}

#[cfg(test)]
mod tests {
    use crate::test_grammar::{BACKTICK_GRAMMAR, BRACKET_GRAMMAR, DOUBLE_GRAMMAR, test_grammar};
    use culprit_model::catalog::TableStat;
    use culprit_model::dialect::{DoubleQuote, HashLineComment, IdentifierQuote};
    use culprit_model::finding::{Actionability, Category, Finding, FindingFacts, QueryRef, Subject, SubjectKind};
    use culprit_model::plan::PortablePlan;
    use culprit_model::workload::{QueryStat, Workload};
    use culprit_model::{CheckId, EngineId, FindingId, Fix, ServerInfo, Severity};

    use super::{
        MAX_REFINE_SQL_BYTES, RefineSnapshot, TableCatalogIndex, creates_something, missing_index_serves_scan,
        names_table_for_grammar, table_leaf_for_grammar, without_database,
    };

    #[test]
    fn prose_names_lose_the_database_per_grammar() {
        assert_eq!(
            without_database(
                "CONVERT_IMPLICIT(nvarchar(200),[shop_db].[dbo].[customers].[email],0)",
                "shop_db",
                &BRACKET_GRAMMAR,
            ),
            "CONVERT_IMPLICIT(nvarchar(200),[dbo].[customers].[email],0)"
        );
        assert_eq!(without_database("[other].[dbo].[t]", "shop_db", &BRACKET_GRAMMAR), "[other].[dbo].[t]");
        assert_eq!(
            without_database(r#"scan "shop_db"."public"."orders""#, "shop_db", &DOUBLE_GRAMMAR),
            r#"scan "public"."orders""#
        );
        assert_eq!(without_database("scan `shop_db`.`orders`", "shop_db", &BACKTICK_GRAMMAR), "scan `orders`");
    }

    #[test]
    fn creates_something_uses_grammar_aware_comments_and_fails_cautiously_over_bound() {
        assert!(creates_something("CREATE INDEX ix_a ON shop.orders (id);", &DOUBLE_GRAMMAR));
        assert!(creates_something("ALTER TABLE shop.orders ADD CONSTRAINT uq UNIQUE (code);", &DOUBLE_GRAMMAR));
        assert!(!creates_something("CREATE EVENT SESSION trace_me ON SERVER ADD EVENT x;", &DOUBLE_GRAMMAR));
        assert!(!creates_something("SET lock_timeout = '2s';", &DOUBLE_GRAMMAR));
        assert!(!creates_something("/* CREATE INDEX ix_a ON shop.orders (id); */ SET x = 1;", &DOUBLE_GRAMMAR));
        assert!(!creates_something("# CREATE INDEX ix_a ON shop.orders (id);\nSET x = 1;", &BACKTICK_GRAMMAR));
        assert!(!creates_something("SELECT '-- CREATE INDEX ix_a ON shop.orders (id);';", &DOUBLE_GRAMMAR));

        let oversized = format!("CREATE INDEX ix_a ON shop.orders (id); {}", " ".repeat(MAX_REFINE_SQL_BYTES));
        assert!(oversized.len() > MAX_REFINE_SQL_BYTES);
        assert!(
            !creates_something(&oversized, &DOUBLE_GRAMMAR),
            "over-bound fix SQL must fail cautiously so fixes are never cleared blindly"
        );
    }

    #[test]
    fn schema_qualified_matching_and_grammar_unquoting_respect_schemas() {
        assert!(missing_index_serves_scan(&["Status".into(), "CreatedAt".into()], &["status".into()]));
        assert!(!missing_index_serves_scan(&["customer_id".into(), "status".into()], &["status".into()]));
        assert_eq!(table_leaf_for_grammar(r#""shop"."Orders""#, &DOUBLE_GRAMMAR), "orders");
        assert_eq!(table_leaf_for_grammar("[dbo].[Orders]", &BRACKET_GRAMMAR), "orders");
        assert!(names_table_for_grammar(r#""shop"."orders""#, "shop", "orders", &DOUBLE_GRAMMAR));
        assert!(!names_table_for_grammar(r#""archive"."orders""#, "shop", "orders", &DOUBLE_GRAMMAR));

        let (server, table, workload) = statement_fixture();
        let query = &workload.queries[0];
        let tables = [table];
        let snap = RefineSnapshot::new(&server, &tables, &[], None, "", Some(&workload), &[]);
        let index = TableCatalogIndex::build(snap.tables, &DOUBLE_GRAMMAR);
        assert!(snap.statements.is_history(query));
        let gone = |table: &str| {
            let sql = format!("UPDATE {table} SET state = 1");
            culprit_model::sql::write_relation_for_grammar(&sql, &DOUBLE_GRAMMAR)
                .is_some_and(|name| index.missing_relation(&server.database, &name, &DOUBLE_GRAMMAR).unwrap().is_some())
        };
        assert!(!gone("public.orders"));
        assert!(
            gone("archive.orders"),
            "schema-qualified absent table must not be masked by a same-named table in another schema"
        );
        assert!(!gone("orders"));
        assert!(!gone(r#""unclosed"#));
    }

    fn statement_fixture() -> (ServerInfo, TableStat, Workload) {
        let server = ServerInfo {
            engine: EngineId::from_static("fixture"),
            product: "Fixture".into(),
            version: "1.0".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "fixture".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            capabilities: Vec::new(),
            missing: Vec::new(),
        };
        let table = TableStat {
            schema: "public".into(),
            name: "orders".into(),
            rows: Some(100.0),
            total_bytes: None,
            data_bytes: None,
            index_bytes: None,
            has_primary_key: true,
            is_heap: None,
            seq_scans: None,
            seq_rows_read: None,
            index_scans: None,
            inserts: None,
            updates: None,
            deletes: None,
            dead_rows: None,
            modifications_since_analyze: None,
            last_vacuum: None,
            last_analyze: None,
            forwarded_records: None,
            xid_age: None,
            forwarded_fetches: None,
            storage: None,
            in_row_bytes: None,
            lob_bytes: None,
            overflow_bytes: None,
            partition_of: None,
            counters_since: None,
            kind: None,
            definition: None,
        };
        let query = QueryStat::<PortablePlan> {
            native_identity: None,
            native_plan_identity: None,
            requests: None,
            resolved_write_target: None,
            id: "q1".into(),
            query_hash: None,
            text: "UPDATE archive.orders SET x = 1".into(),
            recompile_on_execution: None,
            parameters: None,
            object_name: None,
            executions: 1.0,
            total_time_ms: 100.0,
            mean_time_ms: 100.0,
            max_time_ms: None,
            stddev_time_ms: None,
            cpu_time_ms: None,
            rows: None,
            logical_reads: None,
            physical_reads: None,
            temporary_work: None,
            first_seen: None,
            last_seen: None,
            plans: Vec::new(),
            variant_family: None,
            plan: None,
            waits: Vec::new(),
            waits_coverage: None,
            trend: None,
            spread: None,
            costs: None,
            rows_affected: None,
            plan_id: None,
            plan_history: None,
        };
        let workload = Workload {
            population: None,
            population_catalog: None,
            source: "fixture".into(),
            kind: None,
            windowed: false,
            log: None,
            window_start: None,
            window_end: None,
            window_hours: Some(24.0),
            total_time_ms: 100.0,
            total_cpu_ms: None,
            total_executions: 1.0,
            query_count: 1.0,
            queries: vec![query],
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: Vec::new(),
            counter_set: None,
            eviction_rounds: None,
            source_label: None,
        };
        (server, table, workload)
    }

    #[test]
    fn ambiguous_tables_are_neither_unique_write_targets_nor_absent_tables() {
        let (server, table, workload) = statement_fixture();
        let mut other = table.clone();
        other.schema = "archive".into();
        let tables = [table, other];
        let snapshot = RefineSnapshot::new(&server, &tables, &[], None, "", Some(&workload), &[]);
        let index = TableCatalogIndex::build(&tables, &DOUBLE_GRAMMAR);
        assert_eq!(index.find_target("orders", &DOUBLE_GRAMMAR), None);
        assert_eq!(index.find_target("public.orders", &DOUBLE_GRAMMAR), Some(0));
        assert_eq!(index.find_target("archive.orders", &DOUBLE_GRAMMAR), Some(1));
        assert!(snapshot.statements.is_history(&workload.queries[0]));
        let target = culprit_model::sql::write_relation_for_grammar("DELETE FROM orders", &DOUBLE_GRAMMAR).unwrap();
        assert_eq!(index.missing_relation(&server.database, &target, &DOUBLE_GRAMMAR), Ok(None));
    }

    #[test]
    fn refinement_positions_preserve_the_first_query_and_reject_missing_links() {
        let (server, _, mut workload) = statement_fixture();
        let mut later = workload.queries[0].clone();
        later.text = "SELECT 2".into();
        workload.queries.push(later);
        let mut third = workload.queries[0].clone();
        third.id = "q2".into();
        workload.queries.push(third);
        let snapshot: RefineSnapshot = RefineSnapshot::new(&server, &[], &[], None, "", Some(&workload), &[]);
        assert!(!snapshot.statements.is_indexed());
        assert_eq!(snapshot.statements.position("q1"), Some(0));
        assert_eq!(snapshot.statements.position("q2"), Some(2));
        assert_eq!(snapshot.statements.query("q1").unwrap().text, workload.query("q1").unwrap().text);
        assert!(snapshot.statements.query("q3").is_none());
        assert_eq!(snapshot.statements.linked(["q1", "q2"].into_iter()).unwrap().len(), 2);
        for ids in [["q1", "q3"], ["q3", "q2"]] {
            assert!(snapshot.statements.linked(ids.into_iter()).is_none());
            assert!(snapshot.statements.share(ids.into_iter()).is_none());
            assert!(!snapshot.statements.has_index_work(ids.into_iter()));
        }
    }

    #[test]
    fn oversized_create_statement_cannot_establish_a_creation() {
        let check_id = CheckId::parse("sample-check").unwrap();
        let finding = Finding {
            id: FindingId::new(&check_id, "s").unwrap(),
            check: check_id,
            category: Category::Indexes,
            severity: Severity::High,
            actionability: Actionability::NeedsAttention,
            confidence: culprit_model::finding::Confidence::High,
            title: String::new(),
            summary: String::new(),
            subject: Subject { kind: SubjectKind::Query, name: "q1".into() },
            impact: Default::default(),
            metrics: Vec::new(),
            queries: vec![QueryRef { id: "q1".into(), plan_node: None, note: None }],
            fix: Some(Fix {
                summary: String::new(),
                sql: Some(culprit_model::SuggestedSql::user_statement(format!(
                    "CREATE INDEX ix ON t (a); {}",
                    " ".repeat(MAX_REFINE_SQL_BYTES)
                ))),
                cost: None,
            }),
            verify: Vec::new(),
            verification_basis: Default::default(),
            caveats: Vec::new(),
            last_seen: None,
            inactive: true,
            facts: FindingFacts::default(),
        };
        assert!(!super::creates_something_for(&finding, &DOUBLE_GRAMMAR));
    }

    #[test]
    fn creates_something_enforces_token_cap_before_unbounded_allocation() {
        let wide_alter = format!("ALTER TABLE t {};", "ADD COLUMN c int, ".repeat(4_200));
        assert!(wide_alter.len() <= MAX_REFINE_SQL_BYTES);
        assert!(
            !creates_something(&wide_alter, &DOUBLE_GRAMMAR),
            "statements exceeding the refine token cap must fail closed rather than allocating unbounded tokens"
        );
        assert_eq!(
            super::try_creates_something(&wide_alter, &DOUBLE_GRAMMAR),
            Err(super::RefineLimitation::TooManyTokens { max_tokens: super::MAX_REFINE_TOKENS }),
        );
        let huge_table = "a".repeat(super::MAX_REFINE_TABLE_NAME_BYTES + 1);
        let server = ServerInfo {
            engine: EngineId::from_static("fixture"),
            product: "Fixture".into(),
            version: "1.0".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "fixture".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            capabilities: Vec::new(),
            missing: Vec::new(),
        };
        let empty: RefineSnapshot<'_, PortablePlan, (), (), (), TableStat> =
            RefineSnapshot::new(&server, &[], &[], None, "", None, &[]);
        let index = super::TableCatalogIndex::build(empty.tables, &DOUBLE_GRAMMAR);
        assert_eq!(
            index.missing_relation(
                &server.database,
                &culprit_model::PlanRelationName {
                    catalog: None,
                    schema: None,
                    relation: culprit_model::SqlIdent::new(huge_table.clone()).unwrap()
                },
                &DOUBLE_GRAMMAR
            ),
            Err(super::RefineLimitation::TableNameTooLarge {
                bytes: huge_table.len(),
                max_bytes: super::MAX_REFINE_TABLE_NAME_BYTES,
            }),
        );
    }

    #[test]
    fn table_absence_bounds_decoded_qualifiers_and_escaped_output_separately() {
        let index = TableCatalogIndex::from_names([("shop", "known")], &DOUBLE_GRAMMAR);
        let limit = super::MAX_REFINE_TABLE_NAME_BYTES;
        let mut name = culprit_model::PlanRelationName {
            catalog: None,
            schema: Some(culprit_model::SqlIdent::new("shop").unwrap()),
            relation: culprit_model::SqlIdent::new("x".repeat(limit - "shop.".len() + 1)).unwrap(),
        };
        assert_eq!(
            index.missing_relation("fixture", &name, &DOUBLE_GRAMMAR),
            Err(super::RefineLimitation::TableNameTooLarge { bytes: limit + 1, max_bytes: limit }),
        );
        name.schema = None;
        name.relation = culprit_model::SqlIdent::new("\"".repeat(limit / 2)).unwrap();
        assert_eq!(
            index.missing_relation("fixture", &name, &DOUBLE_GRAMMAR),
            Err(super::RefineLimitation::TableNameTooLarge { bytes: limit + 2, max_bytes: limit }),
        );
    }

    #[test]
    fn identifier_matching_respects_grammar_case_folding_and_sensitivity() {
        let mut pg_like = test_grammar(IdentifierQuote::DoubleQuoteDoubling, false, false, HashLineComment::Disabled);
        pg_like.lowercase_bare_catalog_identifiers = true;
        pg_like.catalog_identifier_case_may_be_ambiguous = false;

        assert!(names_table_for_grammar("public.Orders", "public", "orders", &pg_like));
        assert!(!names_table_for_grammar(r#""public"."Orders""#, "public", "orders", &pg_like));
        assert!(names_table_for_grammar(r#""public"."Orders""#, "public", "Orders", &pg_like));
        assert!(super::same_table_ref("public.Orders", "public.orders", &pg_like));
        assert!(!super::same_table_ref(r#""public"."Orders""#, r#""public"."orders""#, &pg_like));

        let mut ci_like = test_grammar(IdentifierQuote::BracketDoubling, true, false, HashLineComment::Disabled);
        ci_like.catalog_identifier_case_may_be_ambiguous = true;
        assert!(names_table_for_grammar("[Shop].[Orders]", "shop", "orders", &ci_like));
        assert!(super::same_table_ref("[Shop].[Orders]", "shop.orders", &ci_like));
    }

    #[test]
    fn identifier_matching_uses_grammar_scanner_for_backslash_escapes_and_double_quote_mode() {
        let mut backslash_ident_grammar =
            test_grammar(IdentifierQuote::BacktickBackslash, false, true, HashLineComment::SpaceOrBang);
        backslash_ident_grammar.backtick_identifier_backslash_escapes = true;
        backslash_ident_grammar.double_quoted_identifier_backslash_escapes = true;
        backslash_ident_grammar.lowercase_bare_catalog_identifiers = false;
        backslash_ident_grammar.catalog_identifier_case_may_be_ambiguous = false;

        assert!(names_table_for_grammar(r"`db\.name`.`tbl`", "db.name", "tbl", &backslash_ident_grammar));
        assert!(names_table_for_grammar(r"`a\\`.`b`", r"a\", "b", &backslash_ident_grammar));
        assert!(names_table_for_grammar(r"`a\`b`.`tbl`", "a`b", "tbl", &backslash_ident_grammar));
        assert!(!names_table_for_grammar(r"`a\`", "a", "a", &backslash_ident_grammar));
        assert!(super::same_table_ref(r"`db\.name`.`tbl`", r"`db.name`.`tbl`", &backslash_ident_grammar));
        assert!(super::same_table_ref(r"`a\\`.`b`", r"`a\\`.`b`", &backslash_ident_grammar));

        let mut string_dq_grammar =
            test_grammar(IdentifierQuote::BacktickDoubling, false, true, HashLineComment::Always);
        string_dq_grammar.default_double_quote = DoubleQuote::String;
        string_dq_grammar.catalog_identifier_case_may_be_ambiguous = true;
        assert!(names_table_for_grammar("`shop`.`orders`", "shop", "orders", &string_dq_grammar));
        assert!(
            !names_table_for_grammar(r#""shop"."orders""#, "shop", "orders", &string_dq_grammar),
            "double quotes must not be treated as identifiers when the grammar defaults them to strings"
        );
    }
}
