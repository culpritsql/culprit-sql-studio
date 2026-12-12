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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use culprit_check_kit::evidence::ran_once as kit_ran_once;
use culprit_check_kit::evidence::requirements::workload_absence_problem;
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::statement_handle::{
    Handle, app_queries_with_profile, first_verb, statement_handle_of, write_target_in,
};
use culprit_check_kit::workload_finding::{query_impact, slow_log_only};
use culprit_model::catalog::{ColumnInfo, TableStat};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{
    Finding, FindingCause, FindingFacts, FindingRole, FixActionKind, SubjectKind, WorkloadDependency,
};
use culprit_model::plan::{NativePlanFacts, NodeKind, PlanWire, PortablePlan};
use culprit_model::refinement::RefinementDecision;
use culprit_model::resources::{CleanupHorizon, SizeBaseline};
use culprit_model::sql::{
    main_statement,
    scanner::{RawSpan, ScanOptions, scan_spans},
};
use culprit_model::waits::WaitStat;
use culprit_model::workload::{PlanVariant, QueryCosts, QueryStat, StatementTemporaryWork, Workload};
use culprit_model::{CheckPlans, FindingId, Profile, ServerInfo, SnapshotBase};

use crate::regression::PlanVariantTiming;
use crate::sql_lint::{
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

/// Strip a quoted database qualifier prefix across display prose and recorded messages together.
pub(crate) fn replace_prefix_parts(
    title: &mut String,
    summary: &mut String,
    verify: &mut [String],
    caveats: &mut [String],
    fix_summary: Option<&mut String>,
    messages: &mut culprit_model::finding::FindingMessages,
    prefix: &str,
    replacement: &str,
) {
    *title = title.replace(prefix, replacement);
    *summary = summary.replace(prefix, replacement);
    for line in verify.iter_mut().chain(caveats.iter_mut()) {
        *line = line.replace(prefix, replacement);
    }
    if let Some(fix) = fix_summary {
        *fix = fix.replace(prefix, replacement);
    }
    if let Some(recorded) = &mut messages.title {
        recorded.replace_text(prefix, replacement);
    }
    if let Some(recorded) = &mut messages.summary {
        recorded.replace_text(prefix, replacement);
    }
    if let Some(recorded) = &mut messages.fix_summary {
        recorded.replace_text(prefix, replacement);
    }
    for recorded in &mut messages.verify {
        recorded.replace_text(prefix, replacement);
    }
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

pub(crate) fn admitted_query_plan<'a, P: RefinePlan, C, V, W, T>(
    q: &'a QueryStat<P, C, V, W, T>,
    plans: Option<CheckPlans<'_>>,
) -> Option<&'a PortablePlan> {
    q.plan.as_ref()?.admitted_portable(plans)
}

pub(crate) fn write_targets_portable<'g, P, C, V, W, T>(
    q: &QueryStat<P, C, V, W, T>,
    plan: Option<&PortablePlan>,
    grammar: impl FnOnce() -> &'g GrammarProfile,
) -> Vec<String> {
    let modified: Vec<String> = plan
        .into_iter()
        .flat_map(|p| p.nodes())
        .filter(|n| n.kind == NodeKind::Modify)
        .filter_map(|n| n.object.clone())
        .collect();
    if !modified.is_empty() {
        return modified;
    }
    if q.text.len() > MAX_REFINE_SQL_BYTES {
        return Vec::new();
    }
    write_target_in(&q.text, grammar()).into_iter().collect()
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

fn ident_matches_catalog(spelling: &str, was_quoted: bool, catalog: &str, grammar: &GrammarProfile) -> bool {
    if grammar.catalog_identifier_case_may_be_ambiguous {
        spelling.eq_ignore_ascii_case(catalog)
    } else if !was_quoted && grammar.lowercase_bare_catalog_identifiers {
        spelling.to_ascii_lowercase() == catalog
    } else {
        spelling == catalog
    }
}

pub(crate) fn names_table_for_grammar(object: &str, schema: &str, table: &str, grammar: &GrammarProfile) -> bool {
    let Some(parts) = refine_identifier_parts(object, grammar) else {
        return false;
    };
    match parts.as_slice() {
        [.., (s, sq), (t, tq)] => {
            ident_matches_catalog(s, *sq, schema, grammar) && ident_matches_catalog(t, *tq, table, grammar)
        }
        [(t, tq)] => ident_matches_catalog(t, *tq, table, grammar),
        [] => false,
    }
}

pub(crate) fn writes_table_portable<P: RefinePlan, C, V, W, T>(
    q: &QueryStat<P, C, V, W, T>,
    plans: Option<CheckPlans<'_>>,
    grammar: &GrammarProfile,
    schema: &str,
    table: &str,
) -> bool {
    let plan = admitted_query_plan(q, plans);
    write_targets_portable(q, plan, || grammar).iter().any(|o| names_table_for_grammar(o, schema, table, grammar))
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

/// Write-log bytes read from statement costs during write-attribution refinement.
pub trait RefineQueryCosts {
    fn log_bytes(&self) -> Option<f64>;
}

impl RefineQueryCosts for QueryCosts {
    fn log_bytes(&self) -> Option<f64> {
        self.log_bytes
    }
}

/// Plan variant timing and read metrics used by query refinement.
pub trait RefinePlanVariant: PlanVariantTiming {
    fn logical_reads(&self) -> Option<f64>;
}

impl RefinePlanVariant for PlanVariant {
    fn logical_reads(&self) -> Option<f64> {
        self.logical_reads
    }
}

/// Positive native retention proof for a replication slot uniquely holding back a complete cleanup horizon.
#[derive(Clone, Debug, PartialEq)]
pub struct RetentionSlotProof {
    pub key: String,
    pub horizon: CleanupHorizon,
    pub name: String,
    pub transactions: f64,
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
    T = StatementTemporaryWork,
    Tb: RefineTable = TableStat,
> {
    pub server: &'a ServerInfo,
    pub tables: &'a [Tb],
    pub columns: &'a [ColumnInfo],
    pub sizes_before: Option<&'a SizeBaseline>,
    pub taken_at: &'a str,
    pub workload: Option<&'a Workload<P, C, V, W, T>>,
    pub workload_absence_problem: bool,
}

impl<'a> RefineSnapshot<'a> {
    /// Borrow portable refinement fields from an admitted `SnapshotBase`.
    pub fn from_base(base: &'a SnapshotBase) -> Self {
        let fields = base.fields();
        Self {
            server: &fields.server,
            tables: &fields.tables,
            columns: &fields.columns,
            sizes_before: fields.sizes_before.as_ref(),
            taken_at: fields.taken_at.as_str(),
            workload: fields.workload.as_ref(),
            workload_absence_problem: workload_absence_problem(base).is_some(),
        }
    }
}

impl<'a, P: RefinePlan, C, V, W, T, Tb: RefineTable> RefineSnapshot<'a, P, C, V, W, T, Tb> {
    pub fn queries(&self) -> &'a [QueryStat<P, C, V, W, T>] {
        self.workload.map_or(&[], |workload| workload.queries.as_slice())
    }
}

/// Optional host hooks keeping engine-owned thresholds and callbacks outside the portable check crate.
pub struct RefineHost<'a, F> {
    /// Minimum dead-row share relative to bloat share for dead rows to explain bloat.
    pub dead_explains_bloat: f64,
    /// Predicate recognizing server monitoring and catalog statements.
    pub is_monitoring_text: fn(&str) -> bool,
    /// Build a short human statement handle from statement text.
    pub statement_handle: fn(&str) -> Handle,
    /// Re-run plan insights on a subset of query IDs when an automatic-index finding splits.
    pub rebuild_plan_insights: Option<&'a dyn Fn(&[String], &FindingId) -> Option<F>>,
    /// Restate a heavy-query title with absolute cost in place of its time share.
    pub title_with_cost:
        Option<&'a dyn Fn(&str, f64, &culprit_model::i18n::Message) -> Option<culprit_model::i18n::Message>>,
    /// Engine-declared predicate recognizing engine-native maintenance fixes that already refresh statistics.
    pub fix_refreshes_statistics: Option<fn(&str, &GrammarProfile) -> bool>,
}

impl<F> RefineHost<'_, F> {
    /// Pure portable defaults without Core callbacks.
    pub fn portable() -> Self {
        Self {
            dead_explains_bloat: 0.9,
            is_monitoring_text: |_| false,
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
    T = StatementTemporaryWork,
    Tb: RefineTable = TableStat,
> {
    pub snapshot: RefineSnapshot<'a, P, C, V, W, T, Tb>,
    pub profile: &'static Profile,
    pub plans: Option<CheckPlans<'a>>,
    pub inputs: &'a RefinementInputs,
    pub host: RefineHost<'a, F>,
}

impl<'a, F> RefineContext<'a, F> {
    pub fn from_base(
        base: &'a SnapshotBase,
        profile: &'static Profile,
        plans: Option<CheckPlans<'a>>,
        inputs: &'a RefinementInputs,
    ) -> Self {
        Self { snapshot: RefineSnapshot::from_base(base), profile, plans, inputs, host: RefineHost::portable() }
    }
}

impl<F, P: RefinePlan, C, V, W, T, Tb: RefineTable> RefineContext<'_, F, P, C, V, W, T, Tb> {
    pub(crate) fn query_handle_of(&self, q: &QueryStat<P, C, V, W, T>) -> Handle {
        (self.host.statement_handle)(&q.text)
    }

    pub(crate) fn query_handle(&self, q: &QueryStat<P, C, V, W, T>) -> String {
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

    pub fn apply<F, P, C, V, W, T, Tb>(
        self,
        cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
        findings: &mut Vec<F>,
    ) -> Vec<RefinementDecision>
    where
        F: RefinableFinding,
        P: RefinePlan,
        C: RefineQueryCosts,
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

/// Run every built-in refinement policy in canonical order and return the full trace.
pub fn refine_all<F, P, C, V, W, T, Tb>(
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision>
where
    F: RefinableFinding,
    P: RefinePlan,
    C: RefineQueryCosts,
    V: RefinePlanVariant,
    Tb: RefineTable,
{
    let mut trace = Vec::new();
    for &policy in BUILTIN_POLICIES {
        trace.extend(policy.apply(cx, findings));
    }
    trace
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

/// A query that stopped running long before the window ended was most likely changed or fixed by a deploy.
pub fn query_stopped<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    q: &QueryStat<P, C, V, W, T>,
) -> Option<(f64, String)> {
    let workload = workload?;
    culprit_check_kit::evidence::query_stopped(workload, q, !workload_absence_problem)
        .map(|(silence, last)| (silence, last.to_owned()))
}

/// Whether every statement in `queries` stopped running.
pub fn all_stopped<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> bool {
    !queries.is_empty() && queries.iter().all(|q| query_stopped(workload, workload_absence_problem, q).is_some())
}

/// Silence of 20 typical intervals (at least an hour) before the window ends, out of the query's own rhythm.
pub fn query_quiet<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    q: &QueryStat<P, C, V, W, T>,
) -> Option<(f64, String)> {
    const QUIET_INTERVALS: f64 = 20.0;
    const MIN_QUIET_SECONDS: f64 = 3600.0;
    // A day and a bit: long enough that a nightly job would have come back.
    const DAILY_SECONDS: f64 = 26.0 * 3600.0;
    // One run has no rhythm to stop: that's `ran_once`, not a deploy. A slow-only log keeps only slow runs.
    if ran_once(q) || slow_log_only(workload) || workload_absence_problem {
        return None;
    }
    let workload = workload?;
    let end = workload.window_end.as_deref().and_then(parse_epoch_seconds)?;
    let span = workload.measurement_hours()? * 3600.0;
    let window_start = end - span;
    let last_text = q.last_seen.clone()?;
    let last = parse_epoch_seconds(&last_text)?;
    let first = q.first_seen.as_deref().and_then(parse_epoch_seconds).unwrap_or(window_start);
    let interval = (last - first).max(1.0) / q.executions.max(1.0);
    let silence = end - last;
    if silence < (interval * QUIET_INTERVALS).max(MIN_QUIET_SECONDS) {
        return None;
    }
    let bucket = workload
        .timeline
        .as_ref()
        .and_then(|t| Some(parse_epoch_seconds(t.starts.get(1)?)? - parse_epoch_seconds(t.starts.first()?)?))
        .unwrap_or(900.0);
    let began_inside = first - window_start > bucket.max(900.0);
    if began_inside && (last - first) < span * 0.5 && silence < DAILY_SECONDS {
        return None;
    }
    if let Some(gap) = longest_return(q, workload)
        && silence <= gap
    {
        return None;
    }
    Some((silence, last_text))
}

/// Pre-indexed catalog table lookup avoiding quadratic table scans across findings.
pub(crate) struct TableCatalogIndex {
    qualified: HashMap<(String, String), usize>,
    leaf: HashMap<String, usize>,
    empty: bool,
}

impl TableCatalogIndex {
    pub(crate) fn build<Tb: RefineTable>(tables: &[Tb], grammar: &GrammarProfile) -> Self {
        let mut qualified = HashMap::with_capacity(tables.len());
        let mut leaf = HashMap::with_capacity(tables.len());
        for (idx, t) in tables.iter().enumerate() {
            let schema = normalized_catalog_ident(t.schema(), grammar);
            let name = normalized_catalog_ident(t.name(), grammar);
            qualified.entry((schema, name.clone())).or_insert(idx);
            leaf.entry(name).or_insert(idx);
        }
        Self { qualified, leaf, empty: tables.is_empty() }
    }

    pub(crate) fn find_parts(&self, parts: &[(String, bool)], grammar: &GrammarProfile) -> Option<usize> {
        match parts {
            [.., (schema, sq), (name, nq)] => self
                .qualified
                .get(&(normalized_refine_ident(schema, *sq, grammar), normalized_refine_ident(name, *nq, grammar)))
                .copied(),
            [(name, nq)] => self.leaf.get(&normalized_refine_ident(name, *nq, grammar)).copied(),
            [] => None,
        }
    }

    pub(crate) fn find_target(&self, raw: &str, grammar: &GrammarProfile) -> Option<usize> {
        if raw.len() > MAX_REFINE_TABLE_NAME_BYTES {
            return None;
        }
        let parts = refine_identifier_parts(raw, grammar)?;
        self.find_parts(&parts, grammar)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.empty
    }
}

/// Pre-indexed active write queries grouped by `(verb, table)` so successor lookup is linear in workload size.
pub(crate) struct WriteSuccessorIndex<'a, P, C, V, W, T> {
    by_qualified: HashMap<(&'static str, String, String), Vec<(usize, &'a QueryStat<P, C, V, W, T>)>>,
    by_leaf: HashMap<(&'static str, String), Vec<(usize, &'a QueryStat<P, C, V, W, T>)>>,
}

impl<'a, P: RefinePlan, C, V, W, T> WriteSuccessorIndex<'a, P, C, V, W, T> {
    pub(crate) fn build<Tb: RefineTable>(
        snapshot: &RefineSnapshot<'a, P, C, V, W, T, Tb>,
        profile: &Profile,
        plans: Option<CheckPlans<'_>>,
        is_monitoring_text: fn(&str) -> bool,
    ) -> Self {
        let grammar = profile.grammar();
        let mut by_qualified: HashMap<(&'static str, String, String), Vec<(usize, &'a QueryStat<P, C, V, W, T>)>> =
            HashMap::new();
        let mut by_leaf: HashMap<(&'static str, String), Vec<(usize, &'a QueryStat<P, C, V, W, T>)>> = HashMap::new();
        let monitoring_policy = (profile.unqualified_monitoring_relations(), grammar);
        for (idx, o) in snapshot.queries().iter().enumerate() {
            if o.executions <= 0.0
                || o.text.len() > MAX_REFINE_SQL_BYTES
                || query_is_history(snapshot.workload, snapshot.workload_absence_problem, o)
                || culprit_check_kit::statement_handle::is_monitoring_with(
                    &o.text,
                    |text| is_monitoring_text(text),
                    || monitoring_policy,
                )
            {
                continue;
            }
            let Some((_, verb)) = first_verb(main_statement(&o.text)) else {
                continue;
            };
            let plan = admitted_query_plan(o, plans);
            let targets = write_targets_portable(o, plan, || grammar);
            let mut seen_qual = HashSet::new();
            let mut seen_leaf = HashSet::new();
            for target in targets {
                if target.len() > MAX_REFINE_TABLE_NAME_BYTES {
                    continue;
                }
                let Some(parts) = refine_identifier_parts(&target, grammar) else {
                    continue;
                };
                match parts.as_slice() {
                    [.., (schema, sq), (name, nq)] => {
                        let key = (
                            normalized_refine_ident(schema, *sq, grammar),
                            normalized_refine_ident(name, *nq, grammar),
                        );
                        if seen_qual.insert(key.clone()) {
                            by_qualified.entry((verb, key.0, key.1)).or_default().push((idx, o));
                        }
                    }
                    [(name, nq)] => {
                        let key = normalized_refine_ident(name, *nq, grammar);
                        if seen_leaf.insert(key.clone()) {
                            by_leaf.entry((verb, key)).or_default().push((idx, o));
                        }
                    }
                    [] => {}
                }
            }
        }
        Self { by_qualified, by_leaf }
    }

    pub(crate) fn find_for<Tb: RefineTable>(
        &self,
        snapshot: &RefineSnapshot<'a, P, C, V, W, T, Tb>,
        table_index: &TableCatalogIndex,
        q: &QueryStat<P, C, V, W, T>,
        grammar: &GrammarProfile,
        plans: Option<CheckPlans<'_>>,
    ) -> std::result::Result<Option<&'a QueryStat<P, C, V, W, T>>, RefineLimitation> {
        if q.text.len() > MAX_REFINE_SQL_BYTES {
            return Err(RefineLimitation::SqlTooLarge { bytes: q.text.len(), max_bytes: MAX_REFINE_SQL_BYTES });
        }
        let plan = admitted_query_plan(q, plans);
        let Some(table) = write_targets_portable(q, plan, || grammar)
            .into_iter()
            .find_map(|o| table_index.find_target(&o, grammar).map(|idx| &snapshot.tables[idx]))
        else {
            return Ok(None);
        };
        let Some((_, verb)) = first_verb(main_statement(&q.text)) else {
            return Ok(None);
        };
        let schema_key = normalized_catalog_ident(table.schema(), grammar);
        let name_key = normalized_catalog_ident(table.name(), grammar);
        let qual_candidates =
            self.by_qualified.get(&(verb, schema_key, name_key.clone())).map(Vec::as_slice).unwrap_or(&[]);
        let leaf_candidates = self.by_leaf.get(&(verb, name_key)).map(Vec::as_slice).unwrap_or(&[]);
        let best = qual_candidates
            .iter()
            .chain(leaf_candidates.iter())
            .filter(|(_, o)| o.id != q.id)
            .filter(|(_, o)| match (o.first_seen.as_deref(), q.first_seen.as_deref()) {
                (Some(theirs), Some(ours)) => {
                    parse_epoch_seconds(theirs).zip(parse_epoch_seconds(ours)).is_none_or(|(a, b)| a >= b)
                }
                _ => true,
            })
            .max_by(|(ia, a), (ib, b)| a.executions.total_cmp(&b.executions).then_with(|| ia.cmp(ib)))
            .map(|(_, o)| *o);
        Ok(best)
    }
}

/// Once `q` stopped, the statement still running that writes the same table with the same verb and did not begin
/// earlier than `q`; the one that runs most.
pub fn query_successor_in<'a, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'a, P, C, V, W, T, Tb>,
    q: &QueryStat<P, C, V, W, T>,
    profile: &Profile,
    plans: Option<CheckPlans<'_>>,
    is_monitoring_text: fn(&str) -> bool,
) -> Option<&'a QueryStat<P, C, V, W, T>> {
    try_query_successor_in(snapshot, q, profile, plans, is_monitoring_text).ok().flatten()
}

/// Like [`query_successor_in`], surfacing a typed limitation when `q.text` exceeds [`MAX_REFINE_SQL_BYTES`].
pub fn try_query_successor_in<'a, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'a, P, C, V, W, T, Tb>,
    q: &QueryStat<P, C, V, W, T>,
    profile: &Profile,
    plans: Option<CheckPlans<'_>>,
    is_monitoring_text: fn(&str) -> bool,
) -> std::result::Result<Option<&'a QueryStat<P, C, V, W, T>>, RefineLimitation> {
    if q.text.len() > MAX_REFINE_SQL_BYTES {
        return Err(RefineLimitation::SqlTooLarge { bytes: q.text.len(), max_bytes: MAX_REFINE_SQL_BYTES });
    }
    let grammar = profile.grammar();
    let plan = admitted_query_plan(q, plans);
    let Some(table) = write_targets_portable(q, plan, || grammar)
        .into_iter()
        .find_map(|o| snapshot.tables.iter().find(|t| names_table_for_grammar(&o, t.schema(), t.name(), grammar)))
    else {
        return Ok(None);
    };
    let Some((_, verb)) = first_verb(main_statement(&q.text)) else {
        return Ok(None);
    };
    let best = app_queries_with_profile(snapshot.queries(), profile, is_monitoring_text)
        .filter(|o| {
            o.id != q.id
                && o.executions > 0.0
                && o.text.len() <= MAX_REFINE_SQL_BYTES
                && !query_is_history(snapshot.workload, snapshot.workload_absence_problem, o)
        })
        .filter(|o| first_verb(main_statement(&o.text)).is_some_and(|(_, v)| v == verb))
        .filter(|o| writes_table_portable(o, plans, grammar, table.schema(), table.name()))
        .filter(|o| match (o.first_seen.as_deref(), q.first_seen.as_deref()) {
            (Some(theirs), Some(ours)) => {
                parse_epoch_seconds(theirs).zip(parse_epoch_seconds(ours)).is_none_or(|(a, b)| a >= b)
            }
            _ => true,
        })
        .max_by(|a, b| a.executions.total_cmp(&b.executions));
    Ok(best)
}

/// A statement seen once in the window.
pub fn ran_once<P, C, V, W, T>(query: &QueryStat<P, C, V, W, T>) -> bool {
    kit_ran_once(query)
}

/// Whether a statement's cost is behind it: it stopped running, or it ran once.
pub fn query_is_history<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    q: &QueryStat<P, C, V, W, T>,
) -> bool {
    ran_once(q) || query_stopped(workload, workload_absence_problem, q).is_some()
}

/// The longest stretch of empty timeline buckets the query came back after, widened by the two partial buckets around
/// it. `None` when it never paused for a whole bucket.
pub fn longest_return<P, C, V, W, T>(q: &QueryStat<P, C, V, W, T>, workload: &Workload<P, C, V, W, T>) -> Option<f64> {
    let trend = q.trend.as_ref()?;
    let timeline = workload.timeline.as_ref()?;
    let at = |i: usize| timeline.starts.get(i).and_then(|s| parse_epoch_seconds(s));
    let width = at(1)? - at(0)?;
    let mut last_active = None;
    let mut longest_empty = 0;
    for (i, sample) in trend.executions.iter().enumerate() {
        match sample {
            Some(runs) if *runs > 0.0 => {
                if let Some(last) = last_active {
                    longest_empty = longest_empty.max(i - last - 1);
                }
                last_active = Some(i);
            }
            None => last_active = None,
            _ => {}
        }
    }
    (longest_empty > 0).then(|| (longest_empty + 2) as f64 * width)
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

/// Whether a statement's last run is only the oldest of Culprit's scans that tracked it.
pub fn last_ran_by_first_scan<P, C, V, W, T>(workload: &Workload<P, C, V, W, T>, last: &str) -> bool {
    let first = workload.timeline.as_ref().and_then(|t| t.starts.first()).and_then(|s| parse_epoch_seconds(s));
    !workload.is_windowed()
        && first.zip(parse_epoch_seconds(last)).is_some_and(|(first, last)| (first - last).abs() < 1.0)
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

/// A finding's share of database time when it matches the share of the statements it lists.
pub(crate) fn share_of_listed<F, P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>, f: &F) -> Option<f64>
where
    F: RefinableFinding,
{
    let f = f.finding();
    let workload = workload?;
    let share = f.impact.db_time_share?;
    let listed: Vec<&QueryStat<P, C, V, W, T>> =
        f.queries.iter().map(|r| workload.query(&r.id)).collect::<Option<_>>()?;
    let theirs = query_impact(workload, &listed)?.share;
    ((theirs - share).abs() <= 0.0005).then_some(share)
}

/// The position of the finding that establishes `cause` on `table` (`schema.table`, lowercased).
pub(crate) fn position_on<F: RefinableFinding>(findings: &[F], cause: FindingCause, table: &str) -> Option<usize> {
    findings.iter().position(|f| f.facts().cause == Some(cause) && finding_table(f) == table)
}

pub(crate) fn leaf(table: &str) -> &str {
    table.rsplit('.').next().unwrap_or(table)
}

/// Whether a table the statements behind a finding read is absent from the catalog and every linked statement is history.
/// Schema-qualified targets match `(schema, table)` directly; unparseable targets fail cautiously (`false`).
pub(crate) fn table_gone<P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
    table: &str,
    grammar: &GrammarProfile,
    statements: &[&QueryStat<P, C, V, W, T>],
) -> bool {
    let index = TableCatalogIndex::build(snapshot.tables, grammar);
    try_table_gone_indexed(snapshot, &index, table, grammar, statements).unwrap_or(false)
}

pub(crate) fn try_table_gone_indexed<P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
    table_index: &TableCatalogIndex,
    table: &str,
    grammar: &GrammarProfile,
    statements: &[&QueryStat<P, C, V, W, T>],
) -> std::result::Result<bool, RefineLimitation> {
    if table.len() > MAX_REFINE_TABLE_NAME_BYTES {
        return Err(RefineLimitation::TableNameTooLarge { bytes: table.len(), max_bytes: MAX_REFINE_TABLE_NAME_BYTES });
    }
    let Some(parts) = refine_identifier_parts(table, grammar) else {
        return Ok(false);
    };
    let exists = table_index.find_parts(&parts, grammar).is_some();
    Ok(!table_index.is_empty()
        && !exists
        && !statements.is_empty()
        && statements.iter().all(|q| query_is_history(snapshot.workload, snapshot.workload_absence_problem, q)))
}

#[cfg(test)]
mod tests {
    use culprit_model::catalog::TableStat;
    use culprit_model::dialect::{
        Backslash, DashCommentRule, DollarQuote, DoubleQuote, GrammarProfile, HashLineComment, IdentifierQuote,
        LineCommentEnd, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
    };
    use culprit_model::finding::{Actionability, Category, Finding, FindingFacts, QueryRef, Subject, SubjectKind};
    use culprit_model::plan::PortablePlan;
    use culprit_model::workload::{QueryStat, Workload};
    use culprit_model::{CheckId, EngineId, FindingId, Fix, ServerInfo, Severity};

    use super::{
        MAX_REFINE_SQL_BYTES, RefineSnapshot, creates_something, missing_index_serves_scan, names_table_for_grammar,
        table_gone, table_leaf_for_grammar, without_database,
    };

    const fn test_grammar(
        strict_identifier_quote: IdentifierQuote,
        accept_bracket_identifiers: bool,
        accept_backtick_identifiers: bool,
        hash_line_comment: HashLineComment,
    ) -> GrammarProfile {
        GrammarProfile {
            editor_batch_word: None,
            editor_configuration_section: None,
            strict_identifier_quote,
            modes: &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
            default_double_quote: DoubleQuote::Identifier,
            default_string_backslash_escapes: false,
            ansi_quotes_sql_mode: false,
            accept_bracket_identifiers,
            accept_backtick_identifiers,
            unambiguous_double_quoted_identifiers: true,
            backtick_identifier_backslash_escapes: false,
            double_quoted_identifier_backslash_escapes: false,
            reject_identifier_backslashes_for_catalog_lookup: false,
            lowercase_bare_catalog_identifiers: false,
            catalog_identifier_case_may_be_ambiguous: false,
            statement_word_extra_continue: b"",
            predicate_case: PredicateCase::FoldAll,
            bare_predicate_keywords: &[],
            reserved_identifiers: &[],
            regular_identifier: culprit_model::dialect::RegularIdentifier::ASCII_WORD,
            dollar_quote: DollarQuote::Disabled,
            as_dollar_routine_bodies: false,
            unicode_quotes: None,
            parenthesized_parameter_prefixes: b"",
            e_prefixed_string_escapes: false,
            escape_string_continuation_space: b"",
            hash_line_comment,
            slash_line_comments: false,
            line_comment_end: LineCommentEnd::Lf,
            read_dash_comment: DashCommentRule::Always,
            span_dash_comment: DashCommentRule::Always,
            nested_block_comments: false,
            executable_comments: false,
            unclosed_quote_after_separator_is_error: false,
            fingerprint_named_parameters: b"",
            fingerprint_dollar_number_parameters: false,
            fingerprint_fold_unary_sign: true,
            fingerprint_interval_unit_prefix: None,
            insert_format_has_raw_payload: false,
            setting_text_literal: SettingTextLiteral::DoubledQuote,
            preview_limit: PreviewLimit::TrailingLimit,
            limit_offset_comma: false,
            counter_update_last_insert_id: false,
            implicit_statement_boundary: None,
            maintenance: None,
            redact_template_leads: &[],
            redact_ddl_modifiers: &[],
            redact_parameter_header: false,
            redact_explain_forms: &[],
            redact_explain_paren_options: &[],
            redact_known_non_template_leads: &[],
            redact_batch_terminator: None,
            redact_implicit_boundary_words: &[],
            redact_implicit_boundary_exceptions: &[],
            redact_cut_clauses: &[],
            redact_external_relation_functions: &[],
            redact_parameter_markers: &[],
            redact_pattern_operators: &[],
            two_part_relation_leads_with_database: false,
            redact_two_part_builtin_qualifiers: &[],
            compilation_recheck_directive: None,
        }
    }

    static BRACKET_GRAMMAR: GrammarProfile =
        test_grammar(IdentifierQuote::BracketDoubling, true, false, HashLineComment::Disabled);
    static DOUBLE_GRAMMAR: GrammarProfile =
        test_grammar(IdentifierQuote::DoubleQuoteDoubling, false, false, HashLineComment::Disabled);
    static BACKTICK_GRAMMAR: GrammarProfile =
        test_grammar(IdentifierQuote::BacktickDoubling, false, true, HashLineComment::Always);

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
            queries: vec![query.clone()],
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: Vec::new(),
            counter_set: None,
            source_label: None,
        };
        let tables = [table];
        let snap = RefineSnapshot {
            server: &server,
            tables: &tables,
            columns: &[],
            sizes_before: None,
            taken_at: "",
            workload: Some(&workload),
            workload_absence_problem: false,
        };
        assert!(!table_gone(&snap, "public.orders", &DOUBLE_GRAMMAR, &[&query]));
        assert!(
            table_gone(&snap, "archive.orders", &DOUBLE_GRAMMAR, &[&query]),
            "schema-qualified absent table must not be masked by a same-named table in another schema"
        );
        assert!(!table_gone(&snap, "orders", &DOUBLE_GRAMMAR, &[&query]));
        assert!(!table_gone(&snap, r#""unclosed"#, &DOUBLE_GRAMMAR, &[&query]));

        // Keep unused imports check clean if needed: verify oversized Finding doesn't trigger creates_something_for.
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
        let empty: RefineSnapshot<'_, PortablePlan, (), (), (), (), TableStat> = RefineSnapshot {
            server: &server,
            tables: &[],
            columns: &[],
            sizes_before: None,
            taken_at: "",
            workload: None,
            workload_absence_problem: false,
        };
        let index = super::TableCatalogIndex::build(empty.tables, &DOUBLE_GRAMMAR);
        assert_eq!(
            super::try_table_gone_indexed(&empty, &index, &huge_table, &DOUBLE_GRAMMAR, &[]),
            Err(super::RefineLimitation::TableNameTooLarge {
                bytes: huge_table.len(),
                max_bytes: super::MAX_REFINE_TABLE_NAME_BYTES,
            }),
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
