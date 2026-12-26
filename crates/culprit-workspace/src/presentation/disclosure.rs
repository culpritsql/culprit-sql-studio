//! Project an admitted report for publication without rerunning its checks.
//!
//! [`Report`], [`ReportSection`], and every retained nested projection struct are destructured
//! exhaustively (no `..`) so adding any new field breaks the build until an explicit disclosure rule
//! is assigned to it.

use culprit_model::reports::drift::{Drift, DriftItem, DriftKind, DriftSide};
use culprit_model::{hide_secrets, without_secrets};

use crate::reports::mssql::QueryStoreStatementExplanation;
use culprit_core::actual::explain_page_reads;
use culprit_core::{Report, ReportSection, ResolvedReport, SectionSet, SnapshotDraft};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::engine_owners::OwnerVisitor;
use culprit_model::redact::{public, redact_native_identity};
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_model::{LocalizedText, SectionBody, SectionStatus};
use culprit_model::{
    check_evidence::CheckAssessment,
    error::Result,
    finding::LockedCheck,
    refinement::{RefinementDecision, RefinementOutcome},
};

use crate::presentation::findings;
use crate::presentation::mask::{project_generic_section, shown_wait};
use culprit_check_kit::presentation::mask::mask_localized_text;

fn withhold_invalid_instant(value: &mut String) {
    if !value.is_empty() && culprit_model::parse_utc_instant(value).is_err() {
        *value = "…".to_owned();
    }
}

fn withhold_invalid_instant_opt(value: &mut Option<String>) {
    if let Some(text) = value {
        withhold_invalid_instant(text);
    }
}

fn bound_page_server_reads(reads: &mut String) {
    if culprit_model::Counter::from_native_decimal(reads).is_none() {
        *reads = culprit_model::REDACTED_PLACEHOLDER.to_owned();
    }
}

/// A stored prefix can end inside a quoted value or an identifier. Only a complete
/// statement carries enough context for the redactor.
pub(super) fn query_store_preview(statement: &QueryStoreStatementExplanation, policy: SqlDisclosure) -> Option<String> {
    if statement.preview_truncated && !policy.allows_original() {
        return None;
    }
    statement.preview.as_deref().map(|sql| policy.sql(sql).into_owned())
}

/// The sections of a shared report, read again from its own snapshot, so that one place decides what is hidden. A
/// section that a check added isn't in the snapshot. It follows the same recipes as a finding when its engine declares
/// it. Nobody vouches for the content of any other, so the shared report only names it.
fn shared_sections(
    source: &ResolvedReport<'_>,
    shared: &mut SnapshotDraft,
    policy: SqlDisclosure,
) -> Result<SectionSet> {
    let snapshot = source.snapshot();
    let mut sections = culprit_core::analysis::shared_sections(shared, snapshot.engine(), snapshot.roster())?;
    for added in source.wire().sections.generic() {
        if sections.section(&added.header.id).is_some() {
            continue;
        }
        let mut section = added.clone();
        project_generic_section(&mut section, policy);
        section.header.provenance = shared.section_origin()?;
        if !culprit_core::is_declared_section(added) {
            section.body = SectionBody::default();
            section.header.title = LocalizedText::engine(added.header.id.clone());
            section.header.status = SectionStatus::Unavailable;
            section.header.observed_rows = None;
            section.header.limitations = vec![culprit_model::message!("core.redact.section_omitted").into()];
        }
        sections.insert(ReportSection::Generic(Box::new(section)))?;
    }
    Ok(sections)
}

fn project_provenance(provenance: &mut culprit_model::analysis_provenance::AnalysisProvenance) {
    let culprit_model::analysis_provenance::AnalysisProvenance {
        analyzer,
        pipeline,
        extensions,
        origin,
        collection,
        previous_analyzer,
        baselines,
    } = provenance;
    public((analyzer, pipeline, extensions, origin, collection, previous_analyzer, baselines));
}

fn project_refinement(decisions: &mut [RefinementDecision], policy: SqlDisclosure) {
    for decision in decisions {
        let RefinementDecision { rule, finding, outcome, queries, tables } = decision;
        public((rule, finding, queries));
        for table in tables {
            *table = policy.object_name(table).unwrap_or_else(|| "…".into());
        }
        match outcome {
            RefinementOutcome::Historical { basis, last_seen, quiet_seconds } => {
                public((basis, last_seen, quiet_seconds));
            }
            RefinementOutcome::Quiet { last_seen, seconds } => public((last_seen, seconds)),
            RefinementOutcome::LastExecution { last_seen } => public(last_seen),
            RefinementOutcome::InsufficientEvidence { missing_queries } => public(missing_queries),
            RefinementOutcome::FixWithheld { basis } => public(basis),
            RefinementOutcome::HistoricalVerification => {}
            RefinementOutcome::Presentation { aspect } => public(aspect),
            RefinementOutcome::BeforeFix { first } => public(first),
            RefinementOutcome::Absorbed { into } => public(into),
            RefinementOutcome::EvidenceTransferred { into, queries } => public((into, queries)),
            RefinementOutcome::ColumnsCovered { by, columns } => public((by, columns)),
            RefinementOutcome::Covered { by } => public(by),
        }
    }
}

/// What `policy` lets a reader see of this report. A grant covers one engine, and a scan may hold a plan of another. The
/// findings and advice also say what that plan does, so such a report is only published masked.
pub fn policy_for(report: &ResolvedReport<'_>, policy: SqlDisclosure) -> SqlDisclosure {
    let engine = report.snapshot().engine();
    if holds_another_engine(report.wire()) { SqlDisclosure::redacted(engine) } else { policy.for_owner(engine) }
}

/// The policy for a report that its reader may see as it is: the original, or a copy that hides what it has to.
pub(crate) fn as_is(engine: culprit_model::Engine) -> SqlDisclosure {
    struct Shown;
    impl culprit_model::disclosure::QueryAccess for Shown {
        fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
            true
        }
    }
    SqlDisclosure::at_publication(engine, &Shown)
}

/// Whether any part of the report was written by another engine than the scanned one. Each type says who owns its parts,
/// so a new place for a plan is counted without being named here.
pub(crate) fn holds_another_engine(report: &Report) -> bool {
    let own = &report.snapshot.server.engine;
    OwnerVisitor::walk(report, &mut |owner| owner == own).is_err()
}

/// Project an admitted report using the grammar-aware [`SqlDisclosure::redacted`] policy.
pub fn report(source: &ResolvedReport<'_>) -> Result<Report> {
    let policy = SqlDisclosure::redacted(source.snapshot().engine());
    let mut report = source.wire().clone();
    let Report { sections, snapshot, findings, locked, summary, assessments, refinement, provenance, evidence } =
        &mut report;

    *snapshot = culprit_core::redact::redact_snapshot_in(source.snapshot())?;
    hide_secrets([&mut snapshot.id]);

    for finding in findings.iter_mut() {
        *finding = findings::shown(source, finding, policy)?;
    }

    // `locked` holds only static check IDs and missing capability enums (no database text).
    for LockedCheck { check, missing } in locked.iter() {
        public((check, missing));
    }

    // The shared copy holds what the summary is made of, so nothing else can reach its words. The costs keep the
    // evidence they were assessed from and say it again from the published workload.
    let shared = culprit_core::analysis::summarize_in(
        snapshot,
        findings,
        culprit_model::EngineAccess::admitted(source.snapshot().engine()),
    );
    let original = std::mem::replace(summary, shared);
    summary.workload_assessment = original.workload_assessment;
    if let (Some(workload), Some(assessment)) = (&snapshot.workload, &mut summary.workload_assessment) {
        for (statement, query) in assessment.statements.iter_mut().zip(&workload.queries) {
            statement.cost = workload.cost_of(query);
        }
    }
    for CheckAssessment { check, title, status, reason, reason_about, assessed_queries, unlisted, limits } in
        assessments
    {
        public((check, title, status, reason_about, assessed_queries, unlisted, limits));
        if let Some(reason) = reason.as_mut().filter(|_| !policy.allows_original()) {
            reason.share(policy.grammar());
        }
    }

    project_refinement(refinement, policy);

    project_provenance(provenance);

    // Raw replay snapshots and recorded change events stay private to the saved report on disk.
    *evidence = None;

    *sections = shared_sections(source, snapshot, policy)?;

    Ok(report)
}

/// Sanitize a schema/object/index identifier using the scanner identifier rule, withholding non-identifiers as
/// [`culprit_model::REDACTED_PLACEHOLDER`].
fn sanitize_relation_identifier(
    text: &str,
    grammar: &culprit_model::dialect::GrammarProfile,
    max_parts: usize,
) -> String {
    culprit_model::plan::sanitize_scanner_identifier(text.trim(), grammar, max_parts, false)
        .unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.to_owned())
}

/// CLI and MCP publish [`Drift`] through this shared disclosure projection.
pub fn drift(drift: &mut Drift, a: SqlDisclosure, b: SqlDisclosure, roster: &culprit_model::Roster) -> Result<()> {
    if a.allows_original() && b.allows_original() {
        return Ok(());
    }
    let Drift { a: side_a, b: side_b, summary, items } = drift;
    for side in [side_a, side_b] {
        let DriftSide { connection, environment, engine, product, version, database, taken_at, unread } = side;
        roster.require(engine)?;
        public((connection, environment, taken_at, unread));
        hide_secrets([product, version, database]);
    }
    // A sentence can quote both sides.
    let both = if a.allows_original() { b } else { a };
    *summary = both.report_text(summary);
    for DriftItem { kind, presence, subject, title, a: has_a, b: has_b, sql, sql_for } in items {
        public(presence);
        *subject = culprit_model::redact::shown_name(subject, both.grammar());
        *title = both.report_text(title);
        for (text, policy) in [(has_a, a), (has_b, b)] {
            hide_secrets(text.as_mut());
            // An index can have a filter, and a filter holds values.
            if let (DriftKind::Index, Some(text)) = (&*kind, text) {
                *text = policy.expression(text).into_owned();
            }
        }
        // A proposed statement can copy a definition from the opposite side.
        (*sql, *sql_for) = (None, None);
    }
    Ok(())
}

const ADVICE_QUERY_CHARS: usize = 240;

/// Project each complete statement first, then bound its displayed SQL on the admitted owner's token boundaries.
/// The local desktop view provides the original text. Public routes pass their own revalidated SQL policy.
pub(crate) fn advice_query_previews(
    advice: &mut culprit_model::reports::advice::IndexAdvice,
    grammar: &culprit_model::GrammarProfile,
    project: impl Fn(&str) -> std::borrow::Cow<'_, str>,
) {
    let candidate_queries = advice.candidates.iter_mut().flat_map(|candidate| &mut candidate.queries);
    let table_queries = advice.tables.iter_mut().flat_map(|table| &mut table.queries);
    for query in candidate_queries.chain(table_queries).chain(&mut advice.rewrites) {
        let culprit_model::reports::advice::AdviceQuery { id, text, share, runs_per_day } = query;
        public((id, share, runs_per_day));
        *text = culprit_model::sql::scanner::one_line_template(&project(text), grammar, ADVICE_QUERY_CHARS);
    }
}

/// The first field of a qualified table name can be a database. Ask the same relation
/// projection used by query handles before treating it as a publishable schema.
pub(crate) fn project_advice_relation(schema: &mut String, table: &mut String, policy: SqlDisclosure) {
    let grammar = policy.grammar();
    *schema = sanitize_relation_identifier(schema, grammar, 1);
    *table = sanitize_relation_identifier(table, grammar, 1);
}

mod advisor;
pub(crate) use advisor::digest_advice;
pub use advisor::index_advice;

mod verification;
pub use verification::{VerificationIdentities, redact_verification, verification};

/// One shared disclosure projection for a timeline event inside [`changes`] and the events tool.
pub fn change_event(event: &mut culprit_core::ChangeEvent, policy: SqlDisclosure) {
    let culprit_core::ChangeEvent {
        id,
        kind,
        source,
        action,
        at,
        after,
        until,
        title,
        detail,
        table,
        object,
        minor,
        by,
        mark_id,
        job_execution,
    } = event;
    public((kind, source, action, minor));
    if !policy.allows_original() {
        *mark_id = None;
        withhold_invalid_instant(at);
        withhold_invalid_instant_opt(after);
        withhold_invalid_instant_opt(until);
    }
    hide_secrets([id]);
    event_words(title, detail.as_mut(), policy);
    if let Some(table) = table {
        hide_secrets([&mut table.schema]);
        hide_secrets([&mut table.name]);
    }
    *object = object.as_deref().map(|name| without_secrets(name).into_owned());
    *by = by.as_deref().map(|name| without_secrets(name).into_owned());
    *job_execution = None;
}

fn event_words(title: &mut LocalizedText, detail: Option<&mut LocalizedText>, policy: SqlDisclosure) {
    for text in std::iter::once(title).chain(detail) {
        mask_localized_text(text, policy);
    }
}

/// The words of `culprit events` for a person at their own database: only the values of a statement go, such as the one
/// in the filter of an index.
pub fn event_text(event: &mut culprit_core::ChangeEvent, policy: SqlDisclosure) {
    event_words(&mut event.title, event.detail.as_mut(), policy);
}

/// One shared disclosure projection for [`culprit_core::Changes`] across CLI JSON and other surfaces.
pub fn changes(
    changes: &mut culprit_core::Changes,
    policy: SqlDisclosure,
    roster: &culprit_model::Roster,
) -> Result<()> {
    let owner = roster.require(&changes.engine)?;
    let policy = policy.for_owner(owner);
    if policy.allows_original() {
        return Ok(());
    }
    let grammar = owner.grammar();
    let culprit_core::Changes {
        connection,
        engine,
        source,
        population,
        baseline,
        recent,
        baseline_total,
        recent_total,
        workload,
        baseline_coverage,
        recent_recorded,
        min_executions,
        threshold,
        summary,
        queries,
        unchanged,
        notes,
        periods_from_scans,
        events,
    } = changes;
    public((
        connection,
        engine,
        source,
        baseline_total,
        recent_total,
        workload,
        baseline_coverage,
        recent_recorded,
        min_executions,
        threshold,
        unchanged,
    ));

    withhold_invalid_instant(&mut baseline.start);
    withhold_invalid_instant(&mut baseline.end);
    withhold_invalid_instant(&mut recent.start);
    withhold_invalid_instant(&mut recent.end);
    if let Some(id) = population {
        redact_native_identity(id);
    }
    let share = |text: &mut culprit_model::i18n::ReportText| *text = policy.report_text(text);
    [&mut *summary].into_iter().chain(notes).chain(periods_from_scans).for_each(share);

    for query in queries {
        let culprit_model::changes::QueryChange {
            query_id,
            text,
            object_name,
            status,
            baseline,
            recent,
            ratio,
            impact_ms,
            recent_share,
            plan_switch,
            same_plan,
            headline,
            reason,
            context,
        } = query;
        public((query_id, status, baseline, recent, ratio, impact_ms, recent_share, same_plan));
        *text = policy.sql(text).into_owned();
        if let Some(object) = object_name {
            *object = sanitize_relation_identifier(object, grammar, 4);
        }
        if let Some(culprit_model::changes::PlanSwitch { from, to, from_label, to_label, at, what }) = plan_switch {
            public((from, to));
            withhold_invalid_instant_opt(at);
            [from_label, to_label, what].into_iter().flatten().for_each(share);
        }
        [&mut *headline].into_iter().chain(reason).for_each(share);
        for culprit_model::events::EventLink { event, why, strong } in context {
            public(strong);
            hide_secrets([event]);
            share(why);
        }
    }

    for event in events {
        change_event(event, policy);
    }

    Ok(())
}

/// One shared disclosure projection for [`culprit_core::QueryProgress`] across CLI JSON and other surfaces.
pub fn query_progress(
    progress: &mut culprit_core::QueryProgress,
    policy: SqlDisclosure,
    roster: &culprit_model::Roster,
) -> Result<()> {
    let owner = roster.require(&progress.engine)?;
    let policy = policy.for_owner(owner);
    if policy.allows_original() {
        return Ok(());
    }
    let culprit_core::QueryProgress {
        session,
        engine,
        taken_at,
        running,
        state,
        wait,
        wait_class,
        wait_ms,
        elapsed_ms,
        cpu_ms,
        logical_reads,
        page_server_reads,
        page_server_reads_report,
        rows_examined,
        statement,
        plan,
        nodes,
        estimate,
        hot_node,
        phase,
        phase_fraction,
        phase_basis,
        note,
        current_work,
        current_work_report,
        session_context,
        request_key,
    } = progress;
    public((
        engine,
        running,
        wait_class,
        wait_ms,
        elapsed_ms,
        cpu_ms,
        logical_reads,
        rows_examined,
        nodes,
        hot_node,
        phase_fraction,
    ));

    hide_secrets([session]);
    withhold_invalid_instant(taken_at);
    culprit_core::redact::redact_query_progress_fields(owner.spec(), state, wait, phase, phase_basis);
    use culprit_protocol::query_progress::StatementEstimate;
    match estimate {
        Some(StatementEstimate::Command { fraction, basis }) => {
            public(fraction);
            *basis = culprit_model::REDACTED_PLACEHOLDER.to_owned();
        }
        Some(StatementEstimate::OperatorRows { fraction }) => public(fraction),
        None => {}
    }
    if let Some(reads) = page_server_reads {
        bound_page_server_reads(reads);
    }
    // The count is all that these sentences are made from.
    *page_server_reads_report =
        page_server_reads.as_deref().and_then(|reads| explain_page_reads(reads, owner).ok()).map(Box::new);
    if let Some(sql) = statement {
        *sql = policy.sql(sql).into_owned();
    }
    if let Some(plan) = plan {
        let plan_owner = roster.require(plan.engine_id())?;
        if !policy.for_owner(plan_owner).allows_original() {
            let original = culprit_portable_roster::PlanView::resolve(plan, roster)?;
            *plan = culprit_core::analysis::plan_presentation::redact_plan_in(original)?;
        }
    }
    *note = note.as_ref().map(|note| policy.report_text(note));
    *current_work = None;
    *current_work_report = None;
    *session_context = None;
    // It covers the server's own name of the statement, and that can be made of the text with its values.
    *request_key = None;
    Ok(())
}

/// Deadlocks as `policy` lets a reader see them. A shared scan keeps the same of them as a masked reader sees.
pub fn deadlocks(report: &mut culprit_model::deadlock::DeadlockReport, policy: SqlDisclosure) {
    report.hide_secrets();
    if !policy.allows_original() {
        report.redact(policy.plan_profile(), policy.grammar());
    }
}

/// What is running now, as `policy` lets a reader see it. What only identifies a session to the database, or offers an
/// action on it, is left out of a masked copy.
pub fn live(live: &mut culprit_core::LiveState, policy: SqlDisclosure) {
    if policy.allows_original() {
        return;
    }
    let culprit_core::LiveState {
        activity_census,
        session_census,
        notes,
        taken_at,
        sessions,
        finished:
            culprit_core::model::FinishedRead { idle_in_transaction, blocking_incomplete, notes_beside_blocking, shortages },
        waits,
        session_actions,
        session_actions_note,
        session_action_route,
        blocking,
    } = live;
    public((waits, blocking_incomplete, notes_beside_blocking));
    *activity_census = None;
    *session_census = None;
    session_actions.clear();
    *session_actions_note = None;
    *session_action_route = None;
    for note in notes {
        *note = policy.report_text(note);
    }
    withhold_invalid_instant(taken_at);
    for session in idle_in_transaction {
        hide_secrets([session]);
    }
    for session in sessions {
        live_session(session, policy);
    }
    shortages.iter_mut().for_each(|shortage| live_shortage(shortage, policy));
    let Some(culprit_core::Blocking { chains, waiting, note }) = blocking else { return };
    public(waiting);
    *note = note.as_ref().map(|note| policy.report_text(note));
    for chain in chains {
        let culprit_core::BlockingChain {
            head,
            head_kind,
            head_ms,
            transaction_ms,
            waiters,
            longest_wait_ms,
            status,
            wait_type,
            lock,
            headline,
            advice,
            tree,
            case,
        } = chain;
        if let Some(case) = case.as_deref_mut().filter(|_| !policy.allows_original()) {
            case.redact_for_sharing(policy.grammar());
        }
        public((head_kind, head_ms, transaction_ms, waiters, longest_wait_ms, status, wait_type));
        hide_secrets([head]);
        *lock = None;
        *headline = policy.report_text(headline);
        *advice = policy.report_text(advice);
        block_node(tree, policy);
    }
}

fn live_shortage(shortage: &mut culprit_protocol::blocking::LiveShortage, policy: SqlDisclosure) {
    let culprit_protocol::blocking::LiveShortage {
        waited_for,
        headline,
        waiters,
        longest_wait_ms,
        status,
        advice,
        notes,
        case,
    } = shortage;
    public((waited_for, waiters, longest_wait_ms, status));
    for said in std::iter::once(headline).chain(advice).chain(notes) {
        *said = policy.report_text(said);
    }
    case.redact_for_sharing(policy.grammar());
}

fn block_node(node: &mut culprit_core::BlockNode, policy: SqlDisclosure) {
    let culprit_core::BlockNode { key, session, owner, transaction, context, lock, waits_for, children } = node;
    hide_secrets([session]);
    hide_secrets([key]);
    public((owner, transaction));
    *lock = None;
    *waits_for = waits_for.as_ref().map(|words| shown_wait(words, context.as_ref(), policy));
    if let Some(session) = context {
        live_session(session, policy);
    }
    for child in children {
        block_node(child, policy);
    }
}

fn live_session(session: &mut culprit_protocol::Session, policy: SqlDisclosure) {
    let culprit_protocol::Session {
        resource_usage,
        progress_eligible,
        sql_context,
        activity_key,
        id,
        action_target,
        user,
        application,
        host,
        database,
        state,
        command,
        wait,
        wait_ms,
        wait_resources,
        blocked_by,
        elapsed_ms,
        transaction_ms,
        cpu_ms,
        reads,
        sql,
        code,
        sql_unavailable,
        maintenance,
        blocking_status,
        waiting_on_lock,
    } = session;
    public((resource_usage, progress_eligible, state, command, wait, wait_ms));
    public((elapsed_ms, transaction_ms, cpu_ms, reads, sql_context, sql_unavailable));
    // These sessions were read just now, and a client's name is cleaned as it is read.
    public((user, application, host, maintenance, blocking_status, waiting_on_lock));
    *activity_key = None;
    *action_target = None;
    wait_resources.iter_mut().flatten().for_each(ObservedWaitResource::hide_value);
    hide_secrets([id]);
    *blocked_by = blocked_by.as_deref().map(|name| without_secrets(name).into_owned());
    *database = database.as_deref().map(|name| without_secrets(name).into_owned());
    if let Some(sql) = sql {
        *sql = policy.sql(sql).into_owned();
    }
    if let Some(code) = code.as_mut().filter(|_| !policy.allows_original()) {
        code.redact_for_grammar(policy.grammar());
    }
}

#[cfg(test)]
mod tests {
    use crate::reports::mssql::QueryStoreStatementExplanation;
    use culprit_model::i18n::ReportText;
    use culprit_model::reports::verification::{Verification, VerifiedFinding, VerifyStatus};

    use super::*;

    #[test]
    fn a_section_from_an_extension_is_named_but_its_words_stay_out() {
        use crate::reports::fixtures::ReportFixture;
        use culprit_model::{Counter, GenericSection, LocalizedText, SectionValue, message};

        let mut source = crate::fixture_admission::analyze_fixture(
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap(),
        );
        let outcome = culprit_model::SourceOutcome {
            source: culprit_mssql::suspect_pages::SECTION.source_id(),
            state: culprit_model::SourceState::Collected,
            reason: None,
        };
        let origin = source.snapshot.section_origin().unwrap();
        let mut declared = culprit_mssql::suspect_pages::SECTION.without_read(origin, &outcome);
        declared.body.values = vec![SectionValue {
            key: "retained_rows".into(),
            label: message!("view.suspect_pages.retained").into(),
            cell: Counter::new(42).into(),
        }];
        let mut added = GenericSection { header: declared.header.clone(), body: declared.body.clone() };
        added.header.id = "shop-orders".into();
        added.header.title = LocalizedText::engine("Orders of Alice");
        source.set_generic(vec![declared.clone(), added]);

        let shared = report(&crate::fixture_admission::admit_report(&source)).unwrap();
        let section = |id| shared.sections.section(id).unwrap();
        assert_eq!(section(culprit_mssql::suspect_pages::SECTION.id).body, declared.body);
        let named = section("shop-orders");
        assert_eq!(named.body, SectionBody::default());
        assert_eq!(named.header.title.text(), "shop-orders");
        assert_eq!(named.header.limitations, [message!("core.redact.section_omitted").into()]);
        assert!(!serde_json::to_string(&shared).unwrap().contains("Alice"));
    }

    #[test]
    fn the_batch_of_a_request_loses_its_values_and_a_module_keeps_its_name() {
        use culprit_model::{NativeIdentity, plan::DefinitionPayload};
        use culprit_protocol::activity::{CodeContent, CodeIdentity, CodePhase, RequestCode};

        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let shown = |content, policy| {
            let mut session: culprit_protocol::Session =
                serde_json::from_value(serde_json::json!({"id": "51", "state": "running"})).unwrap();
            session.code = Some(RequestCode {
                identity: CodeIdentity::new(NativeIdentity::new("02AB")),
                content,
                phase: CodePhase::Unknown,
            });
            live_session(&mut session, policy);
            assert!(session.sql.is_none());
            session.code.unwrap().content
        };
        let text = "SELECT 1; DELETE FROM orders WHERE card = 'tenant_private_literal'";
        let batch = CodeContent::Batch { text: DefinitionPayload::from_redacted_text(text.into()) };
        let masked = shown(batch.clone(), SqlDisclosure::redacted(owner));
        let CodeContent::Batch { text: DefinitionPayload::Available { text, .. } } = &masked else {
            panic!("{masked:?}")
        };
        assert!(text.contains("DELETE FROM orders") && !text.contains("tenant_private_literal"), "{text}");
        let module = CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None);
        assert_eq!(shown(module.clone(), SqlDisclosure::redacted(owner)), module);
    }

    #[test]
    fn a_statement_that_was_cut_is_not_shown_and_a_whole_one_loses_its_values() {
        use culprit_model::workload::StatementOrigin;
        use culprit_mssql_portable::reports::compilation::QueryStoreStatementBinding;

        let roster = culprit_portable_roster::builtin_roster();
        let policy = SqlDisclosure::redacted(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap());
        let mut statement = QueryStoreStatementExplanation {
            binding: QueryStoreStatementBinding::Captured,
            definition: None,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            preview: Some("SELECT tenant_private_prefix".into()),
            preview_truncated: true,
            unavailable: None,
            unavailable_explanation: None,
            explanation: culprit_model::i18n::ReportText::display_only(""),
        };
        assert!(query_store_preview(&statement, policy).is_none());

        let complete = "SELECT 'tenant_private_literal'";
        statement.preview = Some(complete.into());
        statement.preview_truncated = false;
        let shown = query_store_preview(&statement, policy).unwrap();
        assert_eq!(shown, policy.sql(complete));
        assert!(!shown.contains("tenant_private_literal"));
    }

    /// The statement of whoever has the memory holds a value, and so does a sentence that the server wrote.
    #[test]
    fn a_shortage_hides_the_values_and_keeps_who_is_responsible() {
        use culprit_core::model::live_fixture::{HAS_MEMORY, waits_for_query_memory};
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let census = waits_for_query_memory("SELECT name FROM people WHERE card = 'secret-card' ORDER BY name");
        let mut seen: culprit_core::LiveState = serde_json::from_value(serde_json::json!({
            "sessions": [], "notes": [], "waits": [], "taken_at": "2026-01-01T00:00:00Z", "session_actions": [],
            "blocking": null, "activity_census": census,
        }))
        .unwrap();
        seen.finish_read(engine.spec());
        seen.finished.shortages[0].notes.push("near 'secret-card'".into());
        assert!(serde_json::to_string(&seen.finished).unwrap().contains("secret-card"));

        let whole = seen.finished.shortages[0].clone();
        live(&mut seen, SqlDisclosure::redacted(engine));
        let shown = serde_json::to_string(&seen).unwrap();
        assert!(!shown.contains("secret-card") && shown.contains("FROM people"), "{shown}");
        let masked = &seen.finished.shortages[0];
        assert_eq!((&masked.headline, &masked.advice), (&whole.headline, &whole.advice));
        assert!(masked.case.headline.as_ref().unwrap().text().contains(HAS_MEMORY));
    }

    #[test]
    fn disclosure_bounds_timestamps_counts_and_closed_progress_text() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let policy = SqlDisclosure::redacted(owner);
        let kept_at = "2026-10-11T12:00:00Z";
        use culprit_protocol::query_progress::StatementEstimate;

        let mut progress = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::MSSQL,
            "not-a-time".into(),
        );
        progress.page_server_reads = Some("1".repeat(21));
        progress.state = Some("CANARY_STATE 'alice'".into());
        progress.wait = Some("CANARY_WAIT".into());
        progress.phase = Some("CANARY_PHASE".into());
        progress.estimate = Some(StatementEstimate::Command { fraction: 0.5, basis: "CANARY_BASIS".into() });
        progress.phase_basis = Some("CANARY_PHASE_BASIS".into());
        query_progress(&mut progress, policy, &roster).unwrap();
        assert_eq!(progress.taken_at, "…", "an unparseable progress time is withheld");
        assert_eq!(progress.page_server_reads.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.state.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.wait.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.phase.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.estimate.unwrap().basis(), culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(progress.phase_basis.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));

        let mut kept =
            culprit_core::QueryProgress::unobserved("42", culprit_portable_roster::engine_ids::MSSQL, kept_at.into());
        kept.page_server_reads = Some("9007199254740993".into());
        kept.state = Some("running".into());
        kept.estimate = Some(StatementEstimate::OperatorRows { fraction: 0.42 });
        query_progress(&mut kept, policy, &roster).unwrap();
        assert_eq!(kept.taken_at, kept_at);
        assert_eq!(kept.page_server_reads.as_deref(), Some("9007199254740993"));
        assert_eq!(kept.state.as_deref(), Some("running"));
        assert_eq!(kept.estimate.unwrap().basis(), culprit_model::t!("view.progress.weighted_rows"));

        let pg_owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let pg_policy = SqlDisclosure::redacted(pg_owner);
        let mut cross_engine = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::POSTGRES,
            kept_at.into(),
        );
        cross_engine.wait = Some("PAGEIOLATCH_SH".into());
        cross_engine.phase = Some("BACKUP DATABASE".into());
        query_progress(&mut cross_engine, pg_policy, &roster).unwrap();
        assert_eq!(cross_engine.wait.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(cross_engine.phase.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));

        let mut disguised =
            culprit_core::QueryProgress::unobserved("42", culprit_portable_roster::engine_ids::MSSQL, kept_at.into());
        disguised.estimate = Some(StatementEstimate::Command {
            fraction: 0.42,
            basis: culprit_model::t!("view.progress.weighted_rows"),
        });
        query_progress(&mut disguised, policy, &roster).unwrap();
        assert_eq!(disguised.estimate.unwrap().basis(), culprit_model::REDACTED_PLACEHOLDER);

        let mut event = culprit_core::ChangeEvent::new(
            culprit_model::events::EventKind::Restart,
            culprit_model::events::EventSource::Database,
            "subject",
            kept_at,
            culprit_model::message!("engine.history.restarted"),
        );
        event.mark_id = Some("private-mark".into());
        event.at = "not-a-time".into();
        event.after = Some("also-not".into());
        event.until = Some(kept_at.into());
        let mut changes = culprit_core::Changes {
            connection: "shop".into(),
            engine: culprit_portable_roster::engine_ids::MSSQL,
            source: culprit_model::workload::TimelineSource::IntervalHistory,
            population: None,
            baseline: culprit_model::changes::Period { start: "not-a-time".into(), end: kept_at.into() },
            recent: culprit_model::changes::Period { start: kept_at.into(), end: "2026-10-11T14:00:00Z".into() },
            baseline_total: culprit_model::changes::PeriodStats::measured(1.0, 1.0),
            recent_total: culprit_model::changes::PeriodStats::measured(1.0, 1.0),
            workload: None,
            baseline_coverage: 1.0,
            recent_recorded: true,
            min_executions: 1.0,
            threshold: 1.5,
            summary: ReportText::display_only(""),
            queries: vec![culprit_model::changes::QueryChange {
                query_id: "q".into(),
                text: "SELECT 1".into(),
                object_name: None,
                status: culprit_model::changes::ChangeStatus::Unchanged,
                baseline: None,
                recent: None,
                ratio: None,
                impact_ms: 0.0,
                recent_share: 0.0,
                plan_switch: Some(culprit_model::changes::PlanSwitch {
                    at: Some("not-a-time".into()),
                    from_label: Some(culprit_model::message!("engine.trends.step", operator = "Index Seek").into()),
                    to_label: Some(culprit_model::message!("engine.trends.step", operator = "Scan of 'lost'").into()),
                    what: Some(ReportText::display_only("read out of 'lost'")),
                    ..Default::default()
                }),
                same_plan: false,
                headline: ReportText::display_only(""),
                reason: None,
                context: Vec::new(),
            }],
            unchanged: 0,
            notes: Vec::new(),
            periods_from_scans: None,
            events: vec![event],
        };
        super::changes(&mut changes, policy, &roster).unwrap();
        assert_eq!(changes.baseline.start, "…");
        assert_eq!(changes.baseline.end, kept_at);
        assert_eq!(changes.recent.start, kept_at);
        let switch = changes.queries[0].plan_switch.as_ref().unwrap();
        assert_eq!(switch.at.as_deref(), Some("…"));
        assert_eq!((switch.from_label.as_deref(), switch.what.as_deref()), (Some("Index Seek"), Some("…")));
        assert!(!switch.to_label.as_deref().unwrap().contains("lost"), "{:?}", switch.to_label);
        assert_eq!(changes.events[0].mark_id, None);
        assert_eq!(changes.events[0].at, "…");
        assert_eq!(changes.events[0].after.as_deref(), Some("…"));
        assert_eq!(changes.events[0].until.as_deref(), Some(kept_at));

        let mut advice = culprit_model::reports::advice::IndexAdvice {
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            taken_at: "not-a-time".into(),
            ..Default::default()
        };
        index_advice(&mut advice, policy, &roster).unwrap();
        assert_eq!(advice.taken_at, "…");
    }

    #[test]
    fn shared_index_advice_says_why_in_the_same_words() {
        let roster = culprit_portable_roster::builtin_roster();
        let told = |advice: &culprit_model::reports::advice::IndexAdvice| {
            let wire = serde_json::to_value(advice).unwrap();
            let rows = ["candidates", "cleanups", "tables"].iter().flat_map(|list| wire[list].as_array().unwrap());
            let texts = rows.flat_map(|row| ["reason", "write_cost", "verify", "caveats"].map(|key| row[key].clone()));
            texts.chain([wire["counters"].clone(), wire["notes"].clone()]).map(|t| t.to_string()).collect::<Vec<_>>()
        };
        for fixture in [
            include_str!("../../../../fixtures/mssql-demo.report.json"),
            include_str!("../../../../fixtures/pg-demo.report.json"),
            include_str!("../../../../fixtures/mysql-demo.report.json"),
        ] {
            let report: Report = serde_json::from_str(fixture).unwrap();
            let advice = crate::index_advice_in(&crate::resolve_report(&report, &roster).unwrap());
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            let mut shared = advice.clone();
            index_advice(&mut shared, SqlDisclosure::redacted(owner), &roster).unwrap();
            let (shared, whole) = (told(&shared), told(&advice));
            assert!(shared.iter().filter(|text| text.len() > 40).count() > 5, "{shared:#?}");
            for (shared, whole) in shared.iter().zip(&whole) {
                // Only a condition can hold a value.
                assert!(shared == whole || (shared.contains('?') && shared.len() > 40), "{shared}\n{whole}");
            }
        }
    }

    #[test]
    fn advisor_takes_the_values_out_of_a_query_before_it_cuts_it() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let statement = format!(
            "SELECT {}x FROM [shop].[orders] WHERE note = 'private-value-{}' AND id = 9731",
            "x, ".repeat(59),
            "z".repeat(40)
        );
        // The cut falls into the value, which has no closing quote then.
        assert!(statement[..240].contains("'private-value") && !statement[..240].contains("' AND"));
        let query = report.snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "9").unwrap();
        query.text = statement.clone();
        let advice = crate::index_advice_in(&crate::resolve_report(&report, &roster).unwrap());
        let query_text = |advice: &culprit_model::reports::advice::IndexAdvice| {
            advice.candidates.iter().flat_map(|c| &c.queries).find(|q| q.id == "9").unwrap().text.clone()
        };
        assert_eq!(query_text(&advice), statement);
        let project = |policy| {
            let mut projected = advice.clone();
            index_advice(&mut projected, policy, &roster).unwrap();
            query_text(&projected)
        };
        let redacted = project(SqlDisclosure::redacted(owner));
        assert!(redacted.ends_with("FROM [shop].[orders] WHERE note = '?' AND id = ?"), "{redacted}");
        let granted = project(mssql_original_grant(&roster));
        assert!(granted.ends_with("WHERE note =…"), "a cut never splits a value: {granted}");
        assert!(redacted.chars().count() <= 240 && granted.chars().count() <= 240);
    }

    #[test]
    fn advisor_shows_the_database_or_schema_of_a_table() {
        use culprit_portable_roster::engine_ids;
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, name) in [
            (engine_ids::MYSQL, "tenant43"),
            (engine_ids::CLICKHOUSE, "tenant43"),
            (engine_ids::SQLITE, "main"),
            (engine_ids::MSSQL, "shop43"),
            (engine_ids::POSTGRES, "shop43"),
            (engine_ids::YUGABYTE, "shop43"),
        ] {
            let policy = SqlDisclosure::redacted(roster.require(&engine).unwrap());
            let mut schema = name.to_owned();
            let mut table = "orders82".to_owned();
            super::project_advice_relation(&mut schema, &mut table, policy);
            assert_eq!((schema.as_str(), table.as_str()), (name, "orders82"), "{engine:?}");
        }
    }

    #[test]
    fn index_advice_binds_the_advice_owner_before_keeping_original_sql() {
        let roster = culprit_portable_roster::builtin_roster();
        let postgres = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        struct Grant;
        impl culprit_model::disclosure::QueryAccess for Grant {
            fn allows_original_sql(&self, owner: &culprit_model::EngineId) -> bool {
                owner == &culprit_portable_roster::engine_ids::POSTGRES
            }
        }
        let policy = SqlDisclosure::at_publication(postgres, &Grant);
        assert!(policy.allows_original());
        let mut advice = culprit_model::reports::advice::IndexAdvice {
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            candidates: vec![culprit_model::reports::advice::IndexCandidate {
                schema: "shop".into(),
                table: "orders".into(),
                keys: vec!["id".into()],
                include: Vec::new(),
                source: culprit_model::reports::advice::CandidateSource::Optimizer,
                reason: Default::default(),
                sql: Some(culprit_model::SuggestedSql::user_statement("SELECT 'CANARY_SQL'")),
                filter: None,
                widens: None,
                queries: Vec::new(),
                requests: Vec::new(),
                db_time_share: None,
                lookups: None,
                estimated_improvement: None,
                table_rows: None,
                writes_per_day: None,
                write_cost: None,
                verify: Vec::new(),
                finding_id: None,
            }],
            ..Default::default()
        };
        index_advice(&mut advice, policy, &roster).unwrap();
        assert_ne!(
            crate::fixture_admission::granted_suggested(
                advice.engine.as_ref().unwrap(),
                advice.candidates[0].sql.as_ref()
            )
            .as_deref(),
            Some("SELECT 'CANARY_SQL'"),
            "a grant for another engine must not keep the advice owner's SQL"
        );
    }

    fn mssql_original_grant(roster: &culprit_model::Roster) -> SqlDisclosure {
        struct Grant;
        impl culprit_model::disclosure::QueryAccess for Grant {
            fn allows_original_sql(&self, owner: &culprit_model::EngineId) -> bool {
                owner == &culprit_portable_roster::engine_ids::MSSQL
            }
        }
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        SqlDisclosure::at_publication(owner, &Grant)
    }

    /// Each text of the report is planted: a name with a password in it, and anything else with a value.
    #[test]
    fn a_deadlock_shows_no_reader_a_password_and_a_masked_reader_no_value() {
        use culprit_model::deadlock::{
            Deadlock, DeadlockFix, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder, classify_in,
        };

        let roster = culprit_portable_roster::builtin_roster();
        let granted = mssql_original_grant(&roster);
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let name = |field: &str| format!("{field};Pwd=SECRET_{field}");
        // A stored record can hold a client's name as it was before it was cleaned.
        let client = |field: &str| Some(serde_json::from_value(name(field).into()).unwrap());
        let value = |field: &str| format!("VALUE_{field} = 'x'");
        let sql = |field: &str| format!("SELECT id FROM dbo.orders WHERE note = 'VALUE_{field}'");
        let lock = |field: &str| vec![LockHolder { process: name(field), mode: Some(value(&format!("{field}_mode"))) }];
        let process = DeadlockProcess {
            id: name("process"),
            session: Some(name("session")),
            victim: true,
            statement: Some(sql("statement")),
            statement_is_cut: true,
            // Its type takes nothing but a hash.
            query_hash: culprit_model::QueryHash::read("0xEF52B103E8B9B8CA"),
            is_only_batch: true,
            procedure: Some(value("procedure")),
            login: client("login"),
            host: client("host"),
            application: client("application"),
            database: Some(name("database")),
            isolation: Some(value("isolation")),
            wait_mode: Some(value("wait_mode")),
            log_used: Some(1.0),
        };
        let resource = DeadlockResource {
            id: value("lock"),
            kind: value("kind"),
            object: Some(value("object")),
            index: Some(value("index")),
            holders: lock("holder"),
            waiters: lock("waiter"),
        };
        let fix = |advice| DeadlockFix {
            title: value("title"),
            detail: value("detail"),
            sql: advice,
            finding: Some(value("finding")),
            kind: None,
            messages: Default::default(),
        };
        let mut told = Deadlock::new(&name("graph"), Some(value("at")), vec![process], vec![resource]);
        told.id = value("id");
        told.objects = vec![value("objects")];
        told.headline = value("headline");
        told.explanation = value("explanation");
        told.fixes = vec![fix(None)];

        // This one is told by a recipe of ours, which quotes both statements, and has SQL to copy.
        let quoted = |id: &str| DeadlockProcess { id: id.into(), statement: Some(sql(id)), ..Default::default() };
        let row = |holder: &str, waiter: &str| DeadlockResource {
            kind: "keylock".into(),
            holders: vec![LockHolder { process: holder.into(), mode: Some("X".into()) }],
            waiters: vec![LockHolder { process: waiter.into(), mode: Some("S".into()) }],
            ..Default::default()
        };
        let (locks, both) = (vec![row("a", "b"), row("b", "a")], vec![quoted("a"), quoted("b")]);
        let mut recipe = Deadlock::new("system_health", None, both, locks);
        classify_in(owner.spec(), &mut recipe);
        let mut advice = culprit_model::AdviceSql::builder();
        advice.expression("note = 'VALUE_advice'");
        recipe.fixes.push(fix(Some(advice.build())));

        let report = DeadlockReport {
            scope: Some(culprit_model::MeasurementScope::Database),
            deadlocks: vec![told, recipe],
            source: name("source"),
            since_hours: 24.0,
            counted: Some(2.0),
            counted_since: Some(value("counted_since")),
            note: Some(LocalizedText::engine(value("note"))),
            recent_only: true,
            lock_waits_logged: Some(true),
        };
        // Written without a reader, so that nothing but this mask hides a text.
        let shown = |policy| {
            let mut shown = report.clone();
            deadlocks(&mut shown, policy);
            serde_json::to_string(&shown).unwrap()
        };
        let (whole, masked) = (shown(granted), shown(SqlDisclosure::redacted(owner)));
        for answer in [&whole, &masked] {
            assert!(!answer.contains("SECRET_"), "{answer}");
            for field in ["source", "graph", "process", "session", "login", "host", "application", "database"] {
                assert!(answer.contains(&format!("\"{field};Pwd=…\"")), "{field}: {answer}");
            }
        }
        assert!(!masked.contains("VALUE_"), "{masked}");
        assert!(masked.contains("SELECT id FROM dbo.orders WHERE note = "), "{masked}");
        assert!(masked.contains(r#""query_hash":"EF52B103E8B9B8CA""#), "{masked}");
        let recorded = [
            "id",
            "statement",
            "procedure",
            "isolation",
            "wait_mode",
            "lock",
            "kind",
            "object",
            "index",
            "holder_mode",
            "waiter_mode",
            "title",
            "detail",
            "finding",
            "at",
            "objects",
            "headline",
            "explanation",
            "a",
            "b",
            "advice",
            "counted_since",
            "note",
        ];
        for field in recorded {
            assert!(whole.contains(&format!("VALUE_{field}")), "{field}: {whole}");
        }
    }

    #[test]
    fn granted_disclosure_keeps_original_sql_progress_and_verification() {
        let roster = culprit_portable_roster::builtin_roster();
        let policy = mssql_original_grant(&roster);
        assert!(policy.allows_original());
        let sql = "SELECT 'CANARY_GRANTED_SQL'";

        let mut changes = culprit_core::Changes {
            connection: "shop".into(),
            engine: culprit_portable_roster::engine_ids::MSSQL,
            source: culprit_model::workload::TimelineSource::IntervalHistory,
            population: None,
            baseline: culprit_model::changes::Period { start: "not-a-time".into(), end: "2026-10-11T12:00:00Z".into() },
            recent: culprit_model::changes::Period {
                start: "2026-10-11T12:00:00Z".into(),
                end: "2026-10-11T14:00:00Z".into(),
            },
            baseline_total: culprit_model::changes::PeriodStats::measured(1.0, 1.0),
            recent_total: culprit_model::changes::PeriodStats::measured(1.0, 1.0),
            workload: None,
            baseline_coverage: 1.0,
            recent_recorded: true,
            min_executions: 1.0,
            threshold: 1.5,
            summary: ReportText::display_only("CANARY_CHANGES_SUMMARY"),
            queries: vec![culprit_model::changes::QueryChange {
                query_id: "q".into(),
                text: sql.into(),
                object_name: None,
                status: culprit_model::changes::ChangeStatus::Unchanged,
                baseline: None,
                recent: None,
                ratio: None,
                impact_ms: 0.0,
                recent_share: 0.0,
                plan_switch: None,
                same_plan: false,
                headline: ReportText::display_only(""),
                reason: None,
                context: Vec::new(),
            }],
            unchanged: 0,
            notes: Vec::new(),
            periods_from_scans: None,
            events: Vec::new(),
        };
        super::changes(&mut changes, policy, &roster).unwrap();
        assert_eq!(changes.queries[0].text, sql, "a grant for this engine keeps the change SQL");
        assert_eq!(changes.baseline.start, "not-a-time");
        assert_eq!(changes.summary, "CANARY_CHANGES_SUMMARY");

        let mut progress = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::MSSQL,
            "not-a-time".into(),
        );
        progress.statement = Some(sql.into());
        progress.state = Some("CANARY_STATE 'alice'".into());
        query_progress(&mut progress, policy, &roster).unwrap();
        assert_eq!(progress.statement.as_deref(), Some(sql), "a grant for this engine keeps the progress statement");
        assert_eq!(progress.taken_at, "not-a-time");
        assert_eq!(progress.state.as_deref(), Some("CANARY_STATE 'alice'"));

        let mut verification = Verification {
            connection: "shop".into(),
            before_report_id: Some("canary-before-report-id".into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: ReportText::display_only("POISONED_VERIFY_SUMMARY_CANARY"),
            findings: vec![VerifiedFinding {
                id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                title: ReportText::display_only("CANARY_FIXED_TITLE"),
                status: VerifyStatus::Fixed,
                before: Some(ReportText::display_only("CANARY_BEFORE_IMPACT")),
                after: None,
                note: None,
            }],
            new_findings: Vec::new(),
        };
        super::verification(&mut verification, None, policy);
        assert_eq!(verification.findings[0].title, "CANARY_FIXED_TITLE");
        assert_eq!(verification.findings[0].id, "missing-index:canary_db.shop.orders(secret_col)");
        assert_eq!(verification.before_report_id.as_deref(), Some("canary-before-report-id"));
        assert_eq!(verification.after_report_id.as_deref(), Some("canary-after-report-id"));
        assert_eq!(verification.before_taken_at, "CANARY_BAD_BEFORE_TIME");
        assert_eq!(verification.summary, "POISONED_VERIFY_SUMMARY_CANARY");
    }

    #[test]
    fn a_report_shared_twice_keeps_its_ids_and_holds_no_stamps() {
        let roster = culprit_portable_roster::builtin_roster();
        let original: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let publish = |report: &Report| super::report(&crate::resolve_report(report, &roster).unwrap()).unwrap();
        let first = publish(&original);
        let second = publish(&first);
        for shared in [&first, &second] {
            assert!(shared.findings.iter().map(|f| &f.id).eq(original.findings.iter().map(|f| &f.id)));
            assert!(serde_json::to_value(&shared.snapshot).unwrap().get("redaction_stamps").is_none());
        }
    }

    #[test]
    fn a_shared_finding_names_what_it_is_about_and_hides_the_values_of_its_text() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let query = serde_json::json!({"query_id": "2041", "qualifiers": {"query_hash": "0A"}});
        let hour = serde_json::json!({
            "interval": {"native_id": "71", "from": "2030-05-06T04:00:00Z", "until": "2030-05-06T05:00:00Z"},
            "intervals": 1,
            "work": culprit_model::workload::family::RecordedWork::nothing(),
        });
        let recorded: culprit_model::finding::FindingStatement = serde_json::from_value(serde_json::json!({
            "statement": {
                "id": {"kind": "hash-only", "hash": "0A", "schema": null},
                "basis": "query-hash-only",
                "text_digest": null,
                "differs_in": [],
                "also_in_callers": false,
                "members": [{
                    "query": query,
                    "object": "app.save_order",
                    "plans": [{"plan_id": "3307", "query": query, "qualifiers": {}}],
                    "periods": [hour],
                }],
                "omitted": null,
            },
            "shares": [],
            "over_day": [],
            "call_pattern": null,
            "omitted_plans": 0,
        }))
        .unwrap();
        let finding = report.findings.iter_mut().find(|finding| !finding.queries.is_empty()).unwrap();
        finding.facts.recorded_statement = Some(Box::new(recorded.clone()));
        let row: culprit_model::finding::OriginalRow = serde_json::from_value(serde_json::json!({
            "engine": culprit_portable_roster::engine_ids::MSSQL,
            "source": culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id,
            "capture": {"observation_id": "grant-read", "revision": null},
            "named_by": {"plan_handle": {"original": "0x0102"}, "statement_start_bytes": "0"},
            "snapshot_key": "grant-read-key",
            "observation_key": "grant-row-key",
        }))
        .unwrap();
        finding.facts.original_row = Some(Box::new(row.clone()));
        let group = culprit_model::plan::deadlock::DeadlockGroup {
            pattern: culprit_model::deadlock::DeadlockPattern::KeyLookup,
            objects: vec!["app.items".into(), "app.orders".into()],
        };
        finding.facts.deadlock_group = Some(group.clone());
        let (id, query) = (finding.id.clone(), finding.queries[0].id.clone());
        let text = "UPDATE app.orders SET note = 'private-note' WHERE id = 7";
        let queries = &mut report.snapshot.workload.as_mut().unwrap().queries;
        queries.iter_mut().find(|other| other.id == query).unwrap().text = text.into();
        let shared = super::report(&crate::resolve_report(&report, &roster).unwrap()).unwrap();
        let finding = shared.findings.iter().find(|finding| finding.id == id).unwrap();
        assert_eq!(finding.facts.recorded_statement.as_deref(), Some(&recorded));
        assert_eq!(finding.facts.original_row.as_deref(), Some(&row));
        assert_eq!(finding.facts.deadlock_group, Some(group));
        assert!(!serde_json::to_string(&shared).unwrap().contains("private-note"));
    }

    /// What a new scan says about a fix is our own wording, so an agent reads what the person who asked reads.
    #[test]
    fn a_shared_verification_says_what_changed() {
        let engine = culprit_portable_roster::engine_ids::MSSQL;
        let owner = culprit_portable_roster::builtin_roster().require(&engine).unwrap();
        let before: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut after = before.clone();
        after.findings.pop().unwrap();
        after.findings[0].impact.label = "alice@example.com owes 4217".into();
        let mut verification = culprit_core::compare_reports(&before, &after, &[]);
        let written = verification.clone();
        let identities = VerificationIdentities::resolve(owner, &before, &after, &[], true).0;
        redact_verification(&mut verification, Some(&identities));

        assert_eq!(verification.summary, written.summary);
        assert_eq!(verification.findings[0].after.as_deref(), Some("…"));
        let told = |finding: &VerifiedFinding| {
            [Some(&finding.title), finding.before.as_ref(), finding.note.as_ref()]
                .map(|text| text.map(|t| t.to_string()))
        };
        assert!(verification.findings.len() > 10);
        for (shared, written) in verification.findings.iter().zip(&written.findings) {
            assert_eq!(told(shared), told(written), "{}", written.id);
        }
    }

    #[test]
    fn redact_verification_publishes_report_ids_and_finding_ids() {
        let owner =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let kept_scan = "20261011T120001.123456789Z";
        let known = "slow-query:query-7";
        let mut verification = Verification {
            connection: "shop".into(),
            before_report_id: Some(kept_scan.into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: ReportText::display_only("POISONED_VERIFY_SUMMARY_CANARY"),
            findings: vec![
                VerifiedFinding {
                    id: known.into(),
                    title: ReportText::display_only("CANARY_STILL_TITLE"),
                    status: VerifyStatus::StillPresent,
                    before: Some(ReportText::display_only("CANARY_STILL_BEFORE")),
                    after: Some(ReportText::display_only("CANARY_STILL_AFTER")),
                    note: None,
                },
                VerifiedFinding {
                    id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                    title: ReportText::display_only("CANARY_FIXED_TITLE"),
                    status: VerifyStatus::Fixed,
                    before: Some(ReportText::display_only("CANARY_BEFORE_IMPACT")),
                    after: None,
                    note: None,
                },
            ],
            new_findings: vec![VerifiedFinding {
                id: "unused-index:canary_db.shop.ix_new".into(),
                title: ReportText::display_only("CANARY_NEW_TITLE"),
                status: VerifyStatus::New,
                before: None,
                after: Some(ReportText::display_only("CANARY_NEW_AFTER")),
                note: None,
            }],
        };
        let identities =
            VerificationIdentities { owner, finding_ids: [known.to_owned()].into(), holds_another_engine: false };
        redact_verification(&mut verification, Some(&identities));
        assert_eq!(verification.before_report_id.as_deref(), Some(kept_scan));
        assert_eq!(verification.after_report_id.as_deref(), Some("canary-after-report-id"));
        assert_eq!(verification.before_taken_at, "…");
        assert_eq!(verification.after_taken_at, "2026-10-11T14:00:00Z");
        assert_eq!(verification.findings[0].id, known);
        assert_eq!(verification.findings[1].id, "[unknown]");
        assert_eq!(verification.findings[1].title, "…");
        assert_eq!(verification.new_findings[0].id, "[unknown]");
        assert_eq!(
            verification.summary,
            culprit_model::reports::verification::summary(&verification.findings, verification.new_findings.len())
        );
        assert!(!verification.summary.contains("POISONED_VERIFY_SUMMARY_CANARY"));
    }

    #[test]
    fn a_plan_of_another_engine_is_shared_without_its_values_or_refused() {
        use culprit_model::error::ErrorCode;
        use culprit_portable_roster::engine_ids;
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let plan = crate::plan_io::read(
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Filter":"(status = 'secret-val')"}}"#,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
        let share = |engines: &[culprit_model::EngineId]| {
            let roster = culprit_portable_roster::builtin_subset(engines).unwrap();
            let owner = roster.require(&engine_ids::MSSQL).unwrap();
            let report = crate::analysis::digest_source(snapshot.clone().into(), &[], &roster, owner)?;
            super::report(&crate::resolve_report(&report, &roster)?)
        };
        let error = share(&[engine_ids::MSSQL]).unwrap_err();
        assert_eq!((error.code, error.hint.as_deref()), (ErrorCode::InvalidInput, Some("postgres")));
        let shared = serde_json::to_string(&share(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap()).unwrap();
        assert!(shared.contains("Seq Scan") && !shared.contains("secret-val"));
    }

    #[test]
    fn a_shared_summary_is_made_from_the_shared_copy() {
        let mut report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        let usage = &mut report.summary.index_usage[0];
        let original = usage.clone();
        usage.schema = "private.schema".into();
        usage.table = "private.table".into();
        usage.index = "private.index".into();
        usage.ops = vec!["private.operation".into(), "private.other".into()];

        let roster = culprit_portable_roster::builtin_roster();
        let admitted = crate::resolve_report(&report, &roster).unwrap();
        let published = super::report(&admitted).unwrap();
        assert_eq!(published.summary.index_usage[0], original);
        assert!(!serde_json::to_string(&published).unwrap().contains("private."));
        assert_eq!(report.summary.index_usage[0].ops[0], "private.operation");
    }

    #[test]
    fn a_published_storage_sentence_is_the_reports_own() {
        let report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let published = super::report(&crate::resolve_report(&report, &roster).unwrap()).unwrap();
        let said = published.summary.storage.unwrap().text;
        assert!(said.contains("has the highest recorded average"), "{said}");
        assert_eq!(said, report.summary.storage.unwrap().text);
    }

    #[test]
    fn a_statement_or_plan_is_published_only_with_a_real_time() {
        let mut report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        let started = Some("2026-10-11T12:13:46.235+02:00".to_owned());
        let queries = &mut report.snapshot.workload.as_mut().unwrap().queries;
        let at = queries.iter().position(|query| !query.plans.is_empty()).unwrap();
        let private = Some("private.text".to_owned());
        (queries[at].first_seen, queries[at].last_seen) = (started.clone(), private.clone());
        (queries[at].plans[0].first_seen, queries[at].plans[0].last_seen) = (private, started.clone());

        let roster = culprit_portable_roster::builtin_roster();
        let published = super::report(&crate::resolve_report(&report, &roster).unwrap()).unwrap();
        let shared = &published.snapshot.queries()[at];
        assert_eq!((&shared.plans[0].first_seen, &shared.plans[0].last_seen), (&None, &started));
        assert_eq!((&shared.first_seen, &shared.last_seen), (&started, &None));
    }

    #[test]
    fn a_published_index_note_still_links_to_its_finding() {
        let report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let published = super::report(&crate::resolve_report(&report, &roster).unwrap()).unwrap();
        let links = |report: &Report| {
            let at =
                |id: &culprit_model::FindingId| report.findings.iter().position(|finding| finding.id == *id).unwrap();
            report.summary.index_notes.iter().map(|note| note.finding.as_ref().map(at)).collect::<Vec<_>>()
        };
        assert_eq!(links(&published), links(&report));
        assert!(links(&report).iter().flatten().count() > 1);
    }

    #[test]
    fn a_shared_drift_shows_a_definition_and_hides_its_filters_value() {
        let roster = culprit_portable_roster::builtin_roster();
        let whole: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut filtered = whole.clone();
        filtered.snapshot.connection = "staging".into();
        let index = filtered.snapshot.indexes.iter_mut().find(|index| index.name == "ix_orders_channel").unwrap();
        index.filter = Some("([channel]='literal-873156')".into());
        let owner = roster.require(&whole.snapshot.server.engine).unwrap();
        let access = culprit_model::EngineAccess::admitted(owner);
        let original = culprit_core::analysis::drift_in(&whole, &filtered, access, access);
        assert!(original.items[0].title.contains("literal-873156"), "{:?}", original.items);
        let mut shared = original.clone();
        let policy = SqlDisclosure::redacted(owner);
        super::drift(&mut shared, policy, policy, &roster).unwrap();
        let without_value = |text: &str| text.replace("literal-873156", "?");
        for (shared, original) in shared.items.iter().zip(&original.items) {
            assert_eq!(shared.title.as_str(), without_value(&original.title));
            for (shared, original) in [(&shared.a, &original.a), (&shared.b, &original.b)] {
                assert_eq!(*shared, original.as_deref().map(without_value));
            }
        }
        assert_eq!(shared.items.len(), original.items.len());
    }

    #[test]
    fn a_shared_drift_keeps_the_banners_and_drops_a_password() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = culprit_portable_roster::engine_ids::MYSQL;
        let side = |product: &str, version: &str| DriftSide {
            connection: "primary".into(),
            environment: culprit_model::Environment::Staging,
            engine: engine.clone(),
            product: product.into(),
            version: version.into(),
            database: "billing".into(),
            taken_at: "2026-10-11T12:00:00Z".into(),
            unread: Vec::new(),
        };
        let mut drift = Drift {
            a: side("MySQL on db-01.example.test", "8.0.36-log"),
            b: side("MariaDB 11.4 password=hunter2", "11.4.2-MariaDB-ubu2404"),
            summary: Default::default(),
            items: vec![],
        };
        let policy = SqlDisclosure::redacted(roster.require(&engine).unwrap());
        super::drift(&mut drift, policy, policy, &roster).unwrap();
        assert_eq!((drift.a.product.as_str(), drift.a.version.as_str()), ("MySQL on db-01.example.test", "8.0.36-log"));
        assert_eq!(drift.b.product, "MariaDB 11.4 password=…");
        assert_eq!(drift.b.version, "11.4.2-MariaDB-ubu2404");
    }
}
