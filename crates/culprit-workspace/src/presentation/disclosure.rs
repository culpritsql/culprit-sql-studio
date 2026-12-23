//! Project an admitted report for publication without rerunning its checks.
//!
//! [`Report`], [`ReportSection`], and every retained nested projection struct are destructured
//! exhaustively (no `..`) so adding any new field breaks the build until an explicit disclosure rule
//! is assigned to it.

use culprit_check_kit::sections::Reach;
use culprit_model::reports::drift::{Drift, DriftItem};
use std::collections::BTreeMap;

use crate::reports::mssql::QueryStoreStatementExplanation;
use crate::reports::mssql::{CompilationExplanation, CompilationReport};
use crate::reports::mssql::{
    PageWaitActivityReference, PageWaitBlockingContext, PageWaitBlockingParticipation, PageWaitExplanation,
    PageWaitReport,
};
use culprit_core::page_server_read_report::{PageServerReadEntry, PageServerReadEntryIdentity, PageServerReadReport};
use culprit_core::{NativeDetail, Report, ReportSection, ResolvedReport, SectionSet, SharedDetail};
use culprit_model::catalog::{TableDdl, TableDdlItem};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::engine_owners::OwnerVisitor;
use culprit_model::finding::{ForeignKeyIndex, IndexNote, NewPlan, PlanIndexUse, StorageReading, Summary};
use culprit_model::i18n::ReportText;
use culprit_model::plan::DefinitionPayload;
use culprit_model::redact::{public, withheld};
use culprit_model::server::typed_numeric_version;
use culprit_model::{NativeQueryIdentity, SectionHeader, SensitiveKind};
use culprit_model::{
    check_evidence::CheckAssessment,
    error::Result,
    finding::LockedCheck,
    refinement::{RefinementDecision, RefinementOutcome},
    wait_resources::ObservedWaitResource,
};
use culprit_mssql_portable::reports::page_reads::PageServerReadExplanation;
use culprit_mssql_portable::reports::page_waits::PageWaitTaskReference;
use culprit_mssql_portable::reports::task_space::TaskSpaceIdentity;
use culprit_mssql_portable::reports::task_space::{TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport};

use crate::presentation::findings::{self, FixSql};
use crate::presentation::mask::{
    IdentityMasker, is_exact_measurement, is_timestamp, mask_activity_key, mask_finding_id_str, mask_localized_text,
    mask_native_identity, project_generic_section, project_jobs_section, project_report_text, project_section_header,
};

fn mask_string(value: &mut String, policy: SqlDisclosure) {
    *value = policy.opaque(value).into();
}

/// An admitted single-source detail stores its recipes in the header. Project
/// each recipe once, then keep the display-only wire fields in step with it.
fn project_detail_coverage(
    header: &mut SectionHeader,
    title: &mut ReportText,
    source_reason: &mut Option<ReportText>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    project_section_header(header, policy, masker);
    *title = ReportText::from(&header.title);
    if let Some(reason) = source_reason {
        *reason = match (header.limitations.as_slice(), header.unavailable_reasons.as_slice()) {
            ([limitation], []) => ReportText::from(limitation),
            ([], [unavailable]) => ReportText::from(&unavailable.message),
            _ => project_report_text(reason, policy, masker),
        };
    }
}

fn mask_opt_string(value: &mut Option<String>, policy: SqlDisclosure) {
    if let Some(text) = value {
        *text = policy.opaque(text).into();
    }
}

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

fn mask_strings(values: &mut [String], policy: SqlDisclosure) {
    for text in values {
        mask_string(text, policy);
    }
}

fn project_definition(payload: &mut DefinitionPayload, policy: SqlDisclosure) {
    match payload {
        DefinitionPayload::Available { text, sha256, redaction_version, recompile_on_execution } => {
            public(recompile_on_execution);
            *text = policy.sql(text).into_owned();
            *sha256 = culprit_model::Digest::sha256(text.as_bytes());
            *redaction_version = culprit_model::plan::REDACTION_VERSION;
        }
        DefinitionPayload::Unavailable { reason } => {
            public(reason);
        }
    }
}

fn project_metrics(metrics: &mut [culprit_model::Metric], policy: SqlDisclosure) {
    for culprit_model::Metric { label, value, unit, text, key } in metrics {
        public((value, unit, key));
        mask_string(label, policy);
        // A text that is only a number is a count too large for `value`, and no more private than one.
        if !text.as_deref().is_some_and(is_exact_measurement) {
            mask_opt_string(text, policy);
        }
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

fn project_query_store_statement(
    statement: &mut QueryStoreStatementExplanation,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    let published_preview = query_store_preview(statement, policy);
    let QueryStoreStatementExplanation {
        binding,
        definition,
        origin,
        monitoring_template_id,
        preview,
        preview_truncated,
        unavailable,
        unavailable_explanation,
        explanation,
    } = statement;
    public((binding, origin, preview_truncated, unavailable));
    *definition = None;
    *monitoring_template_id = masker.mask_opt(policy, SensitiveKind::NativeIdentity, monitoring_template_id.as_deref());
    *preview = published_preview;
    mask_opt_string(unavailable_explanation, policy);
    mask_string(explanation, policy);
}

fn project_task_space(
    header: &mut SectionHeader,
    report: &mut TaskSpaceReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    let TaskSpaceReport { source_state, source_reason, title, summary, limitations, entries } = report;
    public(source_state);
    project_detail_coverage(header, title, source_reason, policy, masker);
    *summary = project_report_text(summary, policy, masker);
    for limitation in limitations {
        *limitation = project_report_text(limitation, policy, masker);
    }
    for entry in entries {
        let TaskSpaceExplanation {
            observation_key,
            task,
            activity,
            current_request,
            title,
            explanation,
            investigation,
            verify,
        } = entry;
        public(activity);
        *observation_key = masker.mask_if(policy, SensitiveKind::ObservationId, observation_key);
        let TaskSpaceIdentity { session_id, request_id, execution_context_id } = task;
        *session_id = masker.mask_if(policy, SensitiveKind::SessionId, session_id);
        *request_id = masker.mask_if(policy, SensitiveKind::NativeIdentity, request_id);
        *execution_context_id = masker.mask_if(policy, SensitiveKind::NativeIdentity, execution_context_id);
        if let Some(current) = current_request {
            let TaskSpaceCurrentRequest { request, observed_from, observed_until, statement, client } = current;
            public((observed_from, observed_until));
            *request = mask_activity_key(request, policy, masker);
            project_definition(statement, policy);
            *client = None;
        }
        *title = project_report_text(title, policy, masker);
        *explanation = project_report_text(explanation, policy, masker);
        *investigation = project_report_text(investigation, policy, masker);
        *verify = project_report_text(verify, policy, masker);
    }
}

fn project_page_waits(
    header: &mut SectionHeader,
    report: &mut PageWaitReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    let PageWaitReport { source_state, source_reason, title, summary, recorded_incident, limitations, entries } =
        report;
    public(source_state);
    project_detail_coverage(header, title, source_reason, policy, masker);
    mask_string(summary, policy);
    for limitation in limitations {
        *limitation = project_report_text(limitation, policy, masker);
    }
    // Recorded incidents and requests carry non-optional DiagnosticEvidenceRef (manifest_sha256,
    // source_scope_id, native_key) alongside raw SQL and ActivityClient PII; withdraw them whole.
    *recorded_incident = None;
    for entry in entries {
        let PageWaitExplanation {
            observation_key,
            request_key,
            task,
            resource,
            recorded_request,
            blocking,
            title,
            explanation,
            investigation,
            verify,
        } = entry;
        *observation_key = masker.mask_if(policy, SensitiveKind::ObservationId, observation_key);
        *request_key = mask_activity_key(request_key, policy, masker);
        if let Some(PageWaitTaskReference { task_address, execution_context_id }) = task {
            public(execution_context_id);
            *task_address = masker.mask_if(policy, SensitiveKind::NativeIdentity, task_address);
        }
        let ObservedWaitResource { kind, native } = resource;
        public(kind);
        *native = mask_native_identity(native, SensitiveKind::NativeIdentity, policy, masker);
        *recorded_request = None;
        let PageWaitBlockingParticipation { basis, reported_owners, contexts, context_count, issues } = blocking;
        public((context_count, issues));
        *basis = None;
        reported_owners.clear();
        for context in contexts {
            let PageWaitBlockingContext { reference, scope, state, command } = context;
            public(scope);
            let PageWaitActivityReference { activity, statement, evidence } = reference;
            *activity = mask_activity_key(activity, policy, masker);
            if let Some(stmt) = statement {
                *stmt = mask_native_identity(stmt, SensitiveKind::NativeIdentity, policy, masker);
            }
            *evidence = None;
            mask_string(state, policy);
            mask_opt_string(command, policy);
        }
        mask_string(title, policy);
        *explanation = project_report_text(explanation, policy, masker);
        *investigation = project_report_text(investigation, policy, masker);
        *verify = project_report_text(verify, policy, masker);
    }
}

fn project_query_compilation(
    header: &mut SectionHeader,
    report: &mut CompilationReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    let CompilationReport {
        source_state,
        source_reason,
        title,
        summary,
        limitations,
        entries,
        definition_read,
        comparison,
    } = report;
    public(source_state);
    project_detail_coverage(header, title, source_reason, policy, masker);
    mask_string(summary, policy);
    for limitation in limitations {
        *limitation = project_report_text(limitation, policy, masker);
    }
    *definition_read = None;
    *comparison = None;
    for entry in entries {
        let CompilationExplanation {
            observation_key,
            identity,
            title,
            explanation,
            metrics,
            investigation,
            verify,
            statement,
        } = entry;
        *observation_key = masker.mask_if(policy, SensitiveKind::ObservationId, observation_key);
        let NativeQueryIdentity { query_id, qualifiers } = identity;
        *query_id = masker.mask_if(policy, SensitiveKind::NativeIdentity, query_id);
        for value in qualifiers.values_mut() {
            *value = masker.mask_if(policy, SensitiveKind::NativeQualifierValue, value);
        }
        mask_string(title, policy);
        *explanation = project_report_text(explanation, policy, masker);
        project_metrics(metrics, policy);
        *investigation = project_report_text(investigation, policy, masker);
        *verify = project_report_text(verify, policy, masker);
        if let Some(statement) = statement {
            project_query_store_statement(statement, policy, masker);
        }
    }
}

fn project_page_server_reads(
    header: &mut SectionHeader,
    report: &mut PageServerReadReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    let PageServerReadReport {
        source,
        availability,
        read_complete,
        selected_rows,
        observed_rows,
        presentation_limited,
        source_state,
        source_reason,
        title,
        summary,
        limitations,
        entries,
        runtime_read,
        reference_coverage,
        definition_read,
    } = report;
    public((availability, read_complete, selected_rows, observed_rows, presentation_limited, source_state));
    mask_string(source, policy);
    project_detail_coverage(header, title, source_reason, policy, masker);
    mask_string(summary, policy);
    mask_strings(limitations, policy);
    *runtime_read = None;
    *reference_coverage = None;
    *definition_read = None;
    entries.retain_mut(|entry| {
        let PageServerReadEntry { identity, executions, explanation, statement } = entry;
        match identity {
            // A fragment always names the manifest and record it came from.
            PageServerReadEntryIdentity::RuntimeFragment { reference, native } => {
                withheld((reference, native));
                return false;
            }
            PageServerReadEntryIdentity::RecordedPlan {
                query_label,
                plan_label,
                native_plan,
                native_fragment,
                native_fragments,
                execution_type,
            } => {
                mask_string(query_label, policy);
                mask_string(plan_label, policy);
                *native_plan = None;
                *native_fragment = None;
                mask_string(native_fragments, policy);
                mask_opt_string(execution_type, policy);
            }
        }
        mask_string(executions, policy);
        project_page_server_read_explanation(explanation, policy);
        if let Some(statement) = statement {
            project_query_store_statement(statement, policy, masker);
        }
        true
    });
}

fn project_page_server_read_explanation(explanation: &mut PageServerReadExplanation, policy: SqlDisclosure) {
    let PageServerReadExplanation { availability, title, summary, metrics, limitations, investigate, verify } =
        explanation;
    public(availability);
    mask_string(title, policy);
    mask_string(summary, policy);
    project_metrics(metrics, policy);
    mask_strings(limitations, policy);
    mask_string(investigate, policy);
    mask_string(verify, policy);
}

fn project_summary(
    summary: &mut Summary,
    finding_ids: &BTreeMap<String, String>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<()> {
    let Summary {
        opportunities,
        by_category,
        by_severity,
        top_share,
        headline,
        no_workload,
        workload_assessment, // `report` says each cost again from the published numbers.
        index_notes,
        index_counting,
        foreign_key_indexes,
        storage,
        new_plans,
        table_ddls,
        index_usage,
        no_workload_capability,
        takeaway,
        headline_message,
        takeaway_message,
        no_workload_message,
    } = summary;
    public((opportunities, by_category, by_severity, top_share, workload_assessment, no_workload_capability));

    mask_string(headline, policy);
    *headline_message = None;
    mask_opt_string(takeaway, policy);
    *takeaway_message = None;
    mask_opt_string(no_workload, policy);
    *no_workload_message = None;
    mask_string(index_counting, policy);
    for IndexNote { schema, table, index, tone, text, finding } in index_notes {
        public(tone);
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *index = masker.mask_if(policy, SensitiveKind::NativeIdentity, index);
        mask_string(text, policy);
        if let Some(finding_id) = finding {
            let mapped = mask_finding_id_str(finding_id.as_str(), policy, masker, Some(finding_ids));
            *finding = (mapped != culprit_model::REDACTED_PLACEHOLDER)
                .then(|| culprit_model::FindingId::parse(&mapped).ok())
                .flatten();
        }
    }
    for ForeignKeyIndex { schema, table, name, indexed } in foreign_key_indexes {
        public(indexed);
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *name = masker.mask_if(policy, SensitiveKind::NativeIdentity, name);
    }
    if let Some(StorageReading { status, text }) = storage {
        public(status);
        mask_string(text, policy);
    }
    // A plan's time is the source's own text: only a real one goes out.
    new_plans.retain(|NewPlan { query, plan, at, share }| {
        public((query, plan, share));
        is_timestamp(at)
    });
    for TableDdl { schema, table, original, items } in table_ddls {
        public(original);
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        for TableDdlItem { sql, note } in items {
            *sql = sql.as_ref().map(|raw| policy.redact_suggested(raw)).transpose()?;
            *note = None;
        }
    }
    for PlanIndexUse { schema, table, index, query_id, ops } in index_usage {
        public(query_id);
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *index = masker.mask_if(policy, SensitiveKind::NativeIdentity, index);
        mask_strings(ops, policy);
    }
    Ok(())
}

fn project_sections(sections: &mut SectionSet, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    sections.retain_mut(|section| {
        match section {
            ReportSection::Generic(value) => {
                if culprit_core::section_reach(value) != Reach::Published {
                    return false;
                }
                project_generic_section(value, policy, masker);
            }
            ReportSection::Jobs(value) => project_jobs_section(value, policy, masker),
            ReportSection::Shared { header, detail } => {
                withheld(header);
                match detail {
                    SharedDetail::SourceAcquisitions(_)
                    | SharedDetail::ProviderAcquisition(_)
                    | SharedDetail::WaitCounters(_)
                    | SharedDetail::StatementWork(_)
                    | SharedDetail::NativeFailures(_)
                    | SharedDetail::MaintenanceProgress(_)
                    | SharedDetail::Replication(_)
                    | SharedDetail::ConnectionOutcomes(_)
                    | SharedDetail::Cleanup(_)
                    | SharedDetail::JobHistory(_) => return false,
                }
            }
            ReportSection::Native { header, detail } => match detail {
                NativeDetail::TaskSpace(value) => project_task_space(header, value, policy, masker),
                NativeDetail::PageWaits(value) => project_page_waits(header, value, policy, masker),
                NativeDetail::QueryCompilation(value) => project_query_compilation(header, value, policy, masker),
                NativeDetail::PageServerReads(value) => project_page_server_reads(header, value, policy, masker),
                NativeDetail::IndexConfiguration(_)
                | NativeDetail::CounterRatios(_)
                | NativeDetail::IndexedViews(_)
                | NativeDetail::NumaNodes(_)
                | NativeDetail::RuntimeFragments(_)
                | NativeDetail::QueryWaitFragments(_)
                | NativeDetail::TableFullText(_)
                | NativeDetail::TableTemporal(_)
                | NativeDetail::InstanceResources(_)
                | NativeDetail::Storage(_)
                | NativeDetail::PerformanceCounters(_)
                | NativeDetail::TableMemory(_)
                | NativeDetail::GroupReplication(_)
                | NativeDetail::Galera(_)
                | NativeDetail::FullTextPopulations(_)
                | NativeDetail::DatabaseProperties(_)
                | NativeDetail::ManagedInstanceResources(_)
                | NativeDetail::CompletedSpills(_)
                | NativeDetail::MemoryFailures(_)
                | NativeDetail::RequestMemory(_)
                | NativeDetail::SessionMemory(_)
                | NativeDetail::CompilerAdmission(_)
                | NativeDetail::Cdc(_)
                | NativeDetail::ChangeFeed(_) => return false,
            },
        }
        true
    });
}

fn project_provenance(provenance: &mut culprit_model::analysis_provenance::AnalysisProvenance, policy: SqlDisclosure) {
    let culprit_model::analysis_provenance::AnalysisProvenance {
        analyzer,
        pipeline,
        extensions,
        origin,
        collection,
        previous_analyzer,
        baselines,
    } = provenance;
    public((analyzer, pipeline, extensions, origin, collection, previous_analyzer));
    for baseline in baselines {
        let culprit_model::identity::BaselineReference { purpose, scan, measurement, redaction_stamps } = baseline;
        public(purpose);
        let culprit_model::identity::ScanReference { id, taken_at, database } = scan;
        public(taken_at);
        mask_opt_string(id, policy);
        *database = None;
        *measurement = None;
        *redaction_stamps = None;
    }
}

fn project_refinement(
    decisions: &mut [RefinementDecision],
    finding_ids: &BTreeMap<String, String>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    for decision in decisions {
        let RefinementDecision { rule, finding, outcome, queries, tables } = decision;
        public((rule, queries));
        *finding = mask_finding_id_str(finding, policy, masker, Some(finding_ids));
        for table in tables {
            *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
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
            RefinementOutcome::Absorbed { into } => {
                *into = mask_finding_id_str(into, policy, masker, Some(finding_ids));
            }
            RefinementOutcome::EvidenceTransferred { into, queries } => {
                public(queries);
                *into = mask_finding_id_str(into, policy, masker, Some(finding_ids));
            }
            RefinementOutcome::ColumnsCovered { by, columns } => {
                for id in by {
                    *id = mask_finding_id_str(id, policy, masker, Some(finding_ids));
                }
                for col in columns {
                    *col = masker.mask_if(policy, SensitiveKind::NativeIdentity, col);
                }
            }
            RefinementOutcome::Covered { by } => {
                for id in by {
                    *id = mask_finding_id_str(id, policy, masker, Some(finding_ids));
                }
            }
        }
    }
}

/// What `policy` lets a reader see of this report. A grant covers one engine, and a scan may hold a plan of another. The
/// findings and advice also say what that plan does, so such a report is only published masked.
pub fn policy_for(report: &ResolvedReport<'_>, policy: SqlDisclosure) -> SqlDisclosure {
    let engine = report.snapshot().engine();
    if holds_another_engine(report.wire()) { SqlDisclosure::redacted(engine) } else { policy.for_owner(engine) }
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
    let masker = IdentityMasker::for_report(source.wire());
    let mut report = source.wire().clone();
    let Report { sections, snapshot, findings, locked, summary, assessments, refinement, provenance, evidence } =
        &mut report;

    *snapshot = culprit_core::redact::redact_snapshot_in(source.snapshot())?;
    masker.mask_scan_id(&mut snapshot.id);
    if let Some(workload) = &mut snapshot.workload {
        for query in &mut workload.queries {
            query.text = policy.sql(&query.text).into_owned();
            for plan in &mut query.plans {
                plan.compiled = None;
            }
        }
    }
    for column in &mut snapshot.columns {
        column.default = column.default.as_deref().map(|sql| policy.expression(sql).into_owned());
    }
    for index in &mut snapshot.indexes {
        index.filter = index.filter.as_deref().map(|sql| policy.expression(sql).into_owned());
    }

    let mut finding_ids = BTreeMap::new();
    for finding in findings.iter_mut() {
        let original = finding.id.to_string();
        findings::project_with(finding, policy, FixSql::ReportGrammar, &masker)?;
        finding_ids.insert(original, finding.id.to_string());
    }
    snapshot.redaction_stamps = Some(culprit_model::RedactionStamps::published_report(
        findings
            .iter()
            .filter(|finding| crate::presentation::mask::finding_id_embeds_identity(finding))
            .map(|finding| &finding.id),
    ));

    // `locked` holds only static check IDs and missing capability enums (no database text).
    for LockedCheck { check, missing } in locked.iter() {
        public((check, missing));
    }

    project_summary(summary, &finding_ids, policy, &masker)?;
    // A cost's sentences hold only counts, durations and dates. Saying them again from the published workload keeps
    // them readable without copying text out of a saved report.
    if let (Some(workload), Some(assessment)) = (&snapshot.workload, &mut summary.workload_assessment) {
        for (statement, query) in assessment.statements.iter_mut().zip(&workload.queries) {
            statement.cost = workload.cost_of(query);
        }
    }

    for CheckAssessment { check, title, status, reason, assessed_queries } in assessments {
        public((check, title, status, assessed_queries));
        mask_opt_string(reason, policy);
    }

    project_refinement(refinement, &finding_ids, policy, &masker);

    project_provenance(provenance, policy);

    // Raw replay snapshots and recorded change events stay private to the saved report on disk.
    *evidence = None;

    project_sections(sections, policy, &masker);

    Ok(report)
}

/// Sanitize a schema/object/index identifier using the scanner identifier rule, cutting leading database qualifiers
/// down to `keep_parts` and withholding non-identifiers as [`culprit_model::REDACTED_PLACEHOLDER`].
pub fn sanitize_relation_identifier(
    text: &str,
    grammar: &culprit_model::dialect::GrammarProfile,
    max_parts: usize,
    keep_parts: usize,
) -> String {
    culprit_model::plan::sanitize_scanner_identifier_keep(text.trim(), grammar, max_parts, keep_parts, false)
        .unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.to_owned())
}

/// Sanitize a server-reported product banner to an engine-declared product label (plus optional pure numeric version),
/// derived strictly from `engine.spec().products()`.
pub fn sanitize_product_label(product: &str, engine: culprit_model::Engine) -> String {
    culprit_model::server::sanitize_product_label(product, engine.spec())
}

fn drift_summary_from_items(drift: &Drift, engine_a: culprit_model::Engine, engine_b: culprit_model::Engine) -> String {
    use culprit_model::reports::drift::{DriftKind, DriftPresence};
    use culprit_model::{format, i18n, key, t};
    if drift.a.engine != drift.b.engine {
        return t!(
            "view.drift.engines_differ",
            a = &drift.a.connection,
            engine_a = engine_a.spec().label(),
            b = &drift.b.connection,
            engine_b = engine_b.spec().label()
        );
    }
    let real: Vec<&DriftItem> = drift.items.iter().filter(|i| i.presence != DriftPresence::Renamed).collect();
    let renamed = drift.items.len() - real.len();
    let counted = |noun: &str, n: usize| {
        i18n::t(noun, &[("n", i18n::Arg::Number(n as f64)), ("count", i18n::Arg::Text(n.to_string()))])
    };
    let mut parts = Vec::new();
    for (kind, noun) in [
        (DriftKind::Index, key!("view.drift.count.index")),
        (DriftKind::Table, key!("view.drift.count.table")),
        (DriftKind::Column, key!("view.drift.count.column")),
        (DriftKind::Setting, key!("view.drift.count.setting")),
        (DriftKind::Version, key!("view.drift.count.version")),
    ] {
        let count = real.iter().filter(|i| i.kind == kind).count();
        if count > 0 {
            parts.push(counted(noun, count));
        }
    }
    let mut summary = vec![if real.is_empty() {
        t!("view.drift.none")
    } else {
        t!("view.drift.differences", n = real.len(), count = real.len().to_string(), parts = format::list(&parts))
    }];
    if renamed > 0 {
        summary.push(t!("view.drift.renamed", n = renamed, count = renamed.to_string()));
    }
    summary.join(" ")
}

/// CLI and MCP publish [`Drift`] through this shared disclosure projection.
pub fn drift(
    drift: &mut Drift,
    a: SqlDisclosure,
    b: SqlDisclosure,
    masker_a: &IdentityMasker<'_>,
    masker_b: &IdentityMasker<'_>,
    roster: &culprit_model::Roster,
) -> Result<()> {
    use culprit_model::REDACTED_PLACEHOLDER;
    use culprit_model::disclosure::SqlFragment;
    use culprit_model::reports::drift::{DriftKind, DriftPresence};
    use culprit_model::t;

    if a.allows_original() && b.allows_original() {
        return Ok(());
    }
    let engine_a = roster.require(&drift.a.engine)?;
    let engine_b = roster.require(&drift.b.engine)?;
    let grammar_a = engine_a.grammar();
    let keep_parts = usize::from(engine_a.spec().plan.plan_ident_keep_parts.max(1))
        .min(usize::from(engine_b.spec().plan.plan_ident_keep_parts.max(1)));

    drift.a.database = masker_a.mask_if(a, SensitiveKind::DatabaseName, &drift.a.database);
    drift.b.database = masker_b.mask_if(b, SensitiveKind::DatabaseName, &drift.b.database);
    if !a.allows_original() {
        drift.a.product = sanitize_product_label(&drift.a.product, engine_a);
        drift.a.version = typed_numeric_version(&drift.a.version).unwrap_or(REDACTED_PLACEHOLDER).to_owned();
    }
    if !b.allows_original() {
        drift.b.product = sanitize_product_label(&drift.b.product, engine_b);
        drift.b.version = typed_numeric_version(&drift.b.version).unwrap_or(REDACTED_PLACEHOLDER).to_owned();
    }

    let conn_a = drift.a.connection.clone();
    let conn_b = drift.b.connection.clone();
    let ver_a = drift.a.version.clone();
    let ver_b = drift.b.version.clone();

    for item in &mut drift.items {
        item.subject = match item.kind {
            DriftKind::Table => sanitize_relation_identifier(&item.subject, grammar_a, 4, keep_parts),
            DriftKind::Index | DriftKind::Column => {
                sanitize_relation_identifier(&item.subject, grammar_a, 4, keep_parts + 1)
            }
            DriftKind::Setting => sanitize_relation_identifier(&item.subject, grammar_a, 2, 2),
            DriftKind::Version => {
                if matches!(item.subject.as_str(), "version" | "engine") {
                    item.subject.clone()
                } else {
                    REDACTED_PLACEHOLDER.to_owned()
                }
            }
        };

        let side_val = |text: &str, policy: SqlDisclosure, side_ver: &str, side_label: &str| match item.kind {
            DriftKind::Index | DriftKind::Table => policy.sql(text).into_owned(),
            DriftKind::Setting | DriftKind::Column => policy.project(SqlFragment::Literal(text)).into_owned(),
            DriftKind::Version => {
                if item.subject == "engine" {
                    side_label.to_owned()
                } else if policy.allows_original() {
                    text.to_owned()
                } else {
                    side_ver.to_owned()
                }
            }
        };
        item.a = item.a.as_deref().map(|text| side_val(text, a, &ver_a, engine_a.spec().label()));
        item.b = item.b.as_deref().map(|text| side_val(text, b, &ver_b, engine_b.spec().label()));

        item.title = match (item.kind, item.presence) {
            (_, DriftPresence::OnlyA) => {
                t!("view.drift.only_in", subject = &item.subject, has = &conn_a, lacks = &conn_b)
            }
            (_, DriftPresence::OnlyB) => {
                t!("view.drift.only_in", subject = &item.subject, has = &conn_b, lacks = &conn_a)
            }
            (DriftKind::Version, _) if item.subject == "engine" => t!(
                "view.drift.engines_differ",
                a = &conn_a,
                engine_a = engine_a.spec().label(),
                b = &conn_b,
                engine_b = engine_b.spec().label()
            ),
            (DriftKind::Version, _) => t!(
                "view.drift.version",
                a = &conn_a,
                version_a = item.a.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                b = &conn_b,
                version_b = item.b.as_deref().unwrap_or(REDACTED_PLACEHOLDER)
            ),
            (DriftKind::Setting, _) | (DriftKind::Table, _) => t!(
                "view.drift.setting",
                setting = &item.subject,
                value_a = item.a.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                a = &conn_a,
                value_b = item.b.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                b = &conn_b
            ),
            (DriftKind::Column, _) => t!(
                "view.drift.column_type",
                column = &item.subject,
                type_a = item.a.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                a = &conn_a,
                type_b = item.b.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                b = &conn_b
            ),
            (DriftKind::Index, DriftPresence::Renamed) => {
                let (table, idx_a) = item.subject.rsplit_once('.').unwrap_or((REDACTED_PLACEHOLDER, &item.subject));
                let idx_b = item
                    .b
                    .as_deref()
                    .and_then(|def| def.split_whitespace().next())
                    .map(|tok| sanitize_relation_identifier(tok, engine_b.grammar(), 1, 1))
                    .unwrap_or_else(|| REDACTED_PLACEHOLDER.to_owned());
                t!(
                    "view.drift.index_renamed",
                    table = table,
                    index_a = idx_a,
                    a = &conn_a,
                    index_b = idx_b,
                    b = &conn_b
                )
            }
            (DriftKind::Index, DriftPresence::Different) => {
                let (table, idx) = item.subject.rsplit_once('.').unwrap_or((REDACTED_PLACEHOLDER, &item.subject));
                t!(
                    "view.drift.index_different",
                    index = idx,
                    table = table,
                    definition_a = item.a.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                    a = &conn_a,
                    definition_b = item.b.as_deref().unwrap_or(REDACTED_PLACEHOLDER),
                    b = &conn_b
                )
            }
        };

        // A proposed statement can copy a definition from the opposite side.
        item.sql = None;
        item.sql_for = None;
    }

    drift.summary = drift_summary_from_items(drift, engine_a, engine_b);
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
    let full = format!("{schema}.{table}");
    let grammar = policy.grammar();
    *schema = if policy.object_name(&full).as_deref() == Some(full.as_str()) {
        sanitize_relation_identifier(schema, grammar, 1, 1)
    } else {
        culprit_model::REDACTED_PLACEHOLDER.into()
    };
    *table = sanitize_relation_identifier(table, grammar, 1, 1);
}

mod advisor;
pub use advisor::index_advice;
pub(crate) use advisor::{digest_advice, project_advice_messages};

mod verification;
pub use verification::{VerificationIdentities, redact_verification, verification};

/// One shared disclosure projection for a timeline event inside [`changes`] and the events tool.
pub fn change_event(event: &mut culprit_core::ChangeEvent, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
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
    *id = masker.mask_if(policy, SensitiveKind::NativeIdentity, id);
    mask_localized_text(title, policy, masker);
    if let Some(detail) = detail {
        mask_localized_text(detail, policy, masker);
    }
    if let Some(table) = table {
        table.schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, &table.schema);
        table.name = masker.mask_if(policy, SensitiveKind::NativeIdentity, &table.name);
    }
    *object = masker.mask_opt(policy, SensitiveKind::NativeIdentity, object.as_deref());
    *by = masker.mask_opt(policy, SensitiveKind::LoginName, by.as_deref());
    *job_execution = None;
}

/// One shared disclosure projection for [`culprit_core::Changes`] across CLI JSON and other surfaces.
pub fn changes(
    changes: &mut culprit_core::Changes,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    roster: &culprit_model::Roster,
) -> Result<()> {
    let owner = roster.require(&changes.engine)?;
    let policy = policy.for_owner(owner);
    if policy.allows_original() {
        return Ok(());
    }
    let grammar = owner.grammar();
    let keep_parts = usize::from(owner.spec().plan.plan_ident_keep_parts.max(1));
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
        min_executions,
        threshold,
        unchanged,
    ));

    withhold_invalid_instant(&mut baseline.start);
    withhold_invalid_instant(&mut baseline.end);
    withhold_invalid_instant(&mut recent.start);
    withhold_invalid_instant(&mut recent.end);
    if let Some(id) = population {
        *id = mask_native_identity(id, SensitiveKind::NativeIdentity, policy, masker);
    }
    mask_string(summary, policy);
    mask_strings(notes, policy);
    mask_opt_string(periods_from_scans, policy);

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
            *object = sanitize_relation_identifier(object, grammar, 4, keep_parts);
        }
        if let Some(culprit_model::changes::PlanSwitch { from, to, from_label, to_label, at, what }) = plan_switch {
            public((from, to));
            mask_opt_string(from_label, policy);
            mask_opt_string(to_label, policy);
            withhold_invalid_instant_opt(at);
            mask_opt_string(what, policy);
        }
        mask_string(headline, policy);
        mask_opt_string(reason, policy);
        for culprit_model::events::EventLink { event, why, strong } in context {
            public(strong);
            *event = masker.mask_if(policy, SensitiveKind::NativeIdentity, event);
            mask_string(why, policy);
        }
    }

    for event in events {
        change_event(event, policy, masker);
    }

    Ok(())
}

/// One shared disclosure projection for [`culprit_core::QueryProgress`] across CLI JSON and other surfaces.
pub fn query_progress(
    progress: &mut culprit_core::QueryProgress,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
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

    *session = masker.mask_if(policy, SensitiveKind::SessionId, session);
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
    if let Some(report) = page_server_reads_report {
        project_page_server_read_explanation(report, policy);
    }
    if let Some(sql) = statement {
        *sql = policy.sql(sql).into_owned();
    }
    if let Some(plan) = plan {
        let plan_owner = roster.require(plan.engine_id())?;
        let plan_policy = policy.for_owner(plan_owner);
        *plan = culprit_model::disclosure::publish_plan(plan, plan_policy)?;
    }
    mask_opt_string(note, policy);
    *current_work = None;
    *current_work_report = None;
    *session_context = None;
    *request_key = masker.mask_opt(policy, SensitiveKind::NativeIdentity, request_key.as_deref());
    Ok(())
}

/// Shared disclosure projection for [`culprit_model::cloud::CloudSignals`] across CLI and MCP (`D3`).
pub fn cloud_signals(
    signals: &mut culprit_model::cloud::CloudSignals,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    if policy.allows_original() {
        return;
    }
    let culprit_model::cloud::CloudSignals {
        provider,
        service,
        resource,
        tier,
        start,
        end,
        period_seconds,
        series,
        episodes,
        summary,
        notes,
        fetched_at,
    } = signals;
    public((provider, service, period_seconds));
    *resource = masker.mask_if(policy, SensitiveKind::HostEndpoint, resource);
    mask_opt_string(tier, policy);
    withhold_invalid_instant(start);
    withhold_invalid_instant(end);
    withhold_invalid_instant(fetched_at);
    mask_string(summary, policy);
    mask_strings(notes, policy);
    for ep in episodes {
        let culprit_model::cloud::ThrottleEpisode {
            kind,
            start,
            end,
            metric,
            worst,
            title,
            said,
            detail,
            ongoing,
            status,
        } = ep;
        public((kind, metric, worst, ongoing, status));
        withhold_invalid_instant(start);
        withhold_invalid_instant(end);
        mask_string(title, policy);
        mask_string(said, policy);
        mask_string(detail, policy);
    }
    for m in series {
        let culprit_model::cloud::CloudSeries { metric, label, unit, points, limit, limit_label, floor, limit_kind } =
            m;
        public((metric, unit, limit, floor, limit_kind));
        mask_string(label, policy);
        mask_opt_string(limit_label, policy);
        for p in points {
            withhold_invalid_instant(&mut p.at);
        }
    }
}

/// What is running now, as `policy` lets a reader see it. What only identifies a session to the database, or offers an
/// action on it, is left out of a masked copy.
pub fn live(live: &mut culprit_core::LiveState, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    if policy.allows_original() {
        return;
    }
    let culprit_core::LiveState {
        activity_census,
        session_census,
        notes,
        taken_at,
        sessions,
        idle_in_transaction,
        waits,
        session_actions,
        session_actions_note,
        session_action_route,
        blocking,
    } = live;
    public(waits);
    *activity_census = None;
    *session_census = None;
    session_actions.clear();
    *session_actions_note = None;
    *session_action_route = None;
    mask_strings(notes, policy);
    withhold_invalid_instant(taken_at);
    for session in idle_in_transaction {
        *session = masker.mask(SensitiveKind::SessionId, session);
    }
    for session in sessions {
        live_session(session, policy, masker);
    }
    for chain in blocking.iter_mut().flat_map(|blocking| &mut blocking.chains) {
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
        } = chain;
        public((head_kind, head_ms, transaction_ms, waiters, longest_wait_ms, status, wait_type));
        *head = masker.mask(SensitiveKind::SessionId, head);
        *lock = None;
        mask_string(headline, policy);
        mask_string(advice, policy);
        block_node(tree, policy, masker);
    }
}

fn block_node(node: &mut culprit_core::BlockNode, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let culprit_core::BlockNode { key, session, owner, context, lock, waits_for, children } = node;
    *session = masker.mask(SensitiveKind::SessionId, session);
    *key = masker.mask(SensitiveKind::SessionId, key);
    *owner = None;
    *lock = None;
    *waits_for = masker.mask_opt(policy, SensitiveKind::SessionId, waits_for.as_deref());
    if let Some(session) = context {
        live_session(session, policy, masker);
    }
    for child in children {
        block_node(child, policy, masker);
    }
}

fn live_session(session: &mut culprit_protocol::Session, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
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
        maintenance,
        waiting_on_lock,
    } = session;
    public((resource_usage, progress_eligible, state, wait, wait_ms, elapsed_ms, transaction_ms, cpu_ms, reads));
    public((maintenance, waiting_on_lock));
    *sql_context = None;
    *activity_key = None;
    *action_target = None;
    *wait_resources = None;
    mask_opt_string(command, policy);
    *id = masker.mask(SensitiveKind::SessionId, id);
    *blocked_by = masker.mask_opt(policy, SensitiveKind::SessionId, blocked_by.as_deref());
    *user = masker.mask_opt(policy, SensitiveKind::LoginName, user.as_deref());
    *application = masker.mask_opt(policy, SensitiveKind::NativeIdentity, application.as_deref());
    *host = masker.mask_opt(policy, SensitiveKind::HostEndpoint, host.as_deref());
    *database = masker.mask_opt(policy, SensitiveKind::DatabaseName, database.as_deref());
    if let Some(sql) = sql {
        *sql = policy.sql(sql).into_owned();
    }
}

#[cfg(test)]
mod tests {
    use crate::reports::mssql::QueryStoreStatementExplanation;
    use culprit_model::reports::verification::{Verification, VerifiedFinding, VerifyStatus};

    use culprit_model::finding::IndexNote;

    use super::*;
    use crate::redaction_ingress::RedactionIngress;

    #[test]
    fn replayed_section_reasons_cannot_publish_numeric_session_identities() {
        use culprit_model::{SectionProvenance, SourceState, UtcInstant, i18n::MessageValue, message};
        let engine = culprit_portable_roster::engine_ids::MSSQL;
        let roster = culprit_portable_roster::builtin_roster();
        let policy = SqlDisclosure::redacted(roster.require(&engine).unwrap());
        let origin = SectionProvenance {
            engine,
            scan_id: None,
            database: None,
            taken_at: UtcInstant::parse("2026-03-01T10:00:00Z").unwrap(),
        };
        let session = "731204";
        let reason = message!("view.session_census.entry.session", session = MessageValue::Digits(session.into()));
        for state in [SourceState::Partial, SourceState::Unavailable] {
            let report = TaskSpaceReport {
                source_state: Some(state),
                source_reason: Some(reason.clone().into()),
                title: message!("view.task_space.title").into(),
                summary: culprit_model::i18n::ReportText::display_only(""),
                limitations: Vec::new(),
                entries: Vec::new(),
            };
            let section = NativeDetail::TaskSpace(Box::new(report)).bind(origin.clone()).unwrap();
            let original = serde_json::to_string(&[section]).unwrap();
            assert!(original.contains(session));
            let mut replayed: SectionSet = serde_json::from_str(&original).unwrap();
            project_sections(&mut replayed, policy, &IdentityMasker::unstamped());
            assert!(replayed.task_space().is_some());
            let projected = serde_json::to_string(&replayed).unwrap();
            assert!(!projected.contains(session), "{projected}");
        }
    }

    #[test]
    fn a_section_goes_no_further_than_its_owner_lets_it() {
        use culprit_model::{SectionProvenance, SourceOutcome, SourceState, UtcInstant};
        use culprit_mssql::{
            resources::{hyperscale_log_components, pool::settings::report as pool_settings},
            suspect_pages,
        };

        let engine = culprit_portable_roster::engine_ids::MSSQL;
        let origin = SectionProvenance {
            engine: engine.clone(),
            scan_id: None,
            database: None,
            taken_at: UtcInstant::parse("2026-03-01T10:00:00Z").unwrap(),
        };
        let mut sections = SectionSet::default();
        for declared in [&hyperscale_log_components::SECTION, &pool_settings::SECTION, &suspect_pages::SECTION] {
            let outcome = SourceOutcome { source: declared.source_id(), state: SourceState::Unavailable, reason: None };
            let section = declared.without_read(origin.clone(), &outcome);
            sections.insert(ReportSection::Generic(Box::new(section))).unwrap();
        }
        let shown = crate::presentation::sections::ReportSections::prepared(&sections);
        assert_eq!(shown.iter().count(), 2);
        let roster = culprit_portable_roster::builtin_roster();
        let policy = SqlDisclosure::redacted(roster.require(&engine).unwrap());
        project_sections(&mut sections, policy, &IdentityMasker::unstamped());
        let kept = sections.generic().map(|section| section.header.id.as_str()).collect::<Vec<_>>();
        assert_eq!(kept, [suspect_pages::SECTION.id]);
    }

    #[test]
    fn reloaded_native_details_publish_the_verified_coverage_title_and_reason() {
        use culprit_model::{
            SectionProvenance, SourceId, SourceOutcome, SourceState, UtcInstant, engine_access::EngineAccess, message,
        };

        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        for (state, reason) in [
            (SourceState::Partial, message!("view.task_space.limit.source_partial")),
            (SourceState::Unavailable, message!("view.task_space.limit.source_unavailable")),
        ] {
            let source = SourceOutcome {
                source: SourceId::parse(culprit_core::source_id::TASK_SPACE).unwrap(),
                state,
                reason: Some(reason.clone().into()),
            };
            let report = culprit_mssql::request_work::task_space::report::explain::<
                culprit_core::telemetry::ActivityObservation,
            >(&[], Some(&source), EngineAccess::admitted(owner).grammar())
            .unwrap();
            let origin = SectionProvenance {
                engine: owner.id(),
                scan_id: None,
                database: None,
                taken_at: UtcInstant::parse("2026-03-01T10:00:00Z").unwrap(),
            };
            let original = NativeDetail::TaskSpace(Box::new(report)).bind(origin).unwrap();
            let mut restored = SectionSet::default();
            let wire = serde_json::to_value(original).unwrap();
            restored.insert(serde_json::from_value(wire).unwrap()).unwrap();
            assert!(restored.task_space().unwrap().title.source().is_none());
            project_sections(&mut restored, SqlDisclosure::redacted(owner), &IdentityMasker::unstamped());
            let body = restored.task_space().unwrap();
            let title = message!("view.task_space.title");
            assert_eq!(body.title.source(), Some(&title));
            assert_eq!(body.title.as_str(), title.render());
            let shown = body.source_reason.as_ref().unwrap();
            assert_eq!(shown.source(), Some(&reason));
            assert_eq!(shown.as_str(), reason.render());
            let projected = restored.iter().next().unwrap();
            assert_eq!(projected.header().title.source(), body.title.source());
            SectionSet::default().insert(projected.clone()).unwrap();
        }
    }

    #[test]
    fn query_store_publication_withholds_truncated_prefixes_and_masks_complete_statements() {
        use culprit_model::workload::StatementOrigin;
        use culprit_mssql_portable::reports::compilation::QueryStoreStatementBinding;

        let roster = culprit_portable_roster::builtin_roster();
        let policy = SqlDisclosure::redacted(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap());
        let masker = IdentityMasker::unstamped();
        let mut statement = QueryStoreStatementExplanation {
            binding: QueryStoreStatementBinding::Captured,
            definition: None,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            preview: Some("SELECT tenant_private_prefix".into()),
            preview_truncated: true,
            unavailable: None,
            unavailable_explanation: None,
            explanation: String::new(),
        };
        project_query_store_statement(&mut statement, policy, &masker);
        assert!(statement.preview.is_none());
        assert!(statement.preview_truncated);

        let complete = "SELECT 'tenant_private_literal'";
        statement.preview = Some(complete.into());
        statement.preview_truncated = false;
        project_query_store_statement(&mut statement, policy, &masker);
        assert_eq!(statement.preview.as_deref(), Some(policy.sql(complete).as_ref()));
        assert!(!statement.preview.unwrap().contains("tenant_private_literal"));
    }

    #[test]
    fn disclosure_bounds_timestamps_counts_and_closed_progress_text() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let policy = SqlDisclosure::redacted(owner);
        let masker = IdentityMasker::unstamped();
        let kept_at = "2026-10-11T12:00:00Z";
        use culprit_protocol::query_progress::StatementEstimate;

        let mut progress = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::MSSQL,
            "not-a-time".into(),
        );
        progress.page_server_reads = Some("1".repeat(21));
        progress.state = Some("CANARY_STATE".into());
        progress.wait = Some("CANARY_WAIT".into());
        progress.phase = Some("CANARY_PHASE".into());
        progress.estimate = Some(StatementEstimate::Command { fraction: 0.5, basis: "CANARY_BASIS".into() });
        progress.phase_basis = Some("CANARY_PHASE_BASIS".into());
        query_progress(&mut progress, policy, &masker, &roster).unwrap();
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
        query_progress(&mut kept, policy, &masker, &roster).unwrap();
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
        cross_engine.state = Some("running".into());
        cross_engine.wait = Some("PAGEIOLATCH_SH".into());
        cross_engine.phase = Some("BACKUP DATABASE".into());
        query_progress(&mut cross_engine, pg_policy, &masker, &roster).unwrap();
        assert_eq!(cross_engine.state.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(cross_engine.wait.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(cross_engine.phase.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));

        let mut disguised =
            culprit_core::QueryProgress::unobserved("42", culprit_portable_roster::engine_ids::MSSQL, kept_at.into());
        disguised.estimate = Some(StatementEstimate::Command {
            fraction: 0.42,
            basis: culprit_model::t!("view.progress.weighted_rows"),
        });
        query_progress(&mut disguised, policy, &masker, &roster).unwrap();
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
            min_executions: 1.0,
            threshold: 1.5,
            summary: String::new(),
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
                    ..Default::default()
                }),
                same_plan: false,
                headline: String::new(),
                reason: None,
                context: Vec::new(),
            }],
            unchanged: 0,
            notes: Vec::new(),
            periods_from_scans: None,
            events: vec![event],
        };
        super::changes(&mut changes, policy, &masker, &roster).unwrap();
        assert_eq!(changes.baseline.start, "…");
        assert_eq!(changes.baseline.end, kept_at);
        assert_eq!(changes.recent.start, kept_at);
        assert_eq!(changes.queries[0].plan_switch.as_ref().unwrap().at.as_deref(), Some("…"));
        assert_eq!(changes.events[0].mark_id, None);
        assert_eq!(changes.events[0].at, "…");
        assert_eq!(changes.events[0].after.as_deref(), Some("…"));
        assert_eq!(changes.events[0].until.as_deref(), Some(kept_at));

        let mut advice = culprit_model::reports::advice::IndexAdvice {
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            taken_at: "not-a-time".into(),
            ..Default::default()
        };
        index_advice(&mut advice, policy, &masker, &[], &roster).unwrap();
        assert_eq!(advice.taken_at, "…");
    }

    #[test]
    fn advisor_projects_the_entire_query_before_clipping_qualified_names() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let statement = format!(
            "SELECT 'private-value' AS note, {}x FROM [private_server_instance].[private_customer_database].[shop].[orders] WHERE id = 9731",
            "x, ".repeat(55)
        );
        // A character cut inside the second qualifier leaves the first looking like a schema.
        assert!(statement[..240].contains("[private_server_instance].[private_"));
        assert!(!statement[..240].contains("[private_customer_database]"));
        let query = report.snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "9").unwrap();
        query.text = statement.clone();
        let advice = crate::index_advice_in(&crate::resolve_report(&report, &roster).unwrap());
        let query_text = |advice: &culprit_model::reports::advice::IndexAdvice| {
            advice.candidates.iter().flat_map(|c| &c.queries).find(|q| q.id == "9").unwrap().text.clone()
        };
        assert_eq!(query_text(&advice), statement);
        let project = |policy| {
            let mut projected = advice.clone();
            index_advice(&mut projected, policy, &IdentityMasker::unstamped(), &[], &roster).unwrap();
            query_text(&projected)
        };
        let redacted = project(SqlDisclosure::redacted(owner));
        assert!(redacted.contains("[shop].[orders]"), "{redacted}");
        assert!(!redacted.contains("private") && !redacted.contains("9731"), "{redacted}");
        let granted = project(mssql_original_grant(&roster));
        assert!(granted.contains("'private-value'") && granted.contains("[private_server_instance]"), "{granted}");
        assert_eq!(granted.matches("[private_").count(), 1, "{granted}");
        assert!(granted.ends_with('…'), "{granted}");
        assert!(redacted.chars().count() <= 240 && granted.chars().count() <= 240);
    }

    #[test]
    fn advisor_relation_projection_keeps_schemas_and_builtin_namespaces_without_database_labels() {
        use culprit_portable_roster::engine_ids;
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, raw, expected) in [
            (engine_ids::MYSQL, "tenant43", culprit_model::REDACTED_PLACEHOLDER),
            (engine_ids::CLICKHOUSE, "tenant43", culprit_model::REDACTED_PLACEHOLDER),
            (engine_ids::SQLITE, "tenant43", culprit_model::REDACTED_PLACEHOLDER),
            (engine_ids::SQLITE, "main", "main"),
            (engine_ids::SQLITE, "temp", "temp"),
            (engine_ids::MSSQL, "shop43", "shop43"),
            (engine_ids::POSTGRES, "shop43", "shop43"),
            (engine_ids::YUGABYTE, "shop43", "shop43"),
        ] {
            let policy = SqlDisclosure::redacted(roster.require(&engine).unwrap());
            let mut schema = raw.to_owned();
            let mut table = "orders82".to_owned();
            for _ in 0..2 {
                super::project_advice_relation(&mut schema, &mut table, policy);
                assert_eq!(schema, expected, "{engine:?}");
                assert_eq!(table, "orders82");
            }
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
                reason: String::new(),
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
        let masker = IdentityMasker::unstamped();
        index_advice(&mut advice, policy, &masker, &[], &roster).unwrap();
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

    #[test]
    fn granted_disclosure_keeps_original_sql_progress_and_verification() {
        let roster = culprit_portable_roster::builtin_roster();
        let policy = mssql_original_grant(&roster);
        assert!(policy.allows_original());
        let masker = IdentityMasker::unstamped();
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
            min_executions: 1.0,
            threshold: 1.5,
            summary: "CANARY_CHANGES_SUMMARY".into(),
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
                headline: String::new(),
                reason: None,
                context: Vec::new(),
            }],
            unchanged: 0,
            notes: Vec::new(),
            periods_from_scans: None,
            events: Vec::new(),
        };
        super::changes(&mut changes, policy, &masker, &roster).unwrap();
        assert_eq!(changes.queries[0].text, sql, "a grant for this engine keeps the change SQL");
        assert_eq!(changes.baseline.start, "not-a-time");
        assert_eq!(changes.summary, "CANARY_CHANGES_SUMMARY");

        let mut progress = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::MSSQL,
            "not-a-time".into(),
        );
        progress.statement = Some(sql.into());
        progress.state = Some("CANARY_STATE".into());
        query_progress(&mut progress, policy, &masker, &roster).unwrap();
        assert_eq!(progress.statement.as_deref(), Some(sql), "a grant for this engine keeps the progress statement");
        assert_eq!(progress.taken_at, "not-a-time");
        assert_eq!(progress.state.as_deref(), Some("CANARY_STATE"));

        let mut verification = Verification {
            connection: "shop".into(),
            before_report_id: Some("canary-before-report-id".into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: "POISONED_VERIFY_SUMMARY_CANARY".into(),
            findings: vec![VerifiedFinding {
                id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                title: "CANARY_FIXED_TITLE".into(),
                status: VerifyStatus::Fixed,
                before: Some("CANARY_BEFORE_IMPACT".into()),
                after: None,
                note: None,
            }],
            new_findings: Vec::new(),
        };
        super::verification(&mut verification, None, policy, &masker);
        assert_eq!(verification.findings[0].title, "CANARY_FIXED_TITLE");
        assert_eq!(verification.findings[0].id, "missing-index:canary_db.shop.orders(secret_col)");
        assert_eq!(verification.before_report_id.as_deref(), Some("canary-before-report-id"));
        assert_eq!(verification.after_report_id.as_deref(), Some("canary-after-report-id"));
        assert_eq!(verification.before_taken_at, "CANARY_BAD_BEFORE_TIME");
        assert_eq!(verification.summary, "POISONED_VERIFY_SUMMARY_CANARY");
    }

    #[test]
    fn report_replay_preserves_only_issued_ids_and_exports_no_stamp_material() {
        let roster = culprit_portable_roster::builtin_roster();
        let original: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let publish = |report: &Report| super::report(&crate::resolve_report(report, &roster).unwrap()).unwrap();
        let first = publish(&original);
        let second = publish(&first);
        let ids = |report: &Report| report.findings.iter().map(|finding| finding.id.to_string()).collect::<Vec<_>>();
        let issued = ids(&first);
        assert!(issued.contains(&"duplicate-index:[redacted]-1".to_owned()));
        assert!(issued.contains(&"duplicate-index:[redacted]-2".to_owned()));
        assert_eq!(ids(&second), issued);
        assert!(serde_json::to_value(&first.snapshot).unwrap().get("redaction_stamps").is_none());
        let mut forged = first.clone();
        forged.snapshot.redaction_stamps = Some(culprit_model::RedactionStamps::shared());
        let reissued = ids(&publish(&forged));
        assert!(!reissued.contains(&"duplicate-index:[redacted]-1".to_owned()));
        assert!(!reissued.contains(&"duplicate-index:[redacted]-2".to_owned()));
    }

    #[test]
    fn redact_verification_publishes_report_ids_and_finding_ids() {
        let masker = IdentityMasker::unstamped();
        let kept_scan = "20261011T120001.123456789Z";
        let mapped = "slow-query:query-7";
        let mut known = BTreeMap::new();
        known.insert(mapped.to_owned(), "published-slow-query".to_owned());
        let mut verification = Verification {
            connection: "shop".into(),
            before_report_id: Some(kept_scan.into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: "POISONED_VERIFY_SUMMARY_CANARY".into(),
            findings: vec![
                VerifiedFinding {
                    id: mapped.into(),
                    title: "CANARY_STILL_TITLE".into(),
                    status: VerifyStatus::StillPresent,
                    before: Some("CANARY_STILL_BEFORE".into()),
                    after: Some("CANARY_STILL_AFTER".into()),
                    note: None,
                },
                VerifiedFinding {
                    id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                    title: "CANARY_FIXED_TITLE".into(),
                    status: VerifyStatus::Fixed,
                    before: Some("CANARY_BEFORE_IMPACT".into()),
                    after: None,
                    note: None,
                },
            ],
            new_findings: vec![VerifiedFinding {
                id: "unused-index:canary_db.shop.ix_new".into(),
                title: "CANARY_NEW_TITLE".into(),
                status: VerifyStatus::New,
                before: None,
                after: Some("CANARY_NEW_AFTER".into()),
                note: None,
            }],
        };
        let identities =
            VerificationIdentities { finding_ids: known, before_owned: false, holds_another_engine: false };
        redact_verification(&mut verification, Some(&identities), &masker);
        assert_eq!(verification.before_report_id.as_deref(), Some(kept_scan));
        assert_eq!(verification.after_report_id.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(verification.before_taken_at, "…");
        assert_eq!(verification.after_taken_at, "2026-10-11T14:00:00Z");
        assert_eq!(verification.findings[0].id, "published-slow-query");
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
    fn published_index_usage_keeps_the_query_and_withholds_identity_and_operator_text() {
        let mut report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        report.snapshot.redaction_stamps = None;
        let usage = &mut report.summary.index_usage[0];
        let query_id = usage.query_id.clone();
        usage.schema = "private.schema".into();
        usage.table = "private.table".into();
        usage.index = "private.index".into();
        usage.ops = vec!["private.operation".into(), "private.other".into()];

        let roster = culprit_portable_roster::builtin_roster();
        let admitted = crate::resolve_report(&report, &roster).unwrap();
        let published = super::report(&admitted).unwrap();
        let masked = &published.summary.index_usage[0];
        assert_eq!(masked.schema, culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(masked.table, culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(masked.index, culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(masked.ops, ["…", "…"]);
        assert_eq!(masked.query_id, query_id);
        assert_eq!(report.summary.index_usage[0].ops[0], "private.operation");
    }

    #[test]
    fn a_published_storage_sentence_withholds_the_file_it_names() {
        let mut report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        report.summary.storage.as_mut().unwrap().text = "private_file has the highest recorded average.".into();

        let roster = culprit_portable_roster::builtin_roster();
        let published = super::report(&crate::resolve_report(&report, &roster).unwrap()).unwrap();
        assert_eq!(published.summary.storage.unwrap().text, "…");
    }

    #[test]
    fn a_plan_change_is_published_only_with_a_real_time() {
        let mut report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        let new = |at: &str| NewPlan { query: "1".into(), plan: "7".into(), at: at.into(), share: 0.5 };
        let started = new("2026-10-11T12:13:46.235+02:00");
        report.summary.new_plans = vec![new("private.text"), started.clone()];

        let roster = culprit_portable_roster::builtin_roster();
        let published = super::report(&crate::resolve_report(&report, &roster).unwrap()).unwrap();
        assert_eq!(published.summary.new_plans, [started]);
    }

    #[test]
    fn index_note_with_unparseable_masked_finding_id_becomes_none() {
        let mut report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        let long_check = "a".repeat(480);
        let raw_id = format!("{long_check}:secret_idx_target");
        let long_id = culprit_model::FindingId::parse(&raw_id).unwrap();
        report.summary.index_notes.push(IndexNote {
            schema: "shop".into(),
            table: "orders".into(),
            index: "ix_orders_secret".into(),
            tone: culprit_model::Severity::Low,
            text: "Unused index".into(),
            finding: Some(long_id),
        });
        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("42".repeat(32))).unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(
            (SensitiveKind::NativeIdentity, "secret_idx_target".into()),
            ingress.stamp_kind(SensitiveKind::NativeIdentity, "secret_idx_target"),
        );
        report.snapshot.redaction_stamps = Some(culprit_model::redaction_token::RedactionStamps::from_entries(entries));

        let roster = culprit_portable_roster::builtin_roster();
        let admitted = crate::resolve_report(&report, &roster).unwrap();
        let published = super::report(&admitted).unwrap();
        let note = published.summary.index_notes.last().unwrap();
        assert!(
            note.finding.is_none(),
            "unparseable masked IndexNote.finding must become None, not raw id: {:?}",
            note.finding
        );
    }

    #[test]
    fn drift_product_label_uses_engine_declared_products_and_rejects_raw_banners() {
        use culprit_model::reports::drift::DriftSide;
        let roster = culprit_portable_roster::builtin_roster();
        let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let mysql = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        let masker = IdentityMasker::unstamped();

        let make_side = |conn: &str, engine: culprit_model::EngineId, product: &str, version: &str| DriftSide {
            connection: conn.into(),
            environment: culprit_model::Environment::Staging,
            engine,
            product: product.into(),
            version: version.into(),
            database: "secret_db".into(),
            taken_at: "2026-10-11T12:00:00Z".into(),
        };

        // Declared engine product variant TimescaleDB on Postgres must survive via engine.spec().products(),
        // while arbitrary server banner text collapses to the engine's declared primary label.
        let mut pg_drift = Drift {
            a: make_side(
                "primary",
                culprit_portable_roster::engine_ids::POSTGRES,
                "TimescaleDB 2.15",
                "16.4 (Ubuntu secret-host)",
            ),
            b: make_side(
                "staging",
                culprit_portable_roster::engine_ids::POSTGRES,
                "PostgreSQL on prod-billing-01.corp.internal",
                "16.4",
            ),
            summary: String::new(),
            items: vec![],
        };
        let pg_policy = SqlDisclosure::redacted(pg);
        super::drift(&mut pg_drift, pg_policy, pg_policy, &masker, &masker, &roster).unwrap();
        assert_eq!(pg_drift.a.product, "TimescaleDB 2.15");
        assert_eq!(pg_drift.b.product, "PostgreSQL");
        assert!(!pg_drift.b.product.contains("prod-billing-01"));

        // Declared engine product variant MariaDB on MySQL also survives via engine.spec().products().
        let mut mysql_drift = Drift {
            a: make_side(
                "primary",
                culprit_portable_roster::engine_ids::MYSQL,
                "MariaDB 11.4",
                "11.4.2-MariaDB-secret",
            ),
            b: make_side(
                "staging",
                culprit_portable_roster::engine_ids::MYSQL,
                "MySQL on prod-mysql-01.corp.internal",
                "8.0.36",
            ),
            summary: String::new(),
            items: vec![],
        };
        let mysql_policy = SqlDisclosure::redacted(mysql);
        super::drift(&mut mysql_drift, mysql_policy, mysql_policy, &masker, &masker, &roster).unwrap();
        assert_eq!(mysql_drift.a.product, "MariaDB 11.4");
        assert_eq!(mysql_drift.b.product, "MySQL");
        assert!(!mysql_drift.b.product.contains("prod-mysql-01"));
    }

    #[test]
    fn native_compatibility_labels_require_a_known_product_and_two_complete_versions() {
        let roster = culprit_portable_roster::builtin_roster();
        let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let yb = roster.require(&culprit_portable_roster::engine_ids::YUGABYTE).unwrap();
        for (engine, product) in
            [(pg, "TimescaleDB 2.31.0 (PostgreSQL 17.11)"), (yb, "YugabyteDB 2026.1.2.0-b0 (YSQL PostgreSQL 15.12)")]
        {
            assert_eq!(sanitize_product_label(product, engine), product);
            let private = product.replace(')', " privatebanner)");
            assert!(!sanitize_product_label(&private, engine).contains("privatebanner"));
        }
        let private = "YugabyteDB 2026.1.2.0-bprivatebanner (YSQL PostgreSQL 15.12)";
        assert_eq!(sanitize_product_label(private, yb), "YugabyteDB");
        assert_eq!(sanitize_product_label("YugabyteDB 1.2 (PostgreSQL 15.12)", yb), "YugabyteDB");
    }

    #[test]
    fn a_published_version_is_a_short_number() {
        let roster = culprit_portable_roster::builtin_roster();
        let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let mssql = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        // One number of up to 4 digits, or 2 to 4 of up to 6 digits each.
        assert_eq!(typed_numeric_version("16"), Some("16"));
        assert_eq!(typed_numeric_version("16.4 (Ubuntu secret)"), Some("16.4"));
        assert_eq!(typed_numeric_version("16.0.4295.3"), Some("16.0.4295.3"));
        assert_eq!(sanitize_product_label("SQL Server 2022", mssql), "SQL Server 2022");
        for rejected in ["12345", "1234567890123456", "1.2.3.4.5", "16.1234567", "16.", ".4", "16..4"] {
            assert_eq!(typed_numeric_version(rejected), None, "version `{rejected}` must be withheld");
            assert_eq!(
                sanitize_product_label(&format!("PostgreSQL {rejected}"), pg),
                "PostgreSQL",
                "product suffix `{rejected}` must not survive as numeric version"
            );
        }
    }
}
