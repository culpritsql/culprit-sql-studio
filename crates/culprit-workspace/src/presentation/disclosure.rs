//! Project an admitted report for publication without rerunning its checks.
//!
//! [`Report`], [`OperationalReports`], and every retained nested projection struct are destructured
//! exhaustively (no `..`) so adding any new field breaks the build until an explicit disclosure rule
//! is assigned to it.

use std::collections::BTreeMap;

use culprit_core::page_server_read_report::{
    PageServerReadEntry, PageServerReadEntryIdentity, PageServerReadExplanation, PageServerReadReport,
};
use culprit_core::reports::query_store_statement_report::QueryStoreStatementExplanation;
use culprit_core::telemetry::TaskSpaceIdentity;
use culprit_core::{
    CheckAssessment, CompilationExplanation, CompilationReport, LockedCheck, ObservedWaitResource, OperationalReports,
    PageWaitActivityReference, PageWaitBlockingContext, PageWaitBlockingParticipation, PageWaitExplanation,
    PageWaitReport, PageWaitTaskReference, RefinementDecision, RefinementOutcome, Report, ResolvedReport, Result,
    TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
};
use culprit_model::catalog::{TableDdl, TableDdlItem};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::finding::{ForeignKeyIndex, IndexNote, PlanIndexUse, RunsSaid, Summary};
use culprit_model::plan::DefinitionPayload;
use culprit_model::server::typed_numeric_version;
use culprit_model::workload::{StatementActivity, StatementCost};
use culprit_model::{NativeQueryIdentity, SensitiveKind};

use crate::presentation::findings::{self, FixSql};
use crate::presentation::mask::{
    IdentityMasker, is_timestamp_scan_id, mask_activity_key, mask_finding_id_str, mask_localized_text,
    mask_native_identity, project_generic_section, project_jobs_section,
};

fn mask_string(value: &mut String, policy: SqlDisclosure) {
    *value = policy.opaque(value).into();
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

fn closed_progress_text(text: &str) -> bool {
    const SESSION: &[&str] = &[
        "active",
        "idle",
        "idle in transaction",
        "idle in transaction (aborted)",
        "fastpath function call",
        "disabled",
        "running",
        "suspended",
        "runnable",
        "sleeping",
        "background",
        "dormant",
        "pending",
        "rollback",
    ];
    const ROWS_BASIS: &str = "Rows each operator has produced against the optimizer's estimate, weighted by cost";
    text == ROWS_BASIS || SESSION.iter().any(|known| text.eq_ignore_ascii_case(known))
}

fn admit_closed_progress_text(value: &mut Option<String>) {
    if let Some(text) = value
        && !text.is_empty()
        && !closed_progress_text(text)
    {
        *text = culprit_model::REDACTED_PLACEHOLDER.to_owned();
    }
}

fn mask_strings(values: &mut [String], policy: SqlDisclosure) {
    for text in values {
        mask_string(text, policy);
    }
}

fn project_definition(payload: &mut DefinitionPayload, policy: SqlDisclosure) {
    match payload {
        DefinitionPayload::Available { text, sha256, redaction_version, recompile_on_execution: _ } => {
            *text = policy.sql(text).into_owned();
            *sha256 = culprit_model::Digest::sha256(text.as_bytes());
            *redaction_version = culprit_core::telemetry::REDACTION_VERSION;
        }
        DefinitionPayload::Unavailable { reason: _ } => {}
    }
}

fn project_metrics(metrics: &mut [culprit_core::Metric], policy: SqlDisclosure) {
    for culprit_core::Metric { label, value: _, unit: _, text, key: _ } in metrics {
        mask_string(label, policy);
        mask_opt_string(text, policy);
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
        binding: _,
        definition,
        origin: _,
        monitoring_template_id,
        preview,
        preview_truncated: _,
        unavailable: _,
        unavailable_explanation,
        explanation,
    } = statement;
    *definition = None;
    *monitoring_template_id = masker.mask_opt(policy, SensitiveKind::NativeIdentity, monitoring_template_id.as_deref());
    *preview = published_preview;
    mask_opt_string(unavailable_explanation, policy);
    mask_string(explanation, policy);
}

fn project_task_space(report: &mut TaskSpaceReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let TaskSpaceReport { source_state: _, source_reason, title, summary, limitations, entries } = report;
    mask_opt_string(source_reason, policy);
    mask_string(title, policy);
    mask_string(summary, policy);
    mask_strings(limitations, policy);
    for entry in entries {
        let TaskSpaceExplanation {
            observation_key,
            task,
            activity: _,
            current_request,
            title,
            explanation,
            investigation,
            verify,
        } = entry;
        *observation_key = masker.mask_if(policy, SensitiveKind::ObservationId, observation_key);
        let TaskSpaceIdentity { session_id, request_id, execution_context_id } = task;
        *session_id = masker.mask_if(policy, SensitiveKind::SessionId, session_id);
        *request_id = masker.mask_if(policy, SensitiveKind::NativeIdentity, request_id);
        *execution_context_id = masker.mask_if(policy, SensitiveKind::NativeIdentity, execution_context_id);
        if let Some(current) = current_request {
            let TaskSpaceCurrentRequest { request, observed_from: _, observed_until: _, statement, client } = current;
            *request = mask_activity_key(request, policy, masker);
            project_definition(statement, policy);
            *client = None;
        }
        mask_string(title, policy);
        mask_string(explanation, policy);
        mask_string(investigation, policy);
        mask_string(verify, policy);
    }
}

fn project_page_waits(report: &mut PageWaitReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let PageWaitReport { source_state: _, source_reason, title, summary, recorded_incident, limitations, entries } =
        report;
    mask_opt_string(source_reason, policy);
    mask_string(title, policy);
    mask_string(summary, policy);
    mask_strings(limitations, policy);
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
        if let Some(PageWaitTaskReference { task_address, execution_context_id: _ }) = task {
            *task_address = masker.mask_if(policy, SensitiveKind::NativeIdentity, task_address);
        }
        let ObservedWaitResource { kind: _, native } = resource;
        *native = mask_native_identity(native, SensitiveKind::NativeIdentity, policy, masker);
        *recorded_request = None;
        let PageWaitBlockingParticipation { basis, reported_owners, contexts, context_count: _, issues: _ } = blocking;
        *basis = None;
        reported_owners.clear();
        for context in contexts {
            let PageWaitBlockingContext { reference, scope: _, state, command } = context;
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
        mask_string(explanation, policy);
        mask_string(investigation, policy);
        mask_string(verify, policy);
    }
}

fn project_query_compilation(report: &mut CompilationReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let CompilationReport {
        source_state: _,
        source_reason,
        title,
        summary,
        limitations,
        entries,
        definition_read,
        comparison,
    } = report;
    mask_opt_string(source_reason, policy);
    mask_string(title, policy);
    mask_string(summary, policy);
    mask_strings(limitations, policy);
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
        mask_string(explanation, policy);
        project_metrics(metrics, policy);
        mask_string(investigation, policy);
        mask_string(verify, policy);
        if let Some(statement) = statement {
            project_query_store_statement(statement, policy, masker);
        }
    }
}

fn project_page_server_reads(report: &mut PageServerReadReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let PageServerReadReport {
        source,
        availability: _,
        read_complete: _,
        selected_rows: _,
        observed_rows: _,
        presentation_limited: _,
        source_state: _,
        source_reason,
        title,
        summary,
        limitations,
        entries,
        runtime_read,
        reference_coverage,
        definition_read,
    } = report;
    mask_string(source, policy);
    mask_opt_string(source_reason, policy);
    mask_string(title, policy);
    mask_string(summary, policy);
    mask_strings(limitations, policy);
    *runtime_read = None;
    *reference_coverage = None;
    *definition_read = None;
    // RuntimeFragment entries carry non-optional CapturedRecordReference (manifest/scope/record receipts).
    entries.retain(|entry| match &entry.identity {
        PageServerReadEntryIdentity::RuntimeFragment { reference: _, native: _ } => false,
        PageServerReadEntryIdentity::RecordedPlan {
            query_label: _,
            plan_label: _,
            native_plan: _,
            native_fragment: _,
            native_fragments: _,
            execution_type: _,
        } => true,
    });
    for entry in entries {
        let PageServerReadEntry { identity, executions, explanation, statement } = entry;
        match identity {
            PageServerReadEntryIdentity::RuntimeFragment { reference: _, native: _ } => {}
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
    }
}

fn project_page_server_read_explanation(explanation: &mut PageServerReadExplanation, policy: SqlDisclosure) {
    let PageServerReadExplanation { availability: _, title, summary, metrics, limitations, investigate, verify } =
        explanation;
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
        opportunities: _,
        by_category: _,
        by_severity: _,
        top_share: _,
        headline,
        no_workload,
        runs_said,
        over_scans,
        index_notes,
        index_counting,
        foreign_key_indexes,
        table_ddls,
        index_usage,
        no_workload_capability: _,
        takeaway,
        headline_message,
        takeaway_message,
        no_workload_message,
    } = summary;

    mask_string(headline, policy);
    *headline_message = None;
    mask_opt_string(takeaway, policy);
    *takeaway_message = None;
    mask_opt_string(no_workload, policy);
    *no_workload_message = None;
    for RunsSaid { query: _, runs } in runs_said {
        mask_string(runs, policy);
    }
    for StatementCost { query: _, share: _, runs, runs_per_day: _, counted: _, mean_ms: _, over, totals, activity } in
        over_scans
    {
        mask_string(runs, policy);
        mask_opt_string(over, policy);
        mask_opt_string(totals, policy);
        if let Some(StatementActivity { runs: _, time_ms: _, incomplete: _, over }) = activity {
            mask_string(over, policy);
        }
    }
    mask_string(index_counting, policy);
    for IndexNote { schema, table, index, tone: _, text, finding } in index_notes {
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *index = masker.mask_if(policy, SensitiveKind::NativeIdentity, index);
        mask_string(text, policy);
        if let Some(finding_id) = finding {
            let mapped = mask_finding_id_str(finding_id.as_str(), policy, masker, Some(finding_ids));
            *finding = (mapped != culprit_model::REDACTED_PLACEHOLDER)
                .then(|| culprit_core::FindingId::parse(&mapped).ok())
                .flatten();
        }
    }
    for ForeignKeyIndex { schema, table, name, indexed: _ } in foreign_key_indexes {
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *name = masker.mask_if(policy, SensitiveKind::NativeIdentity, name);
    }
    for TableDdl { schema, table, original: _, items } in table_ddls {
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        for TableDdlItem { sql, note } in items {
            *sql = sql.as_ref().map(|raw| policy.redact_suggested(raw)).transpose()?;
            *note = None;
        }
    }
    for PlanIndexUse { key, query_id: _, ops: _ } in index_usage {
        *key = masker.mask_if(policy, SensitiveKind::NativeIdentity, key);
    }
    Ok(())
}

fn project_operational(operational: &mut OperationalReports, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let OperationalReports {
        index_configuration,
        indexed_views,
        numa_nodes,
        change_capture,
        runtime_fragments,
        query_wait_fragments,
        table_full_text,
        table_temporal,
        instance_resources,
        storage,
        source_acquisitions,
        provider_acquisition,
        performance_counters,
        memory_clerks,
        tempdb_metadata_memory,
        table_memory,
        group_replication,
        galera,
        full_text_populations,
        database_properties,
        pool_settings,
        managed_instance_resources,
        sections,
        wait_counters,
        counter_ratios,
        completed_spills,
        jobs,
        job_section,
        statement_work,
        page_server_reads,
        memory_failures,
        native_failures,
        request_memory,
        session_memory,
        page_waits,
        task_space,
        query_compilation,
        compiler_admission,
        maintenance_progress,
        replication,
        connection_outcomes,
        configured_log_rates,
        hyperscale_log_components,
        cleanup,
    } = operational;

    // Projected sections (safe field-level disclosure without forging original contexts/identities).
    for section in sections.iter_mut().flatten() {
        project_generic_section(section, policy, masker);
    }
    if let Some(section) = job_section {
        project_jobs_section(section, policy, masker);
    }
    if let Some(report) = task_space {
        project_task_space(report, policy, masker);
    }
    if let Some(report) = page_waits {
        project_page_waits(report, policy, masker);
    }
    if let Some(report) = query_compilation {
        project_query_compilation(report, policy, masker);
    }
    if let Some(report) = page_server_reads {
        project_page_server_reads(report, policy, masker);
    }

    // Withheld whole: carry non-optional NativeReadContext/ObservationReadContext/CollectionTarget,
    // raw server/host/replica/object/session identities, private receipts, or are superseded by
    // public sections (`jobs` -> `job_section`) without a safe field-level projector.
    *jobs = None;
    *completed_spills = None;
    *pool_settings = None;
    *tempdb_metadata_memory = None;
    *storage = None;
    *table_memory = None;
    *compiler_admission = None;
    *instance_resources = None;
    *numa_nodes = None;
    *memory_clerks = None;
    *wait_counters = None;
    *replication = None;
    *statement_work = None;
    *maintenance_progress = None;
    *runtime_fragments = None;
    *query_wait_fragments = None;
    index_configuration.clear();
    indexed_views.clear();
    *change_capture = Default::default();
    *table_full_text = None;
    *table_temporal = None;
    source_acquisitions.clear();
    *provider_acquisition = None;
    performance_counters.clear();
    *group_replication = None;
    *galera = None;
    *full_text_populations = None;
    *database_properties = None;
    *managed_instance_resources = None;
    *counter_ratios = None;
    *memory_failures = None;
    *native_failures = None;
    *request_memory = None;
    *session_memory = None;
    *connection_outcomes = None;
    *configured_log_rates = None;
    *hyperscale_log_components = None;
    *cleanup = None;
}

fn project_provenance(provenance: &mut culprit_core::AnalysisProvenance, policy: SqlDisclosure) {
    let culprit_core::AnalysisProvenance {
        analyzer: _,
        pipeline: _,
        extensions: _,
        origin: _,
        collection: _,
        previous_analyzer: _,
        baselines,
    } = provenance;
    for baseline in baselines {
        let culprit_core::BaselineReference { purpose: _, scan, measurement, redaction_stamps } = baseline;
        let culprit_core::ScanReference { id, taken_at: _, database } = scan;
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
        let RefinementDecision { rule: _, finding, outcome, queries: _, tables } = decision;
        if let Some(id) = finding {
            *id = mask_finding_id_str(id, policy, masker, Some(finding_ids));
        }
        for table in tables {
            *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        }
        match outcome {
            RefinementOutcome::Historical { basis: _, last_seen: _, quiet_seconds: _ }
            | RefinementOutcome::Quiet { last_seen: _, seconds: _ }
            | RefinementOutcome::LastExecution { last_seen: _ }
            | RefinementOutcome::InsufficientEvidence { missing_queries: _ }
            | RefinementOutcome::FixWithheld { basis: _ }
            | RefinementOutcome::HistoricalVerification
            | RefinementOutcome::Presentation { aspect: _ }
            | RefinementOutcome::RuleApplied => {}
            RefinementOutcome::Absorbed { into } => {
                *into = mask_finding_id_str(into, policy, masker, Some(finding_ids));
            }
            RefinementOutcome::EvidenceTransferred { into, queries: _ } => {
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

/// Project an admitted report using the grammar-aware [`SqlDisclosure::redacted`] policy.
pub fn report(source: &ResolvedReport<'_>) -> Result<Report> {
    let policy = SqlDisclosure::redacted(source.snapshot().engine());
    let masker = IdentityMasker::for_report(source.wire());
    let mut report = source.wire().clone();
    let Report { operational, snapshot, findings, locked, summary, assessments, refinement, provenance, evidence } =
        &mut report;

    *snapshot = culprit_core::redact::redact_snapshot_in(source.snapshot())?;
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
    for LockedCheck { check: _, missing: _ } in locked.iter() {}

    project_summary(summary, &finding_ids, policy, &masker)?;

    for CheckAssessment { check: _, title: _, status: _, reason, assessed_queries: _ } in assessments {
        mask_opt_string(reason, policy);
    }

    project_refinement(refinement, &finding_ids, policy, &masker);

    if let Some(provenance) = provenance {
        project_provenance(provenance, policy);
    }

    // Raw replay snapshots and recorded change events stay private to the saved report on disk.
    *evidence = None;

    project_operational(operational, policy, &masker);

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

/// Format `product` and `version` for a scan header, withholding any raw server banner beyond the engine's declared
/// product label and typed numeric version when `!policy.allows_original()`.
pub fn sanitized_server_header(
    product: &str,
    version: &str,
    engine: culprit_core::ResolvedEngine,
    policy: SqlDisclosure,
) -> String {
    if policy.allows_original() {
        return format!("{product} {version}");
    }
    let safe_product = sanitize_product_label(product, engine);
    let safe_version = typed_numeric_version(version).unwrap_or(culprit_model::REDACTED_PLACEHOLDER);
    format!("{safe_product} {safe_version}")
}

/// Sanitize a server-reported product banner to an engine-declared product label (plus optional pure numeric version),
/// derived strictly from `engine.spec().products()`.
pub fn sanitize_product_label(product: &str, engine: culprit_core::ResolvedEngine) -> String {
    culprit_model::server::sanitize_product_label(product, engine.spec())
}

fn drift_summary_from_items(
    drift: &culprit_core::Drift,
    engine_a: culprit_core::ResolvedEngine,
    engine_b: culprit_core::ResolvedEngine,
) -> String {
    use culprit_core::{DriftKind, DriftPresence, format, i18n, key, t};
    if drift.a.engine != drift.b.engine {
        return t!(
            "view.drift.engines_differ",
            a = &drift.a.connection,
            engine_a = engine_a.spec().label(),
            b = &drift.b.connection,
            engine_b = engine_b.spec().label()
        );
    }
    let real: Vec<&culprit_core::DriftItem> =
        drift.items.iter().filter(|i| i.presence != DriftPresence::Renamed).collect();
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

/// One shared disclosure projection for [`culprit_core::Drift`] across CLI and MCP surfaces.
pub fn drift(
    drift: &mut culprit_core::Drift,
    a: SqlDisclosure,
    b: SqlDisclosure,
    masker_a: &IdentityMasker<'_>,
    masker_b: &IdentityMasker<'_>,
    roster: &culprit_core::Roster,
) -> Result<()> {
    use culprit_core::{DriftKind, DriftPresence, t};
    use culprit_model::REDACTED_PLACEHOLDER;
    use culprit_model::disclosure::SqlFragment;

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
    advice: &mut culprit_core::IndexAdvice,
    grammar: &culprit_model::GrammarProfile,
    project: impl Fn(&str) -> std::borrow::Cow<'_, str>,
) {
    let candidate_queries = advice.candidates.iter_mut().flat_map(|candidate| &mut candidate.queries);
    let table_queries = advice.tables.iter_mut().flat_map(|table| &mut table.queries);
    for query in candidate_queries.chain(table_queries) {
        let culprit_core::AdviceQuery { id: _, text, share: _, runs_per_day: _ } = query;
        *text = culprit_model::sql::scanner::one_line_template(&project(text), grammar, ADVICE_QUERY_CHARS);
    }
}

/// The first field of a qualified table name can be a database. Ask the same relation
/// projection used by query handles before treating it as a publishable schema.
fn project_advice_relation(schema: &mut String, table: &mut String, policy: SqlDisclosure) {
    let full = format!("{schema}.{table}");
    let grammar = policy.grammar();
    *schema = if policy.object_name(&full).as_deref() == Some(full.as_str()) {
        sanitize_relation_identifier(schema, grammar, 1, 1)
    } else {
        culprit_model::REDACTED_PLACEHOLDER.into()
    };
    *table = sanitize_relation_identifier(table, grammar, 1, 1);
}

/// One shared disclosure projection for [`culprit_core::IndexAdvice`] across MCP and CLI JSON outputs.
pub fn index_advice(
    advice: &mut culprit_core::IndexAdvice,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    known_findings: Option<&BTreeMap<String, String>>,
    roster: &culprit_core::Roster,
) -> Result<()> {
    let engine =
        advice.engine.as_ref().ok_or_else(|| culprit_core::telemetry::DeliveryProblem::InvalidContract.error())?;
    let owner = roster.require(engine)?;
    let policy = policy.for_owner(owner);
    advice_query_previews(advice, owner.grammar(), |text| policy.sql(text));
    if policy.allows_original() {
        return Ok(());
    }
    let grammar = owner.grammar();
    let culprit_core::IndexAdvice { connection: _, engine: _, taken_at, counters, candidates, cleanups, tables, notes } =
        advice;
    withhold_invalid_instant(taken_at);
    let sanitize_ident = |raw: &mut String| {
        *raw = sanitize_relation_identifier(raw, grammar, 1, 1);
    };
    let sanitize_opt_ident = |raw: &mut Option<String>| {
        if let Some(value) = raw {
            sanitize_ident(value);
        }
    };

    mask_string(counters, policy);
    for candidate in candidates {
        let culprit_core::IndexCandidate {
            schema,
            table,
            keys,
            include,
            source: _,
            reason,
            sql,
            filter,
            widens,
            queries: _,
            requests,
            db_time_share: _,
            lookups: _,
            estimated_improvement: _,
            table_rows: _,
            writes_per_day: _,
            write_cost,
            verify,
            finding_id,
        } = candidate;
        project_advice_relation(schema, table, policy);
        for key in keys {
            sanitize_ident(key);
        }
        for col in include {
            sanitize_ident(col);
        }
        sanitize_opt_ident(widens);
        mask_string(reason, policy);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        *filter = filter.as_deref().map(|text| policy.expression(text).into_owned());
        mask_opt_string(write_cost, policy);
        for request in requests {
            let culprit_core::MergedRequest { equality, inequality, include, lookups: _, improvement: _ } = request;
            for col in equality {
                sanitize_ident(col);
            }
            for col in inequality {
                sanitize_ident(col);
            }
            for col in include {
                sanitize_ident(col);
            }
        }
        mask_strings(verify, policy);
        if let Some(finding_id) = finding_id {
            *finding_id = mask_finding_id_str(finding_id, policy, masker, known_findings);
        }
    }
    for cleanup in cleanups {
        let culprit_core::IndexCleanup {
            kind: _,
            schema,
            table,
            index,
            keys,
            other,
            other_keys,
            size_bytes: _,
            reads: _,
            writes: _,
            reason,
            sql,
            caveats,
            finding_id,
        } = cleanup;
        project_advice_relation(schema, table, policy);
        sanitize_ident(index);
        for key in keys {
            sanitize_ident(key);
        }
        sanitize_opt_ident(other);
        for key in other_keys {
            sanitize_ident(key);
        }
        mask_string(reason, policy);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        mask_strings(caveats, policy);
        if let Some(finding_id) = finding_id {
            *finding_id = mask_finding_id_str(finding_id, policy, masker, known_findings);
        }
    }
    for table in tables {
        let culprit_core::TableAdvice {
            kind: _,
            schema,
            table,
            reason,
            rows: _,
            indexes: _,
            writes_per_day: _,
            full_scans_per_day: _,
            rows_scanned_per_day: _,
            forwarded_per_day: _,
            sql,
            queries: _,
            finding_id,
        } = table;
        project_advice_relation(schema, table, policy);
        mask_string(reason, policy);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        if let Some(finding_id) = finding_id {
            *finding_id = mask_finding_id_str(finding_id, policy, masker, known_findings);
        }
    }
    mask_strings(notes, policy);
    Ok(())
}

/// One shared disclosure projection for [`culprit_core::Verification`] across MCP, CLI, and Markdown export.
pub fn verification(
    verification: &mut culprit_core::Verification,
    masked_finding_ids: Option<&BTreeMap<String, String>>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    if policy.allows_original() {
        return;
    }
    redact_verification(verification, masked_finding_ids, masker);
}

/// Redact a [`culprit_core::Verification`] unconditionally (used by [`verification`] and redacted Markdown export).
pub fn redact_verification(
    verification: &mut culprit_core::Verification,
    masked_finding_ids: Option<&BTreeMap<String, String>>,
    masker: &IdentityMasker<'_>,
) {
    use culprit_model::REDACTED_PLACEHOLDER;

    let opaque = |value: &mut String| {
        if !value.is_empty() {
            *value = "…".to_owned();
        }
    };
    let opaque_opt = |value: &mut Option<String>| {
        if let Some(text) = value
            && !text.is_empty()
        {
            *text = "…".to_owned();
        }
    };
    let culprit_core::Verification {
        connection: _,
        before_report_id,
        after_report_id,
        before_taken_at,
        after_taken_at,
        summary,
        findings,
        new_findings,
    } = verification;
    for report_id in [before_report_id, after_report_id] {
        if let Some(id) = report_id
            && !is_timestamp_scan_id(id)
        {
            *id = masker.mask(SensitiveKind::ScanId, id);
        }
    }
    for taken_at in [before_taken_at, after_taken_at] {
        if culprit_model::parse_utc_instant(taken_at).is_err() {
            opaque(taken_at);
        }
    }
    for finding in findings.iter_mut() {
        let culprit_core::VerifiedFinding { id, title, status, before, after, note } = finding;
        if *status == culprit_core::VerifyStatus::Unknown && before.is_none() && after.is_none() {
            *id = "[unknown]".into();
            *title = REDACTED_PLACEHOLDER.into();
            opaque_opt(note);
            continue;
        }
        *id =
            masked_finding_ids.and_then(|known| known.get(id.as_str()).cloned()).unwrap_or_else(|| "[unknown]".into());
        opaque(title);
        opaque_opt(before);
        opaque_opt(after);
        opaque_opt(note);
    }
    for finding in new_findings.iter_mut() {
        let culprit_core::VerifiedFinding { id, title, status: _, before, after, note } = finding;
        *id =
            masked_finding_ids.and_then(|known| known.get(id.as_str()).cloned()).unwrap_or_else(|| "[unknown]".into());
        opaque(title);
        opaque_opt(before);
        opaque_opt(after);
        opaque_opt(note);
    }
    *summary = culprit_core::verification::summary(findings, new_findings.len());
}

/// One shared disclosure projection for a timeline event inside [`changes`] and the events tool.
pub fn change_event(event: &mut culprit_core::ChangeEvent, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let culprit_core::ChangeEvent {
        id,
        kind: _,
        source: _,
        action: _,
        at,
        after,
        until,
        title,
        detail,
        table,
        object,
        minor: _,
        by,
        job_execution,
    } = event;
    if !policy.allows_original() {
        withhold_invalid_instant(at);
        withhold_invalid_instant_opt(after);
        withhold_invalid_instant_opt(until);
    }
    *id = masker.mask_if(policy, SensitiveKind::NativeIdentity, id);
    mask_localized_text(title, policy, masker);
    if let Some(detail) = detail {
        mask_localized_text(detail, policy, masker);
    }
    *table = masker.mask_opt(policy, SensitiveKind::NativeIdentity, table.as_deref());
    *object = masker.mask_opt(policy, SensitiveKind::NativeIdentity, object.as_deref());
    *by = masker.mask_opt(policy, SensitiveKind::LoginName, by.as_deref());
    *job_execution = None;
}

/// One shared disclosure projection for [`culprit_core::Changes`] across CLI JSON and other surfaces.
pub fn changes(
    changes: &mut culprit_core::Changes,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    roster: &culprit_core::Roster,
) -> Result<()> {
    let owner = roster.require(&changes.engine)?;
    let policy = policy.for_owner(owner);
    if policy.allows_original() {
        return Ok(());
    }
    let grammar = owner.grammar();
    let keep_parts = usize::from(owner.spec().plan.plan_ident_keep_parts.max(1));
    let culprit_core::Changes {
        connection: _,
        engine: _,
        source: _,
        population,
        baseline,
        recent,
        baseline_total: _,
        recent_total: _,
        baseline_coverage: _,
        min_executions: _,
        threshold: _,
        summary,
        queries,
        unchanged: _,
        notes,
        periods_from_scans,
        events,
    } = changes;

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
        let culprit_core::changes::QueryChange {
            query_id: _,
            text,
            object_name,
            status: _,
            baseline: _,
            recent: _,
            ratio: _,
            impact_ms: _,
            recent_share: _,
            plan_switch,
            same_plan: _,
            headline,
            reason,
            context,
        } = query;
        *text = policy.sql(text).into_owned();
        if let Some(object) = object_name {
            *object = sanitize_relation_identifier(object, grammar, 4, keep_parts);
        }
        if let Some(culprit_core::changes::PlanSwitch { from: _, to: _, from_label, to_label, at, what }) = plan_switch
        {
            mask_opt_string(from_label, policy);
            mask_opt_string(to_label, policy);
            withhold_invalid_instant_opt(at);
            mask_opt_string(what, policy);
        }
        mask_string(headline, policy);
        mask_opt_string(reason, policy);
        for culprit_core::events::EventLink { event, why, strong: _ } in context {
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
    roster: &culprit_core::Roster,
) -> Result<()> {
    let owner = roster.require(&progress.engine)?;
    let policy = policy.for_owner(owner);
    if policy.allows_original() {
        return Ok(());
    }
    let culprit_core::QueryProgress {
        session,
        engine: _,
        taken_at,
        running: _,
        state,
        wait,
        wait_ms: _,
        elapsed_ms: _,
        cpu_ms: _,
        logical_reads: _,
        page_server_reads,
        page_server_reads_report,
        rows_examined: _,
        statement,
        plan,
        nodes: _,
        percent: _,
        percent_basis,
        hot_node: _,
        phase,
        phase_percent: _,
        phase_percent_basis,
        note,
        current_work,
        current_work_report,
        session_context,
        request_key,
    } = progress;

    *session = masker.mask_if(policy, SensitiveKind::SessionId, session);
    withhold_invalid_instant(taken_at);
    admit_closed_progress_text(state);
    admit_closed_progress_text(wait);
    admit_closed_progress_text(phase);
    admit_closed_progress_text(percent_basis);
    admit_closed_progress_text(phase_percent_basis);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction_ingress::RedactionIngress;

    #[test]
    fn query_store_publication_withholds_truncated_prefixes_and_masks_complete_statements() {
        use culprit_core::reports::query_store_statement_report::QueryStoreStatementBinding;
        use culprit_model::workload::StatementOrigin;

        let roster = culprit_portable_roster::builtin_roster();
        let policy = SqlDisclosure::redacted(roster.require(&culprit_core::engine_ids::MSSQL).unwrap());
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
        let owner = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let policy = SqlDisclosure::redacted(owner);
        let masker = IdentityMasker::unstamped();
        let kept_at = "2026-10-11T12:00:00Z";
        let rows_basis = "Rows each operator has produced against the optimizer's estimate, weighted by cost";

        let mut progress =
            culprit_core::QueryProgress::unobserved("42", culprit_core::engine_ids::MSSQL, "not-a-time".into());
        progress.page_server_reads = Some("1".repeat(21));
        progress.state = Some("CANARY_STATE".into());
        progress.wait = Some("CANARY_WAIT".into());
        progress.phase = Some("CANARY_PHASE".into());
        progress.percent_basis = Some("CANARY_BASIS".into());
        progress.phase_percent_basis = Some("CANARY_PHASE_BASIS".into());
        query_progress(&mut progress, policy, &masker, &roster).unwrap();
        assert_eq!(progress.taken_at, "…", "an unparseable progress time is withheld");
        assert_eq!(progress.page_server_reads.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.state.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.wait.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.phase.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.percent_basis.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert_eq!(progress.phase_percent_basis.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));

        let mut kept = culprit_core::QueryProgress::unobserved("42", culprit_core::engine_ids::MSSQL, kept_at.into());
        kept.page_server_reads = Some("9007199254740993".into());
        kept.state = Some("active".into());
        kept.percent_basis = Some(rows_basis.into());
        query_progress(&mut kept, policy, &masker, &roster).unwrap();
        assert_eq!(kept.taken_at, kept_at);
        assert_eq!(kept.page_server_reads.as_deref(), Some("9007199254740993"));
        assert_eq!(kept.state.as_deref(), Some("active"));
        assert_eq!(kept.percent_basis.as_deref(), Some(rows_basis));

        let mut event = culprit_core::ChangeEvent::new(
            culprit_core::EventKind::Restart,
            culprit_core::EventSource::Database,
            "subject",
            kept_at,
            culprit_core::message!("engine.history.restarted"),
        );
        event.at = "not-a-time".into();
        event.after = Some("also-not".into());
        event.until = Some(kept_at.into());
        let mut changes = culprit_core::Changes {
            connection: "shop".into(),
            engine: culprit_core::engine_ids::MSSQL,
            source: culprit_core::TimelineSource::IntervalHistory,
            population: None,
            baseline: culprit_core::Period { start: "not-a-time".into(), end: kept_at.into() },
            recent: culprit_core::Period { start: kept_at.into(), end: "2026-10-11T14:00:00Z".into() },
            baseline_total: culprit_core::PeriodStats::measured(1.0, 1.0),
            recent_total: culprit_core::PeriodStats::measured(1.0, 1.0),
            baseline_coverage: 1.0,
            min_executions: 1.0,
            threshold: 1.5,
            summary: String::new(),
            queries: vec![culprit_core::QueryChange {
                query_id: "q".into(),
                text: "SELECT 1".into(),
                object_name: None,
                status: culprit_core::ChangeStatus::Unchanged,
                baseline: None,
                recent: None,
                ratio: None,
                impact_ms: 0.0,
                recent_share: 0.0,
                plan_switch: Some(culprit_core::PlanSwitch { at: Some("not-a-time".into()), ..Default::default() }),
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
        assert_eq!(changes.events[0].at, "…");
        assert_eq!(changes.events[0].after.as_deref(), Some("…"));
        assert_eq!(changes.events[0].until.as_deref(), Some(kept_at));

        let mut advice = culprit_core::IndexAdvice {
            engine: Some(culprit_core::engine_ids::MSSQL),
            taken_at: "not-a-time".into(),
            ..Default::default()
        };
        index_advice(&mut advice, policy, &masker, None, &roster).unwrap();
        assert_eq!(advice.taken_at, "…");
    }

    #[test]
    fn advisor_projects_the_entire_query_before_clipping_qualified_names() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let (engine, plans) = crate::reporting::scope(owner, &roster);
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
        let advice = culprit_core::analysis::index_advice_in(&report, engine, plans).unwrap();
        let query_text = |advice: &culprit_core::IndexAdvice| {
            advice.candidates.iter().flat_map(|c| &c.queries).find(|q| q.id == "9").unwrap().text.clone()
        };
        assert_eq!(query_text(&advice), statement);
        let project = |policy| {
            let mut projected = advice.clone();
            index_advice(&mut projected, policy, &IdentityMasker::unstamped(), None, &roster).unwrap();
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
        use culprit_core::engine_ids;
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
        let postgres = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        struct Grant;
        impl culprit_model::disclosure::QueryAccess for Grant {
            fn allows_original_sql(&self, owner: &culprit_core::EngineId) -> bool {
                owner == &culprit_core::engine_ids::POSTGRES
            }
        }
        let policy = SqlDisclosure::at_publication(postgres, &Grant);
        assert!(policy.allows_original());
        let mut advice = culprit_core::IndexAdvice {
            engine: Some(culprit_core::engine_ids::MSSQL),
            candidates: vec![culprit_core::IndexCandidate {
                schema: "shop".into(),
                table: "orders".into(),
                keys: vec!["id".into()],
                include: Vec::new(),
                source: culprit_core::CandidateSource::Optimizer,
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
        index_advice(&mut advice, policy, &masker, None, &roster).unwrap();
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

    fn mssql_original_grant(roster: &culprit_core::Roster) -> SqlDisclosure {
        struct Grant;
        impl culprit_model::disclosure::QueryAccess for Grant {
            fn allows_original_sql(&self, owner: &culprit_core::EngineId) -> bool {
                owner == &culprit_core::engine_ids::MSSQL
            }
        }
        let owner = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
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
            engine: culprit_core::engine_ids::MSSQL,
            source: culprit_core::TimelineSource::IntervalHistory,
            population: None,
            baseline: culprit_core::Period { start: "not-a-time".into(), end: "2026-10-11T12:00:00Z".into() },
            recent: culprit_core::Period { start: "2026-10-11T12:00:00Z".into(), end: "2026-10-11T14:00:00Z".into() },
            baseline_total: culprit_core::PeriodStats::measured(1.0, 1.0),
            recent_total: culprit_core::PeriodStats::measured(1.0, 1.0),
            baseline_coverage: 1.0,
            min_executions: 1.0,
            threshold: 1.5,
            summary: "CANARY_CHANGES_SUMMARY".into(),
            queries: vec![culprit_core::QueryChange {
                query_id: "q".into(),
                text: sql.into(),
                object_name: None,
                status: culprit_core::ChangeStatus::Unchanged,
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

        let mut progress =
            culprit_core::QueryProgress::unobserved("42", culprit_core::engine_ids::MSSQL, "not-a-time".into());
        progress.statement = Some(sql.into());
        progress.state = Some("CANARY_STATE".into());
        query_progress(&mut progress, policy, &masker, &roster).unwrap();
        assert_eq!(progress.statement.as_deref(), Some(sql), "a grant for this engine keeps the progress statement");
        assert_eq!(progress.taken_at, "not-a-time");
        assert_eq!(progress.state.as_deref(), Some("CANARY_STATE"));

        let mut verification = culprit_core::Verification {
            connection: "shop".into(),
            before_report_id: Some("canary-before-report-id".into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: "POISONED_VERIFY_SUMMARY_CANARY".into(),
            findings: vec![culprit_core::VerifiedFinding {
                id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                title: "CANARY_FIXED_TITLE".into(),
                status: culprit_core::VerifyStatus::Fixed,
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
        let mut verification = culprit_core::Verification {
            connection: "shop".into(),
            before_report_id: Some(kept_scan.into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: "POISONED_VERIFY_SUMMARY_CANARY".into(),
            findings: vec![
                culprit_core::VerifiedFinding {
                    id: mapped.into(),
                    title: "CANARY_STILL_TITLE".into(),
                    status: culprit_core::VerifyStatus::StillPresent,
                    before: Some("CANARY_STILL_BEFORE".into()),
                    after: Some("CANARY_STILL_AFTER".into()),
                    note: None,
                },
                culprit_core::VerifiedFinding {
                    id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                    title: "CANARY_FIXED_TITLE".into(),
                    status: culprit_core::VerifyStatus::Fixed,
                    before: Some("CANARY_BEFORE_IMPACT".into()),
                    after: None,
                    note: None,
                },
            ],
            new_findings: vec![culprit_core::VerifiedFinding {
                id: "unused-index:canary_db.shop.ix_new".into(),
                title: "CANARY_NEW_TITLE".into(),
                status: culprit_core::VerifyStatus::New,
                before: None,
                after: Some("CANARY_NEW_AFTER".into()),
                note: None,
            }],
        };
        redact_verification(&mut verification, Some(&known), &masker);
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
            culprit_core::verification::summary(&verification.findings, verification.new_findings.len())
        );
        assert!(!verification.summary.contains("POISONED_VERIFY_SUMMARY_CANARY"));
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
        let long_id = culprit_core::FindingId::parse(&raw_id).unwrap();
        report.summary.index_notes.push(IndexNote {
            schema: "shop".into(),
            table: "orders".into(),
            index: "ix_orders_secret".into(),
            tone: culprit_core::Severity::Low,
            text: "Unused index".into(),
            finding: Some(long_id),
        });
        let ingress = RedactionIngress::from_test_secret(&culprit_core::Secret::from("42".repeat(32))).unwrap();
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
        let roster = culprit_portable_roster::builtin_roster();
        let pg = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        let mysql = roster.require(&culprit_core::engine_ids::MYSQL).unwrap();
        let masker = IdentityMasker::unstamped();

        let make_side =
            |conn: &str, engine: culprit_core::EngineId, product: &str, version: &str| culprit_core::DriftSide {
                connection: conn.into(),
                environment: culprit_core::Environment::Staging,
                engine,
                product: product.into(),
                version: version.into(),
                database: "secret_db".into(),
                taken_at: "2026-10-11T12:00:00Z".into(),
            };

        // Declared engine product variant TimescaleDB on Postgres must survive via engine.spec().products(),
        // while arbitrary server banner text collapses to the engine's declared primary label.
        let mut pg_drift = culprit_core::Drift {
            a: make_side(
                "primary",
                culprit_core::engine_ids::POSTGRES,
                "TimescaleDB 2.15",
                "16.4 (Ubuntu secret-host)",
            ),
            b: make_side(
                "staging",
                culprit_core::engine_ids::POSTGRES,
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
        let mut mysql_drift = culprit_core::Drift {
            a: make_side("primary", culprit_core::engine_ids::MYSQL, "MariaDB 11.4", "11.4.2-MariaDB-secret"),
            b: make_side("staging", culprit_core::engine_ids::MYSQL, "MySQL on prod-mysql-01.corp.internal", "8.0.36"),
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
        let pg = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        let yb = roster.require(&culprit_core::engine_ids::YUGABYTE).unwrap();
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
    fn sanitized_server_header_and_product_label_enforce_narrow_numeric_version_grammar() {
        let roster = culprit_portable_roster::builtin_roster();
        let pg = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        let mssql = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let pg_policy = SqlDisclosure::redacted(pg);
        let mssql_policy = SqlDisclosure::redacted(mssql);

        // Accepted: 1..=4 digit dotless major/year, and 2..=4 dotted parts of 1..=6 digits each.
        assert_eq!(sanitized_server_header("PostgreSQL", "16", pg, pg_policy), "PostgreSQL 16");
        assert_eq!(sanitized_server_header("PostgreSQL", "16.4 (Ubuntu secret)", pg, pg_policy), "PostgreSQL 16.4");
        assert_eq!(
            sanitized_server_header("SQL Server 2022", "16.0.4295.3", mssql, mssql_policy),
            "SQL Server 2022 16.0.4295.3"
        );
        assert_eq!(sanitize_product_label("SQL Server 2022", mssql), "SQL Server 2022");

        // Rejected: dotless >= 5 digits, >= 5 dotted parts, any dotted part >= 7 digits, malformed dots.
        for rejected in ["12345", "1234567890123456", "1.2.3.4.5", "16.1234567", "16.", ".4", "16..4"] {
            assert_eq!(
                sanitized_server_header("PostgreSQL", rejected, pg, pg_policy),
                format!("PostgreSQL {}", culprit_model::REDACTED_PLACEHOLDER),
                "version `{rejected}` must be withheld"
            );
            assert_eq!(
                sanitize_product_label(&format!("PostgreSQL {rejected}"), pg),
                "PostgreSQL",
                "product suffix `{rejected}` must not survive as numeric version"
            );
        }
    }
}
