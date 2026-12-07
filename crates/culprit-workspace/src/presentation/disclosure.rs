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
use culprit_model::workload::{StatementActivity, StatementCost};
use culprit_model::{NativeQueryIdentity, SensitiveKind};

use crate::presentation::findings::{self, FixSql};
use crate::presentation::mask::{
    IdentityMasker, mask_activity_key, mask_finding_id_str, mask_native_identity, project_generic_section,
    project_jobs_section,
};

fn mask_string(value: &mut String, policy: SqlDisclosure) {
    *value = policy.opaque(value).into();
}

fn mask_opt_string(value: &mut Option<String>, policy: SqlDisclosure) {
    if let Some(text) = value {
        *text = policy.opaque(text).into();
    }
}

fn mask_strings(values: &mut [String], policy: SqlDisclosure) {
    for text in values {
        mask_string(text, policy);
    }
}

fn project_definition(payload: &mut DefinitionPayload, policy: SqlDisclosure) {
    match payload {
        DefinitionPayload::Available { text, sha256: _, redaction_version: _ } => {
            *payload = DefinitionPayload::from_redacted_text(policy.sql(text).into_owned());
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

fn project_query_store_statement(
    statement: &mut QueryStoreStatementExplanation,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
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
    *preview = preview.as_deref().map(|sql| policy.sql(sql).into_owned());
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
        let PageServerReadExplanation { availability: _, title, summary, metrics, limitations, investigate, verify } =
            explanation;
        mask_string(title, policy);
        mask_string(summary, policy);
        project_metrics(metrics, policy);
        mask_strings(limitations, policy);
        mask_string(investigate, policy);
        mask_string(verify, policy);
        if let Some(statement) = statement {
            project_query_store_statement(statement, policy, masker);
        }
    }
}

fn project_summary(
    summary: &mut Summary,
    finding_ids: &BTreeMap<String, String>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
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
            if let Ok(parsed) = culprit_core::FindingId::parse(&mapped) {
                *finding_id = parsed;
            }
        }
    }
    for ForeignKeyIndex { schema, table, name, indexed: _ } in foreign_key_indexes {
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *name = masker.mask_if(policy, SensitiveKind::NativeIdentity, name);
    }
    for TableDdl { schema, table, original: _, text, items } in table_ddls {
        *schema = masker.mask_if(policy, SensitiveKind::NativeIdentity, schema);
        *table = masker.mask_if(policy, SensitiveKind::NativeIdentity, table);
        *text = policy.sql(text).into_owned();
        for TableDdlItem { sql, note } in items {
            *sql = sql.as_deref().map(|raw| policy.sql(raw).into_owned());
            *note = None;
        }
    }
    for PlanIndexUse { key, query_id: _, ops: _ } in index_usage {
        *key = masker.mask_if(policy, SensitiveKind::NativeIdentity, key);
    }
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
    let policy = SqlDisclosure::redacted(source.snapshot().engine().grammar());
    let masker = IdentityMasker::from_snapshot(source.snapshot().wire());
    let mut report = source.wire().clone();
    let Report { operational, snapshot, findings, locked, summary, assessments, refinement, provenance, evidence } =
        &mut report;

    *snapshot = culprit_core::redact::redact_snapshot_in(source.snapshot())?;
    snapshot.redaction_stamps = None;
    if let Some(workload) = &mut snapshot.workload {
        for query in &mut workload.queries {
            query.text = policy.sql(&query.text).into_owned();
            query.parameters = query.parameters.as_ref().map(|_| "?".into());
            for plan in &mut query.plans {
                plan.compiled = None;
            }
        }
    }
    for column in &mut snapshot.columns {
        column.default = column.default.as_deref().map(|sql| policy.sql(sql).into_owned());
    }
    for index in &mut snapshot.indexes {
        index.filter = index.filter.as_deref().map(|sql| policy.sql(sql).into_owned());
    }

    let mut finding_ids = BTreeMap::new();
    for finding in findings {
        let original = finding.id.to_string();
        findings::project_with(finding, policy, FixSql::ReportGrammar, &masker);
        finding_ids.insert(original, finding.id.to_string());
    }

    // `locked` holds only static check IDs and missing capability enums (no database text).
    for LockedCheck { check: _, missing: _ } in locked.iter() {}

    project_summary(summary, &finding_ids, policy, &masker);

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction_ingress::RedactionIngress;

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
}
