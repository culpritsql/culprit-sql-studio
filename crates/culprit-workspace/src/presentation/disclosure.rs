//! Project an admitted report for publication without rerunning its checks.
//!
//! Both [`Report`] and [`OperationalReports`] are destructured exhaustively (no `..`) so adding any new field
//! breaks the build until an explicit disclosure rule is assigned to it.

use std::collections::BTreeMap;

use culprit_core::page_server_read_report::{PageServerReadEntryIdentity, PageServerReadReport};
use culprit_core::{
    CompilationReport, OperationalReports, PageWaitReport, RefinementDecision, RefinementOutcome, Report,
    ResolvedReport, Result, TaskSpaceReport,
};
use culprit_model::SensitiveKind;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::plan::DefinitionPayload;

use crate::presentation::findings::{self, FixSql};
use crate::presentation::mask::{IdentityMasker, mask_finding_id_str, project_generic_section, project_jobs_section};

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
    if let DefinitionPayload::Available { text, .. } = payload {
        *payload = DefinitionPayload::from_redacted_text(policy.sql(text).into_owned());
    }
}

fn project_metrics(metrics: &mut [culprit_core::Metric], policy: SqlDisclosure) {
    for metric in metrics {
        mask_string(&mut metric.label, policy);
        mask_opt_string(&mut metric.text, policy);
    }
}

fn project_task_space(report: &mut TaskSpaceReport, policy: SqlDisclosure) {
    mask_opt_string(&mut report.source_reason, policy);
    mask_string(&mut report.title, policy);
    mask_string(&mut report.summary, policy);
    mask_strings(&mut report.limitations, policy);
    for entry in &mut report.entries {
        if let Some(current) = &mut entry.current_request {
            project_definition(&mut current.statement, policy);
            current.client = None;
        }
        mask_string(&mut entry.title, policy);
        mask_string(&mut entry.explanation, policy);
        mask_string(&mut entry.investigation, policy);
        mask_string(&mut entry.verify, policy);
    }
}

fn project_page_waits(report: &mut PageWaitReport, policy: SqlDisclosure) {
    mask_opt_string(&mut report.source_reason, policy);
    mask_string(&mut report.title, policy);
    mask_string(&mut report.summary, policy);
    mask_strings(&mut report.limitations, policy);
    // Recorded incidents and requests carry non-optional DiagnosticEvidenceRef (manifest_sha256,
    // source_scope_id, native_key) alongside raw SQL and ActivityClient PII; withdraw them whole.
    report.recorded_incident = None;
    for entry in &mut report.entries {
        entry.recorded_request = None;
        entry.blocking.basis = None;
        for context in &mut entry.blocking.contexts {
            context.reference.evidence = None;
        }
        mask_string(&mut entry.title, policy);
        mask_string(&mut entry.explanation, policy);
        mask_string(&mut entry.investigation, policy);
        mask_string(&mut entry.verify, policy);
    }
}

fn project_query_compilation(report: &mut CompilationReport, policy: SqlDisclosure) {
    mask_opt_string(&mut report.source_reason, policy);
    mask_string(&mut report.title, policy);
    mask_string(&mut report.summary, policy);
    mask_strings(&mut report.limitations, policy);
    report.definition_read = None;
    report.comparison = None;
    for entry in &mut report.entries {
        mask_string(&mut entry.title, policy);
        mask_string(&mut entry.explanation, policy);
        project_metrics(&mut entry.metrics, policy);
        mask_string(&mut entry.investigation, policy);
        mask_string(&mut entry.verify, policy);
        if let Some(statement) = &mut entry.statement {
            statement.definition = None;
            statement.preview = statement.preview.as_deref().map(|sql| policy.sql(sql).into_owned());
            mask_opt_string(&mut statement.unavailable_explanation, policy);
            mask_string(&mut statement.explanation, policy);
        }
    }
}

fn project_page_server_reads(report: &mut PageServerReadReport, policy: SqlDisclosure) {
    mask_opt_string(&mut report.source_reason, policy);
    mask_string(&mut report.title, policy);
    mask_string(&mut report.summary, policy);
    mask_strings(&mut report.limitations, policy);
    report.runtime_read = None;
    report.reference_coverage = None;
    report.definition_read = None;
    // RuntimeFragment entries carry non-optional CapturedRecordReference (manifest/scope/record receipts).
    report.entries.retain(|entry| matches!(entry.identity, PageServerReadEntryIdentity::RecordedPlan { .. }));
    for entry in &mut report.entries {
        mask_string(&mut entry.explanation.title, policy);
        mask_string(&mut entry.explanation.summary, policy);
        project_metrics(&mut entry.explanation.metrics, policy);
        mask_strings(&mut entry.explanation.limitations, policy);
        mask_string(&mut entry.explanation.investigate, policy);
        mask_string(&mut entry.explanation.verify, policy);
        if let Some(statement) = &mut entry.statement {
            statement.definition = None;
            statement.preview = statement.preview.as_deref().map(|sql| policy.sql(sql).into_owned());
            mask_opt_string(&mut statement.unavailable_explanation, policy);
            mask_string(&mut statement.explanation, policy);
        }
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
        project_task_space(report, policy);
    }
    if let Some(report) = page_waits {
        project_page_waits(report, policy);
    }
    if let Some(report) = query_compilation {
        project_query_compilation(report, policy);
    }
    if let Some(report) = page_server_reads {
        project_page_server_reads(report, policy);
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

    // `locked` holds only static check catalog titles and missing capability enums (no database text).
    let _ = locked;

    mask_string(&mut summary.headline, policy);
    summary.headline_message = None;
    mask_opt_string(&mut summary.takeaway, policy);
    summary.takeaway_message = None;
    mask_opt_string(&mut summary.no_workload, policy);
    summary.no_workload_message = None;
    for note in &mut summary.index_notes {
        mask_string(&mut note.text, policy);
        if let Some(finding_id) = &mut note.finding {
            let mapped = mask_finding_id_str(finding_id.as_str(), policy, &masker, Some(&finding_ids));
            if let Ok(parsed) = culprit_core::FindingId::parse(&mapped) {
                *finding_id = parsed;
            }
        }
    }
    for ddl in &mut summary.table_ddls {
        ddl.text = policy.sql(&ddl.text).into_owned();
        for item in &mut ddl.items {
            item.sql = item.sql.as_deref().map(|sql| policy.sql(sql).into_owned());
            item.note = None;
        }
    }

    for assessment in assessments {
        mask_opt_string(&mut assessment.reason, policy);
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
