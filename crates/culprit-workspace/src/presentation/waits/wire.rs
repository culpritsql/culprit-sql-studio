//! Compact JSON for the `waits` tool: categories with their meaning and top queries, and the pressure signals.

use crate::presentation::{
    mask::{
        IdentityMasker, is_exact_measurement, is_timestamp_scan_id, mask_activity_identity, mask_native_identity,
        mask_source_outcome, project_report_text,
    },
    reference,
    sections::ReportSections,
    waits::{self, WaitDetail, overview::RetainedOverview},
};
#[cfg(test)]
use culprit_core::Report;
use culprit_core::{ResolvedReport, ResolvedSnapshot, SnapshotDraft, WaitSample};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use culprit_model::{
    format,
    resources::{FileIo, Signal},
    waits::{WaitSampleCategory, WaitsReport},
};
use serde_json::{Value, json};
use std::borrow::Cow;

const COMPILATION_ENTRIES: usize = 5;
const COMPILER_ADMISSION_ENTRIES: usize = 5;
const CLEANUP_ENTRIES: usize = 5;
const CLEANUP_BOUNDARY_REFERENCES: usize = 5;
const PARTICIPANT_ENTRIES: usize = 5;
const REPLICATION_ENTRIES: usize = 16;
const QUERY_ENTRIES: usize = 5;
const JOB_ENTRY_LIMIT: usize = 5;
const RECORDED_QUERY_TEXT: usize = 140;
const ACTIVITY_QUERY_TEXT: usize = 200;

pub mod completed_spills;
pub mod configured_log_rates;
pub mod connection_outcomes;
pub mod counter_ratios;
pub mod index_configuration;
pub mod indexed_views;
pub mod instance_resources;
#[cfg(test)]
mod jobs_tests;
pub mod page_server_reads;
mod page_waits;
pub mod performance_counters;
#[cfg(test)]
mod section_tests;
pub mod source_acquisitions;
pub mod statement_work;
pub mod table_memory;
pub mod task_space;
pub mod wait_counters;

#[cfg(test)]
mod compiler_admission_tests;
#[cfg(test)]
mod replication_tests;

/// Bounded projections of the same prepared sections used in terminal and Markdown reports.
pub fn write_prepared(response: &mut Value, report: &culprit_core::SectionSet, policy: SqlDisclosure) {
    write_prepared_with(response, report, policy, &IdentityMasker::unstamped());
}

pub fn write_prepared_with(
    response: &mut Value,
    report: &culprit_core::SectionSet,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    use crate::presentation::native::{PreparedSection, prepared_sections};
    let mut changes = json!({});
    for section in prepared_sections(report) {
        match section {
            PreparedSection::ManagedInstance(view) => {
                response["managed_instance_resources"] = managed_instance_resources::value(view, policy)
            }
            PreparedSection::Pool(view) => response["pool_settings"] = pool_settings::value_with(view, policy, masker),
            PreparedSection::Numa(views) => {
                response["numa_nodes"] = json!(
                    views.iter().map(|view| instance_resources::value_with(view, policy, masker)).collect::<Vec<_>>()
                )
            }
            PreparedSection::Cdc(views) => {
                changes["cdc"] = json!(
                    views
                        .iter()
                        .map(|view| change_capture::value_with(view.into(), policy, masker))
                        .collect::<Vec<_>>()
                )
            }
            PreparedSection::ChangeFeed(views) => {
                changes["change_feed"] = json!(
                    views
                        .iter()
                        .map(|view| change_capture::value_with(view.into(), policy, masker))
                        .collect::<Vec<_>>()
                )
            }
            PreparedSection::GroupReplication(views) => {
                response["group_replication"] = json!(
                    views
                        .into_iter()
                        .map(|report| member_replication::value_with(report, policy, masker))
                        .collect::<Vec<_>>()
                )
            }
            PreparedSection::Galera(views) => {
                response["galera"] = json!(
                    views
                        .into_iter()
                        .map(|report| member_replication::value_with(report, policy, masker))
                        .collect::<Vec<_>>()
                )
            }
            PreparedSection::TableMemory(views) => {
                response["table_memory"] =
                    json!(views.iter().map(|view| table_memory::value_with(view, policy, masker)).collect::<Vec<_>>())
            }
            PreparedSection::IndexedViews(views) => {
                response["indexed_views"] =
                    json!(views.iter().map(|view| indexed_views::value_with(view, policy, masker)).collect::<Vec<_>>())
            }
            PreparedSection::IndexConfiguration(views) => {
                response["index_configuration"] = json!(
                    views.iter().map(|view| index_configuration::value_with(view, policy, masker)).collect::<Vec<_>>()
                )
            }
            // Saved paths qualify these against the retained original or its coverage.
            PreparedSection::QueryHistory(_)
            | PreparedSection::HistoricalAcquisition(_)
            | PreparedSection::ProviderAcquisition(_)
            | PreparedSection::PerformanceCounters(_) => {}
        }
    }
    response["change_capture"] = changes;
}

/// Acquisition bounds and coverage accompanying a verified selected archive view.
pub fn collected_context(context: &culprit_core::collected_analysis::CollectedEvidenceContext) -> Value {
    use culprit_core::telemetry::SourceObservationEnvelope;
    let (native_read, native_history) = match context.source.observation.envelope() {
        SourceObservationEnvelope::StateSnapshot(source) => {
            (json!({"from":source.observed_from, "until":source.observed_until}), Value::Null)
        }
        SourceObservationEnvelope::PagedSnapshot(source) => {
            (json!({"from":source.observed_from, "until":null}), Value::Null)
        }
        SourceObservationEnvelope::Activity(source) => {
            (json!({"from":source.observed_from, "until":source.observed_until}), Value::Null)
        }
        SourceObservationEnvelope::QueryHistory(source) => (
            source
                .acquisition_owner
                .as_ref()
                .map_or(Value::Null, |owner| json!({"from":owner.observed_from, "until":owner.observed_until})),
            json!({"from":source.interval.from, "until":source.interval.until}),
        ),
        SourceObservationEnvelope::SampleHistory(source) => {
            (Value::Null, json!({"from":source.from(), "until":source.until()}))
        }
        SourceObservationEnvelope::EventHistory(source) => {
            (Value::Null, json!({"from":source.from, "until":source.until}))
        }
        SourceObservationEnvelope::Diagnostics(_)
        | SourceObservationEnvelope::DerivedDiagnosis(_)
        | SourceObservationEnvelope::CollectorConnection(_) => (Value::Null, Value::Null),
    };
    json!({
        "range_id": context.range_id,
        "collected_from": context.collected_from,
        "collected_until": context.collected_until,
        "native_read_bounds": native_read,
        "native_history_window": native_history,
        "selected_streams": context.selected_streams,
        "read_gaps": context.read_gaps.iter().map(|gap| json!({
            "stream": gap.stream,
            "reason": gap.reason,
        })).collect::<Vec<_>>(),
        "metrics": context.metrics,
    })
}

pub fn collected_section(context: &culprit_core::collected_analysis::CollectedEvidenceContext, report: Value) -> Value {
    json!({"context": collected_context(context), "report": report})
}

fn signal(s: &Signal) -> Value {
    json!({
        "key": s.key,
        "label": s.label,
        "value": s.value,
        "unit": s.unit,
        "scope": s.scope,
        "status": s.status,
        "healthy": s.healthy,
    })
}

/// One file's average latency since startup, in words an agent can quote.
fn file(f: &FileIo) -> Value {
    json!({
        "file": f.name,
        "kind": f.kind,
        "database": f.database,
        "scope": f.scope,
        "read_accounting": f.context.read,
        "write_accounting": f.context.write,
        "reads": f.reads,
        "avg_read": f.avg_read_ms().map(format::storage_latency),
        "writes": f.writes,
        "avg_write": f.avg_write_ms().map(format::storage_latency),
    })
}

/// A displayable row may reveal text only from its full, matching workload statement.
/// Apply the owner policy before any shortening or whitespace normalization.
fn query_preview(
    snapshot: &SnapshotDraft,
    id: &str,
    preview: Option<&str>,
    limit: usize,
    policy: SqlDisclosure,
) -> Option<String> {
    preview?;
    let query = snapshot.workload.as_ref()?.query(id)?;
    if policy.allows_original() {
        let flat = query.text.split_whitespace().flat_map(|word| word.chars().chain(std::iter::once(' ')));
        return Some(flat.take(limit).collect::<String>().trim_end().to_owned());
    }
    let sql = policy.sql(&query.text);
    Some(culprit_model::sql::scanner::one_line_template(&sql, policy.grammar(), limit))
}

/// Activity, cluster metadata and retained coverage always use the shared projection.
/// A query grant applies at the specific pressure and statement publication boundaries.
pub struct RetainedWaits<'a> {
    admitted: &'a ResolvedReport<'a>,
    policy: SqlDisclosure,
    display: ResolvedSnapshot<'a>,
    waits: Option<WaitsReport>,
    overview: RetainedOverview<'a>,
}

pub fn with_retained<T>(
    admitted: &ResolvedReport<'_>,
    policy: SqlDisclosure,
    render: impl FnOnce(RetainedWaits<'_>) -> culprit_model::error::Result<T>,
) -> culprit_model::error::Result<T> {
    let source = admitted.snapshot();
    let policy = crate::presentation::disclosure::policy_for(admitted, policy);
    let (shared, waits) = source.shared_waits()?;
    let display = ResolvedSnapshot::open(&shared, source.roster(), source.engine())?.with_policies(source.policies());
    let overview = RetainedOverview::from_snapshot(&display);
    render(RetainedWaits { admitted, policy, display, waits, overview })
}

impl RetainedWaits<'_> {
    pub fn pressure(&self) -> Option<&culprit_core::Pressure> {
        let source = if self.policy.allows_original() { self.admitted.snapshot().wire() } else { self.display.wire() };
        source.pressure.as_ref()
    }

    pub fn overview(&self) -> &RetainedOverview<'_> {
        &self.overview
    }

    /// Retain the complete CLI rows, using the same proven source statement as bounded MCP rows.
    pub fn rows(&self, width: usize) -> Option<WaitsReport> {
        let mut waits = self.waits.clone()?;
        let policy = self.policy;
        let snapshot = self.admitted.snapshot().wire();
        for query in waits.categories.iter_mut().flat_map(|category| &mut category.queries) {
            query.text = query_preview(snapshot, &query.id, Some(&query.text), width, policy).unwrap_or_default();
        }
        if let Some(activity) = &mut waits.activity {
            for query in activity.categories.iter_mut().flat_map(|category| &mut category.queries) {
                query.text = query_preview(snapshot, &query.id, query.text.as_deref(), width, policy);
            }
        }
        Some(waits)
    }
}

#[cfg(test)]
pub(crate) fn granted_policy_for(engine: culprit_model::Engine) -> SqlDisclosure {
    struct TestGrant;
    impl culprit_model::disclosure::QueryAccess for TestGrant {
        fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
            true
        }
    }
    SqlDisclosure::at_publication(engine, &TestGrant)
}

#[cfg(test)]
pub(crate) fn render_granted_fixture_report(report: &Report) -> culprit_model::error::Result<Value> {
    let roster = culprit_portable_roster::builtin_roster();
    let report = crate::resolve_report(report, &roster)?;
    let snapshot = report.snapshot();
    report_in(&report, granted_policy_for(snapshot.engine()))
}

#[cfg(test)]
pub(crate) fn render_redacted_fixture_report(report: &Report) -> culprit_model::error::Result<Value> {
    let roster = culprit_portable_roster::builtin_roster();
    let report = crate::resolve_report(report, &roster)?;
    let snapshot = report.snapshot();
    report_in(&report, SqlDisclosure::redacted(snapshot.engine()))
}

pub fn report_in(
    admitted: &culprit_core::ResolvedReport<'_>,
    policy: SqlDisclosure,
) -> culprit_model::error::Result<Value> {
    let masker = IdentityMasker::from_snapshot(admitted.snapshot().wire());
    report_in_with(admitted, policy, &masker)
}

pub fn report_in_with(
    admitted: &culprit_core::ResolvedReport<'_>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::error::Result<Value> {
    with_retained(admitted, policy, |view| compact_report(view, masker))
}

fn compact_report(view: RetainedWaits<'_>, masker: &IdentityMasker<'_>) -> culprit_model::error::Result<Value> {
    let admitted = view.admitted;
    let policy = view.policy;
    let snapshot = admitted.snapshot().wire();
    let overview = view.overview();
    let waits = view.waits.as_ref();
    let notes = match waits {
        Some(report) => Cow::Borrowed(report.notes.as_slice()),
        None => {
            let mut notes = vec![culprit_model::t!("mcp.waits.none_note")];
            notes.extend(overview.activity_unavailable().map(str::to_owned));
            Cow::Owned(notes)
        }
    };
    let activity = waits.and_then(|w| w.activity.as_ref()).map(|a| {
        json!({
            "period":a.period,
            "categories":a.categories.iter().take(12).map(|c|json!({
                "key":c.key,"label":c.label,"share_of_sample_weight":c.share,
                "observations":c.observations,"weighted_observations":c.weighted_observations,
                "events":c.events.iter().take(8).collect::<Vec<_>>(),
                "events_retained":c.events.len(),"queries":c.queries.iter().take(QUERY_ENTRIES).map(|q| json!({
                    "id": q.id,
                    "text": query_preview(snapshot, &q.id, q.text.as_deref(), ACTIVITY_QUERY_TEXT, policy),
                    "observations": q.observations,
                    "weighted_observations": q.weighted_observations,
                    "share_of_category": q.share_of_category,
                })).collect::<Vec<_>>()
            })).collect::<Vec<_>>()
        })
    });
    let categories: Vec<Value> = waits
        .map(|w| {
            w.categories
                .iter()
                .map(|c| {
                    json!({
                        "category": c.label,
                        "key": c.key,
                        "share": format::percent(c.share),
                        "time": format::duration(c.wait_ms),
                        "top_wait": c.top_wait,
                        "meaning": c.meaning,
                        "detail": c.detail,
                        "queries": c.queries.iter().take(QUERY_ENTRIES).map(|q| json!({
                            "id": q.id,
                            "recorded_ms": q.wait_ms,
                            "mean_recorded_ms": q.mean_recorded_ms,
                            "text": query_preview(snapshot, &q.id, Some(&q.text), RECORDED_QUERY_TEXT, policy),
                        })).collect::<Vec<_>>(),
                        "not_attributed": c.attribution,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let pressure = view.pressure();
    let mut response = json!({
        "connection": snapshot.connection,
        "source": waits.map(|w| &w.source),
        "categories": categories,
        "notes": notes,
        "signals": pressure.map(|p| p.signals.iter().map(signal).collect::<Vec<_>>()).unwrap_or_default(),
        "storage": pressure.map(|p| p.files.iter().take(12).map(file).collect::<Vec<_>>()).unwrap_or_default(),
        "replication": pressure.map(|p| p.replicas.as_slice()).unwrap_or_default(),
        "operations": overview.operations(),
        "oldest_open_transaction": pressure.and_then(|p| p.oldest_transaction.as_ref()).map(|t| json!({
            "session": t.session,
            "open_for": format::duration(t.seconds * 1000.0),
            "state": t.state_words(),
            "program": t.program,
        })),
    });
    view.write_json(&mut response, masker)?;
    ReportSections::retained(admitted)?.projected(policy, masker).write_json(&mut response, Some(JOB_ENTRY_LIMIT));
    if let Some(activity) = activity {
        response["activity"] = activity;
    }
    Ok(response)
}

/// Publish the engine-qualified sections of a saved waits report, including coverage and original clocks.
pub fn write_retained(
    response: &mut Value,
    admitted: &culprit_core::ResolvedReport<'_>,
    policy: SqlDisclosure,
) -> culprit_model::error::Result<()> {
    let masker = IdentityMasker::from_snapshot(admitted.snapshot().wire());
    with_retained(admitted, policy, |view| view.write_json(response, &masker))
}

impl RetainedWaits<'_> {
    pub fn write_json(&self, response: &mut Value, masker: &IdentityMasker<'_>) -> culprit_model::error::Result<()> {
        let admitted = self.admitted;
        let policy = self.policy;
        let report = admitted.wire();
        let snapshot = &report.snapshot;
        statement_work::attach(response, report)?;
        completed_spills::attach(response, report, policy, masker);
        page_server_reads::attach(response, report, policy)?;
        connection_outcomes::attach(response, report)?;
        counter_ratios::attach(response, report);
        wait_counters::attach(response, report);
        performance_counters::attach(response, report);
        write_prepared_with(response, &report.sections, policy, masker);
        crate::presentation::query_history::RetainedHistory::from_report(admitted)
            .write_json(response)
            .inspect_err(|_| crate::RequestOperation::presentation_failed())?;
        source_acquisitions::attach(response, report, policy, masker);
        configured_log_rates::attach(response, report);
        instance_resources::attach(response, report, policy, masker);
        if let Some(native) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.replication.as_deref()) {
            match culprit_core::analysis::replication::explain_bounded(native, true, REPLICATION_ENTRIES) {
                Ok(evidence) => {
                    response["replication_evidence"] = replication_value_with(&evidence, policy, masker);
                }
                Err(_) => {
                    response["replication_evidence_unavailable"] =
                        json!(culprit_model::t!("mcp.waits.replication_unavailable"));
                }
            }
        }
        for detail in waits::details(admitted) {
            let key = detail.key();
            match detail {
                WaitDetail::Compilation(compilation) => {
                    response[key] = compilation_value_with(compilation, policy, masker)?
                }
                WaitDetail::CompilerAdmission(admission) => {
                    response[key] = compiler_admission_value_with(admission, policy, masker)
                }
                WaitDetail::PageWaits(pages) => response[key] = page_waits_value_with(pages, policy, masker),
                WaitDetail::TaskSpace(tasks) => response[key] = task_space_value_with(tasks, policy, masker),
                WaitDetail::Cleanup(cleanup) => response[key] = cleanup_value_with(cleanup, policy, masker),
            }
        }
        self.overview.write_cluster_json(response);
        Ok(())
    }
}

fn mask_query_identity(
    identity: &culprit_model::identity::NativeQueryIdentity,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::identity::NativeQueryIdentity {
    if policy.allows_original() {
        return identity.clone();
    }
    culprit_model::identity::NativeQueryIdentity {
        query_id: if is_exact_measurement(&identity.query_id) {
            identity.query_id.clone()
        } else {
            masker.mask(SensitiveKind::NativeIdentity, &identity.query_id)
        },
        qualifiers: identity
            .qualifiers
            .iter()
            .map(|(k, v)| (k.clone(), masker.mask(SensitiveKind::NativeQualifierValue, v)))
            .collect(),
    }
}

pub fn compilation_value(
    compilation: &crate::reports::mssql::CompilationReport,
    policy: SqlDisclosure,
) -> culprit_model::error::Result<Value> {
    compilation_value_with(compilation, policy, &IdentityMasker::unstamped())
}

pub fn compilation_value_with(
    compilation: &crate::reports::mssql::CompilationReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::error::Result<Value> {
    let mut value = json!({
        "title": compilation.title,
        "summary": compilation.summary,
        "source_state": compilation.source_state,
        "source_reason": compilation.source_reason.as_deref().filter(|_| policy.allows_original()),
        "entries_retained": compilation.entries.len(),
        "entries": compilation.entries.iter().take(COMPILATION_ENTRIES)
            .map(|entry| compilation_entry(entry, policy, masker))
            .collect::<culprit_model::error::Result<Vec<_>>>()?,
        "limitations": compilation.limitations,
        "comparison": compilation.comparison.as_ref().map(|comparison| json!({
            "title":comparison.title,"summary":comparison.summary,
            "observed_from":comparison.observed_from,"observed_until":comparison.observed_until,
            "baseline":comparison.baseline.as_ref().map(|reference|json!({
                "id": reference.id.as_deref().map(|id| {
                    if policy.allows_original() || is_timestamp_scan_id(id) {
                        id.to_owned()
                    } else {
                        masker.mask(SensitiveKind::ScanId, id)
                    }
                }),
                "taken_at": reference.taken_at,
            })),
            "missing_before":comparison.missing_before,"missing_after":comparison.missing_after,
            "issues":comparison.issues,"entries_retained":comparison.entries.len(),
            "entries":comparison.entries.iter().take(COMPILATION_ENTRIES).map(|change| {
                let mut change = change.clone();
                if !policy.allows_original() {
                    change.observation_key = masker.mask(SensitiveKind::ObservationId, &change.observation_key);
                    change.baseline_observation_key =
                        masker.mask(SensitiveKind::ObservationId, &change.baseline_observation_key);
                    change.identity = mask_query_identity(&change.identity, policy, masker);
                }
                change
            }).collect::<Vec<_>>(),
            "limitations":comparison.limitations,
        })),
    });
    if let Some(definitions) = &compilation.definition_read {
        value["definition_read"] = json!(definitions);
    }
    Ok(value)
}

pub fn compiler_admission_value(
    admission: &culprit_mssql_portable::reports::admission::CompilerAdmissionReport,
    policy: SqlDisclosure,
) -> Value {
    compiler_admission_value_with(admission, policy, &IdentityMasker::unstamped())
}

pub fn compiler_admission_value_with(
    admission: &culprit_mssql_portable::reports::admission::CompilerAdmissionReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({
        "title": admission.title, "summary": admission.summary,
        "source_state": admission.source_state,
        "source_reason": admission.source_reason.as_deref().filter(|_| policy.allows_original()),
        "waiters_retained": admission.waiters.len(), "gateways_retained": admission.gateways.len(),
        "waiters": admission.waiters.iter().take(COMPILER_ADMISSION_ENTRIES).map(|entry| json!({
            "observation_key": masker.mask_if(policy, SensitiveKind::ObservationId, &entry.observation_key),
            "title": entry.title, "explanation": entry.explanation,
            "investigation": entry.investigation, "verify": entry.verify,
        })).collect::<Vec<_>>(),
        "gateways": admission.gateways.iter().take(COMPILER_ADMISSION_ENTRIES).map(|entry| json!({
            "observation_key": masker.mask_if(policy, SensitiveKind::ObservationId, &entry.observation_key),
            "title": entry.title, "explanation": entry.explanation,
        })).collect::<Vec<_>>(),
        "limitations": admission.limitations,
    })
}

pub fn page_waits_value(pages: &crate::reports::mssql::PageWaitReport, policy: SqlDisclosure) -> Value {
    page_waits_value_with(pages, policy, &IdentityMasker::unstamped())
}

pub fn page_waits_value_with(
    pages: &crate::reports::mssql::PageWaitReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({
        "title": pages.title,
        "summary": pages.summary,
        "source_state": pages.source_state,
        "source_reason": pages.source_reason.as_deref().filter(|_| policy.allows_original()),
        "recorded_incident": pages.recorded_incident.as_ref().map(|incident| page_waits::recorded_incident(incident, policy, masker)),
        "entries_retained": pages.entries.len(),
        "entries": pages.entries.iter().take(PARTICIPANT_ENTRIES).map(|entry| page_waits::entry(entry, policy, masker)).collect::<Vec<_>>(),
        "limitations": pages.limitations,
    })
}

pub fn task_space_value(
    tasks: &culprit_mssql_portable::reports::task_space::TaskSpaceReport,
    policy: SqlDisclosure,
) -> Value {
    task_space_value_with(tasks, policy, &IdentityMasker::unstamped())
}

pub fn task_space_value_with(
    tasks: &culprit_mssql_portable::reports::task_space::TaskSpaceReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({
        "title": tasks.title,
        "summary": tasks.summary,
        "source_state": tasks.source_state,
        "source_reason": tasks.source_reason.as_deref().filter(|_| policy.allows_original()),
        "entries_retained": tasks.entries.len(),
        "entries": tasks.entries.iter().take(PARTICIPANT_ENTRIES).map(|entry| task_space::entry_in(entry, policy, masker)).collect::<Vec<_>>(),
        "limitations": tasks.limitations,
    })
}

fn mask_cleanup_reference(
    reference: &culprit_model::cleanup_report::CleanupReference,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::cleanup_report::CleanupReference {
    if policy.allows_original() {
        return reference.clone();
    }
    culprit_model::cleanup_report::CleanupReference {
        source: reference.source.clone(),
        observation_key: masker.mask(SensitiveKind::ObservationId, &reference.observation_key),
        identity: reference
            .identity
            .as_ref()
            .map(|id| mask_native_identity(id, SensitiveKind::NativeIdentity, policy, masker)),
    }
}

pub fn cleanup_value(cleanup: &culprit_model::cleanup_report::CleanupReport, policy: SqlDisclosure) -> Value {
    cleanup_value_with(cleanup, policy, &IdentityMasker::unstamped())
}

pub fn cleanup_value_with(
    cleanup: &culprit_model::cleanup_report::CleanupReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let sources: Vec<_> = cleanup.sources.iter().map(|s| mask_source_outcome(s, policy, masker)).collect();
    let entries: Vec<_> = cleanup
        .entries
        .iter()
        .take(CLEANUP_ENTRIES)
        .map(|entry| {
            if policy.allows_original() {
                return entry.clone();
            }
            let mut masked = entry.clone();
            masked.reference = mask_cleanup_reference(&entry.reference, policy, masker);
            masked.title = project_report_text(&entry.title, policy, masker);
            masked.explanation = project_report_text(&entry.explanation, policy, masker);
            masked.investigation = project_report_text(&entry.investigation, policy, masker);
            masked.verify = project_report_text(&entry.verify, policy, masker);
            masked
        })
        .collect();
    json!({
        "title": cleanup.title,
        "summary": cleanup.summary,
        "sources": sources,
        "entries_retained": cleanup.entries.len(),
        "entries": entries,
        "boundaries": cleanup.boundaries.iter().map(|boundary| json!({
            "horizon": boundary.horizon,
            "complete": boundary.complete,
            "oldest_observed_retained": boundary.oldest_observed.len(),
            "oldest_observed": boundary.oldest_observed.iter().take(CLEANUP_BOUNDARY_REFERENCES).map(|r| mask_cleanup_reference(r, policy, masker)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "limitations": cleanup.limitations.iter().map(|line| project_report_text(line, policy, masker)).collect::<Vec<_>>(),
    })
}

pub fn replication_value(
    evidence: &culprit_protocol::reports::replication_report::ReplicationReport,
    policy: SqlDisclosure,
) -> Value {
    replication_value_with(evidence, policy, &IdentityMasker::unstamped())
}

pub fn replication_value_with(
    evidence: &culprit_protocol::reports::replication_report::ReplicationReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let (from, until) = evidence.context.bounds();
    let sources: Vec<_> = evidence.sources.iter().map(|s| mask_source_outcome(s, policy, masker)).collect();
    let entries: Vec<_> = evidence
        .entries
        .iter()
        .take(REPLICATION_ENTRIES)
        .map(|entry| {
            if policy.allows_original() {
                return entry.clone();
            }
            let mut masked = entry.clone();
            masked.reference.observation_key =
                masker.mask(SensitiveKind::ObservationId, &entry.reference.observation_key);
            masked.title = policy.opaque(&entry.title).to_owned();
            masked.explanation = project_report_text(&entry.explanation, policy, masker);
            masked.fields =
                entry.fields.iter().map(|f| member_replication::mask_replication_field(f, policy, masker)).collect();
            masked.groups = entry
                .groups
                .iter()
                .map(|g| culprit_model::replication::ReplicationFieldGroup {
                    title: g.title.clone(),
                    fields: g
                        .fields
                        .iter()
                        .map(|f| member_replication::mask_replication_field(f, policy, masker))
                        .collect(),
                })
                .collect();
            masked.session =
                entry.session.as_ref().map(|s| mask_activity_identity(s, SensitiveKind::SessionId, policy, masker));
            masked.unresolved_session_id =
                entry.unresolved_session_id.as_deref().map(|s| masker.mask(SensitiveKind::SessionId, s));
            masked
        })
        .collect();
    json!({
        "title": evidence.title, "summary": evidence.summary,
        "sources": sources, "read_complete": evidence.read_complete,
        "read_context": {
            "native": evidence.context.native().is_some(),
            "observed_from": from, "observed_until": until,
        },
        "native_rows": evidence.native_rows, "observed_rows": evidence.observed_rows,
        "state_rows": evidence.state_rows, "presented_rows": evidence.presented_rows,
        "entries_available": evidence.entries.len(),
        "entries_presented": evidence.entries.len().min(REPLICATION_ENTRIES),
        "entries_limited": evidence.entries_limited || evidence.entries.len() > REPLICATION_ENTRIES,
        "entries": entries,
        "limitations": evidence.limitations,
    })
}

fn compilation_entry(
    entry: &crate::reports::mssql::CompilationExplanation,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::error::Result<Value> {
    let mut value = json!({
        "observation_key": masker.mask_if(policy, SensitiveKind::ObservationId, &entry.observation_key),
        "identity": mask_query_identity(&entry.identity, policy, masker),
        "title": entry.title,
        "explanation": entry.explanation,
        "metrics": entry.metrics,
        "investigation": entry.investigation,
        "verify": entry.verify,
    });
    if let Some(statement) = &entry.statement {
        value["statement"] = json!({
            "binding": statement.binding,
            "definition_reference": statement.definition.as_ref()
                .map(|receipt| reference(("compilation-definition-v1", receipt)))
                .transpose()?,
            "origin": statement.origin,
            "monitoring_template_id": statement.monitoring_template_id,
            // A saved prefix can end inside a literal. Stats publishes only its typed availability.
            "preview": statement.preview.as_ref().filter(|_| policy.allows_original())
                .map(|preview| crate::presentation::statement::bounded_text(preview, 512)),
            "preview_truncated": statement.preview_truncated,
            "unavailable": statement.unavailable,
            "unavailable_explanation": statement.unavailable_explanation.as_deref().map(|text| policy.opaque(text)),
            "explanation": policy.opaque(&statement.explanation),
        });
    }
    Ok(value)
}

/// A live sample qualified against the route's admitted owner before publication.
pub struct LiveSample<'a> {
    original: &'a WaitSample,
    shared: WaitSample,
    owner: culprit_model::Engine,
}

impl<'a> LiveSample<'a> {
    pub fn new(sample: &'a WaitSample, owner: culprit_model::Engine) -> culprit_model::error::Result<Self> {
        culprit_model::engine_access::EngineAccess::admitted(owner).require_owner(sample.engine.clone())?;
        Ok(Self { original: sample, shared: Self::project(sample, owner), owner })
    }

    pub fn categories(&self) -> Vec<WaitSampleCategory> {
        self.classes(&self.shared.categories)
    }

    /// The sample as it was read, for the person who asked for it on this machine.
    pub fn as_read(&self) -> culprit_model::waits::WaitSample<WaitSampleCategory> {
        self.original.clone().with_categories(|rows| self.classes(&rows))
    }

    fn classes(&self, rows: &[culprit_core::WaitStat]) -> Vec<WaitSampleCategory> {
        culprit_checks::waits::sample_categories(rows, self.owner.spec())
    }

    pub fn shared_sample(&self) -> &WaitSample {
        &self.shared
    }

    /// Reuse one projected sample for both terminal formats and agent publication.
    /// The measured counts and durations are kept at their original precision.
    fn project(original: &WaitSample, owner: culprit_model::Engine) -> WaitSample {
        let policy = SqlDisclosure::redacted(owner);
        let mut sample = original.clone();
        if !culprit_model::redact::is_valid_timestamp(&sample.taken_at) {
            sample.taken_at = policy.opaque(&sample.taken_at).to_owned();
        }
        sample.method = policy.opaque(&sample.method).to_owned();
        for note in &mut sample.notes {
            *note = policy.opaque(note).to_owned();
        }
        for wait in &mut sample.categories {
            culprit_core::redact::redact_wait_stat(wait, owner.spec());
        }
        let lookup = culprit_model::StampLookup::unstamped();
        for signal in &mut sample.signals {
            culprit_core::redact::redact_pressure_signal(signal, owner.spec(), &lookup);
        }
        sample
    }

    pub fn local_json(&self, connection: &str) -> Value {
        json!({ "connection": connection, "sample": self.shared_sample() })
    }

    pub fn compact_json(&self) -> Value {
        self.compact_json_with(SqlDisclosure::redacted(self.owner))
    }

    pub fn compact_json_with(&self, policy: SqlDisclosure) -> Value {
        let s = if policy.for_owner(self.owner).allows_original() { self.original } else { self.shared_sample() };
        json!({
            "taken_at": s.taken_at,
            "seconds": s.seconds.round(),
            "method": s.method,
            "categories": self.classes(&s.categories).into_iter().map(|category| json!({
                "category": category.label,
                "share": category.share.map(format::percent),
                "time": category.wait_ms.map(format::duration),
                "top_wait": category.top_wait,
            })).collect::<Vec<_>>(),
            // An empty sum is -0.0; a count of sessions is never negative.
            "busy_sessions_on_average": s.active_sessions.map(|v| v.max(0.0)),
            "signals": s.signals.iter().map(signal).collect::<Vec<_>>(),
            "notes": s.notes,
        })
    }
}

#[cfg(test)]
mod tests;

pub mod member_replication;

pub mod pool_settings;

pub mod managed_instance_resources;

pub mod change_capture;
