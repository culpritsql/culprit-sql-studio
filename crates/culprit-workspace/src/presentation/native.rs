use crate::reports::mssql::CompilationReport;
use culprit_core::{
    CachedPlanEntry, CachedPlanReport, RetainedFailureReport, StatementWorkReport,
    collected_analysis::{CollectedQueryAnalysis, CollectedQueryAnalysisResult},
};
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    derived_diagnosis::CollectedQueryPopulation,
    format, t,
};
use culprit_mysql_portable::reports::RuntimeDistributionReport;

const OBSERVATION_DETAIL_CHARS: usize = 1024;
#[cfg(test)]
mod compilation_tests;
mod completed_spills;
#[cfg(test)]
mod maintenance_tests;
#[cfg(test)]
mod participants_tests;
mod task_space;
#[cfg(test)]
mod task_space_tests;
pub use completed_spills::completed_spills;
pub use task_space::task_space;
mod page_server_reads;
mod query_wait_fragments;
mod runtime_fragments;
pub use page_server_reads::collected_page_server_reads;
pub fn query_history_fragment(fragment: crate::presentation::query_history::Fragment<'_>) -> String {
    use crate::presentation::query_history::Fragment;
    let clocks = fragment.clocks();
    let mut text = match fragment {
        Fragment::Runtime(report) => runtime_fragments::runtime_fragments(report),
        Fragment::Waits(report) => query_wait_fragments::query_wait_fragments(report),
    };
    if let Some((from, until)) = clocks.window {
        text.push('\n');
        text.push_str(&t!("view.query_wait_fragments.window", from = from, until = until));
    }
    if let Some((from, until)) = clocks.collected_from.zip(clocks.collected_until) {
        text.push('\n');
        text.push_str(&t!("ui.memory_failures.read_between", from = from, until = until));
    }
    text
}

mod incident_history;
pub use incident_history::incident_history;
mod source_overhead;
pub use source_overhead::historical_source_overhead;
pub use source_overhead::{collected_source_overhead, source_overhead};
mod cache_entry_memory;
pub use cache_entry_memory::cache_entry_memory;
mod blocking;
pub use blocking::blocking;
mod configured_log_rates;
mod connection_outcomes;
mod instance_resources;
pub use instance_resources::instance_resources;
mod table_full_text;
mod table_temporal;
pub use table_full_text::table_full_text;
pub use table_temporal::table_temporal;
mod backup_history;
mod columnstore_rowgroups;
mod full_text_populations;
pub use full_text_populations::full_text_populations;
mod table_memory;
pub use backup_history::backup_history;
pub use columnstore_rowgroups::columnstore_rowgroups;
pub use table_memory::table_memory;
mod cdc;
mod change_capture;
mod change_feed;
pub use change_feed::change_feed;
mod database_properties;
mod hyperscale_log_components;
mod memory_clerks;
mod tempdb_metadata_memory;
pub use cdc::cdc;
pub use database_properties::database_properties;
pub use memory_clerks::memory_clerks;
pub use tempdb_metadata_memory::tempdb_metadata_memory;
mod counter_ratios;
mod performance_counters;
pub use configured_log_rates::configured_log_rates;
pub use hyperscale_log_components::hyperscale_log_components;
pub use performance_counters::{performance_counters, populations as performance_counter_populations};
mod wait_counters;
pub use connection_outcomes::connection_outcomes;
pub use counter_ratios::counter_ratios;
pub use wait_counters::wait_counters;
mod maintenance_blocking;
pub use maintenance_blocking::maintenance_blocking;
mod page_waits;
mod page_writers;
mod request_labels;
use crate::presentation::statement;
pub use page_waits::page_waits;
pub use page_writers::page_wait_writers;
mod page_task_holders;
pub use page_task_holders::page_task_holders;

struct Summary<'a, Text> {
    title: &'a str,
    summary: &'a str,
    source: SourceQualification<'a>,
    limitations: &'a [Text],
}

enum SourceQualification<'a> {
    Single { state: Option<SourceState>, reason: Option<&'a str> },
    Multiple(&'a [SourceOutcome]),
}

pub fn queries(analysis: &CollectedQueryAnalysis) -> String {
    let mut text = t!(
        "evidence.cli.query_summary",
        range = &analysis.context.range_id,
        findings = format::count(analysis.analyses.iter().map(|result| result.findings.len()).sum::<usize>() as f64),
        limitations =
            format::count(analysis.analyses.iter().map(|result| result.limitations.len()).sum::<usize>() as f64),
        gaps = format::count(analysis.context.read_gaps.len() as f64)
    );
    text.push('\n');
    text.push_str(&t!("evidence.cli.query_source", source = &analysis.context.source.source));
    for result in &analysis.analyses {
        text.push_str("\n\n");
        text.push_str(&query_result(result));
    }
    text
}

fn query_result(result: &CollectedQueryAnalysisResult) -> String {
    let mut text = match &result.population {
        CollectedQueryPopulation::Unknown => t!("evidence.cli.query_population_unknown"),
        CollectedQueryPopulation::Unpartitioned => t!("evidence.cli.query_population_unpartitioned"),
        CollectedQueryPopulation::Population { identity } => {
            let mut title = t!("evidence.cli.query_population", id = &identity.id);
            if !identity.qualifiers.is_empty() {
                let qualifiers =
                    identity.qualifiers.iter().map(|(name, value)| format!("{name}={value:?}")).collect::<Vec<_>>();
                title.push('\n');
                title.push_str(&t!("evidence.cli.query_population_qualifiers", qualifiers = format::list(&qualifiers)));
            }
            title
        }
    };
    text.push('\n');
    text.push_str(&t!(
        "evidence.cli.query_population_summary",
        findings = format::count(result.findings.len() as f64),
        limitations = format::count(result.limitations.len() as f64)
    ));
    if let Some(totals) = &result.runtime_totals {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.query_native_totals",
            executions = format::digits(totals.executions.clone()),
            queries = format::digits(totals.query_identities.clone())
        ));
    }
    if result.workload.is_none() {
        text.push('\n');
        text.push_str(&t!("evidence.cli.query_population_unavailable"));
    }
    crate::presentation::text::append_brief_titles(
        &mut text,
        result.findings.iter().map(|finding| finding.title.as_str()),
    );
    text
}

pub fn cleanup(report: &culprit_model::cleanup_report::CleanupReport) -> String {
    let entries = report
        .entries
        .iter()
        .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
        .map(|entry| t!("evidence.cli.cleanup_entry", title = &entry.title, explanation = &entry.explanation))
        .collect::<Vec<_>>();
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &report.limitations,
        },
        |text| {
            crate::presentation::text::append_brief_details(
                text,
                entries.iter().map(String::as_str),
                OBSERVATION_DETAIL_CHARS,
            )
        },
    )
}

pub fn replication(report: &culprit_protocol::reports::replication_report::ReplicationReport) -> String {
    let (from, until) = report.context.bounds();
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &report.limitations,
        },
        |text| {
            text.push('\n');
            text.push_str(&t!("evidence.cli.replication_bounds", from = from, until = until));
            text.push('\n');
            text.push_str(&t!(
                "evidence.cli.replication_counts",
                native = format::digits(report.native_rows.to_string()),
                observed = format::digits(report.observed_rows.to_string()),
                states = format::digits(report.state_rows.to_string()),
                presented = format::digits(report.presented_rows.to_string()),
                printed = format::digits(
                    report.entries.len().min(crate::presentation::text::BRIEF_FINDING_LIMIT).to_string()
                )
            ));
            for entry in report.entries.iter().take(crate::presentation::text::BRIEF_FINDING_LIMIT) {
                append_replication_entry(text, entry);
            }
            for limitation in report.limitations.iter().skip(1) {
                text.push('\n');
                text.push_str(limitation);
            }
        },
    )
}

fn append_replication_entry(text: &mut String, entry: &culprit_model::replication::ReplicationEntry) {
    text.push_str("\n• ");
    text.push_str(&t!("evidence.cli.observation_entry", title = &entry.title, explanation = &entry.explanation));
    text.push('\n');
    text.push_str(&t!(
        "evidence.cli.replication_reference",
        source = &entry.reference.source,
        scope = culprit_model::wire_name(&entry.scope),
        key = &entry.reference.observation_key
    ));
    if !entry.conditions.is_empty() {
        text.push('\n');
        text.push_str(&format::list(
            &entry
                .conditions
                .iter()
                .copied()
                .map(culprit_checks::views::replication::condition_label)
                .collect::<Vec<_>>(),
        ));
    }
    for detail in [&entry.investigation, &entry.verify] {
        text.push('\n');
        text.push_str(&crate::presentation::text::brief_detail(detail, OBSERVATION_DETAIL_CHARS));
    }
    append_replication_fields(text, &entry.fields);
    for group in &entry.groups {
        text.push('\n');
        text.push_str(&group.title);
        append_replication_fields(text, &group.fields);
    }
}

fn append_replication_fields(text: &mut String, fields: &[culprit_model::replication::ReplicationField]) {
    for field in fields {
        let value = match field.value.as_deref() {
            None => t!("evidence.cli.replication_unknown"),
            Some("") => t!("evidence.cli.replication_empty"),
            Some(value) => value.into(),
        };
        text.push('\n');
        text.push_str(&t!("evidence.cli.replication_field", label = &field.label, value = value));
    }
}

pub fn tuning(report: &culprit_mssql_portable::reports::tuning::TuningReport) -> String {
    let title = report.title.render();
    let summary = report.summary.render();
    let limitations = report.limitations.iter().map(|message| message.render()).collect::<Vec<_>>();
    let titles = report
        .entries
        .iter()
        .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
        .map(|entry| entry.title.render())
        .collect::<Vec<_>>();
    render(
        Summary {
            title: &title,
            summary: &summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &limitations,
        },
        titles.iter().map(String::as_str),
    )
}

pub fn statement_grants(report: &culprit_mssql_portable::reports::statements::StatementGrantReport) -> String {
    let title = report.title.render();
    let summary = report.summary.render();
    let limitations = report.limitations.iter().map(|message| message.render()).collect::<Vec<_>>();
    let entries = report
        .entries
        .iter()
        .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
        .map(|entry| {
            t!(
                "evidence.cli.statement_grant_entry",
                title = entry.title.render(),
                explanation = entry.explanation.render()
            )
        })
        .collect::<Vec<_>>();
    render_summary(
        Summary {
            title: &title,
            summary: &summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &limitations,
        },
        |text| {
            crate::presentation::text::append_brief_details(
                text,
                entries.iter().map(String::as_str),
                OBSERVATION_DETAIL_CHARS,
            )
        },
    )
}

pub fn compilation(report: &CompilationReport) -> String {
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
            details.extend(native_metrics(&entry.metrics));
            if let Some(statement) = &entry.statement {
                details.push(statement.explanation.clone());
                if let Some(sql) = &statement.preview {
                    details.push(t!("evidence.cli.compilation.statement", sql = sql));
                }
                if statement.unavailable.is_some() {
                    details.push(t!("evidence.cli.compilation.statement_unavailable"));
                }
            }
            details.extend([entry.investigation.to_string(), entry.verify.to_string()]);
            (entry.title.as_str(), details)
        }),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    if let Some(definitions) = &report.definition_read {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.compilation.definition_counts",
            selected = format::digits(definitions.selected_rows.to_string()),
            observed = format::digits(definitions.observed_rows.to_string())
        ));
    }
    if let Some(comparison) = &report.comparison {
        text.push('\n');
        let summary = match (&comparison.observed_from, &comparison.observed_until) {
            (Some(from), Some(until)) => format!(
                "{}\n{}",
                comparison.summary,
                t!("view.compilation.comparison.bounds", from = from, until = until)
            ),
            _ => comparison.summary.clone(),
        };
        let entries = comparison.entries.iter().map(|entry| {
            (
                entry.identity.query_id.as_str(),
                vec![entry.explanation.clone(), entry.investigation.clone(), entry.verify.clone()],
            )
        });
        text.push_str(&native_work_summary(
            Summary {
                title: &comparison.title,
                summary: &summary,
                source: SourceQualification::Single { state: report.source_state, reason: None },
                limitations: &comparison.limitations,
            },
            entries,
        ));
        for limitation in comparison.limitations.iter().skip(1) {
            text.push('\n');
            text.push_str(limitation);
        }
    }
    text
}

pub fn collected_compilation(
    analysis: &culprit_core::collected_resource_analysis::CollectedCompilationAnalysis,
) -> String {
    let mut text = compilation(&analysis.report);
    if let Some(snapshot) = analysis.context.source.observation.snapshot() {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.compilation.counter_bounds",
            from = &snapshot.observed_from,
            until = &snapshot.observed_until
        ));
    }
    if let Some(definitions) = &analysis.definition_context {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.compilation.definition_bounds",
            from = &definitions.collected_from,
            until = &definitions.collected_until
        ));
    }
    text
}

fn append_remaining_limitations(text: &mut String, limitations: &[impl AsRef<str>]) {
    // Native report qualifications are finite and apply to every row. A finding-count limit must not hide a gap.
    for limitation in limitations.iter().skip(1) {
        crate::presentation::text::append_brief_details(
            text,
            std::iter::once(limitation.as_ref()),
            OBSERVATION_DETAIL_CHARS,
        );
    }
}

pub fn compiler_admission(report: &culprit_mssql_portable::reports::admission::CompilerAdmissionReport) -> String {
    render_explanations(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report
            .waiters
            .iter()
            .map(|entry| (entry.title.as_str(), entry.explanation.as_str()))
            .chain(report.gateways.iter().map(|entry| (entry.title.as_str(), entry.explanation.as_str()))),
    )
}

pub fn maintenance(report: &culprit_protocol::maintenance::MaintenanceReport) -> String {
    native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source_state),
                reason: report.source_reason.as_deref(),
            },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            (entry.title.as_str(), vec![entry.explanation.clone(), entry.investigation.clone(), entry.verify.clone()])
        }),
    )
}

pub fn archived_jobs(analysis: &culprit_core::collected_resource_analysis::CollectedJobsAnalysis) -> String {
    archived_jobs_section(&analysis.section, &analysis.report)
}

fn archived_jobs_section(
    section: &culprit_model::JobsSection<culprit_model::JobEntryRow>,
    report: &culprit_core::JobsReport,
) -> String {
    use culprit_model::presentation::section::Section;

    let mut text = Section::Jobs(section).text();
    text.push('\n');
    text.push_str(&t!(
        "view.mssql_agent_jobs.cli.bounds",
        from = &report.context.observed_from,
        until = &report.context.observed_until
    ));
    text.push('\n');
    text.push_str(&t!(
        "view.mssql_agent_jobs.cli.counts",
        native = format::digits(report.native_rows.to_string()),
        observed = format::digits(report.observed_rows.to_string()),
        presented = format::digits(section.rows.len().to_string())
    ));
    text
}

pub fn maintenance_progress(report: &culprit_core::MaintenanceProgressReport) -> String {
    native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source_state),
                reason: report.source_reason.as_deref(),
            },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.phase.clone()];
            details.extend(native_metrics(&entry.metrics));
            (entry.title.as_str(), details)
        }),
    )
}

pub fn current_request_work(
    report: &culprit_protocol::reports::current_request_work_report::CurrentRequestWorkReport,
) -> String {
    native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source_state),
                reason: report.source_reason.as_deref(),
            },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
            details.extend(native_metrics(&entry.metrics));
            (entry.title.as_str(), details)
        }),
    )
}

fn native_metrics(metrics: &[culprit_model::Metric]) -> impl Iterator<Item = String> + '_ {
    metrics.iter().filter_map(|metric| {
        metric.text.as_ref().map(|value| {
            format!(
                "{}: {}",
                metric.label,
                culprit_model::format::escaped_preview(value, OBSERVATION_DETAIL_CHARS).text
            )
        })
    })
}

fn native_work_summary<'a>(
    summary: Summary<'a, impl AsRef<str>>,
    entries: impl Iterator<Item = (&'a str, Vec<String>)>,
) -> String {
    render_summary(summary, |text| append_native_work_entries(text, entries))
}

fn append_native_work_entries<'a>(text: &mut String, entries: impl Iterator<Item = (&'a str, Vec<String>)>) {
    // Bound observations and each field independently; an earlier timing field must not hide later memory,
    // statement-binding or verification evidence in the same structured observation.
    let details = entries.map(|(title, fields)| {
        let fields = fields
            .iter()
            .map(|field| crate::presentation::text::brief_detail(field, OBSERVATION_DETAIL_CHARS))
            .collect::<Vec<_>>();
        t!(
            "evidence.cli.observation_entry",
            title = crate::presentation::text::brief_detail(title, OBSERVATION_DETAIL_CHARS),
            explanation = fields.join("\n")
        )
    });
    crate::presentation::text::append_brief_items(text, details)
}

pub fn cached_plans(report: &CachedPlanReport) -> String {
    let titles = report
        .entries
        .iter()
        .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
        .map(|entry| {
            t!(
                "evidence.cli.cached_plan_entry",
                definition = entry.definition_key.as_str(),
                observations = cached_plan_observations(entry)
            )
        })
        .collect::<Vec<_>>();
    render(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &report.limitations,
        },
        titles.iter().map(String::as_str),
    )
}

fn cached_plan_observations(entry: &CachedPlanEntry) -> String {
    let Some(plan) = &entry.plan else {
        return entry
            .limitations
            .first()
            .map(|limitation| limitation.explanation.to_string())
            .unwrap_or_else(|| t!("evidence.cli.cached_plan_unavailable"));
    };
    let titles = plan
        .insights
        .as_ref()
        .map(|insights| insights.items.iter().map(|item| item.title.clone()).collect::<Vec<_>>())
        .unwrap_or_default();
    if titles.is_empty() { t!("evidence.cli.cached_plan_unremarkable") } else { format::list(&titles) }
}

/// Render the report's qualifications and the events placed on the artifact's own timeline.
pub fn log_lines(analysis: &crate::NativeLogAnalysis) -> impl Iterator<Item = String> + '_ {
    let report = &analysis.report;
    let mut text = retained(report);
    append_remaining_limitations(&mut text, &report.limitations);
    let events = analysis.native_events.iter().flat_map(|events| &events.timeline);
    std::iter::once(text).chain(events.map(|event| format!("{}: {}", event.when(), event.title.text())))
}

pub fn retained(report: &RetainedFailureReport) -> String {
    let mut text = render(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| entry.title.as_str()),
    );
    text.push('\n');
    text.push_str(&report.incident_input_explanation);
    text
}

pub fn participants(report: &MemoryParticipantsReport) -> String {
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            (
                entry.title.as_str(),
                vec![entry.explanation.to_string(), entry.investigation.to_string(), entry.verify.to_string()],
            )
        }),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

pub fn statement_work(report: &StatementWorkReport) -> String {
    let titles = report
        .entries
        .iter()
        .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
        .map(|entry| {
            let mut details = if entry.work.is_empty() {
                t!("evidence.cli.statement_work_unmeasured")
            } else {
                format::list(&entry.work.iter().map(|work| work.title.clone()).collect::<Vec<_>>())
            };
            for metric in &entry.outcome_metrics {
                if let Some(value) = &metric.text {
                    details.push_str(&format!("\n{}: {value}", metric.label));
                }
            }
            details.push('\n');
            details.push_str(&t!(
                "evidence.cli.statement_work_context",
                source = &entry.source,
                scope = culprit_model::wire_name(&entry.scope),
                reset = serde_json::to_string(&entry.reset).expect("native reset markers serialize")
            ));
            if !entry.identity.qualifiers.is_empty() {
                let qualifiers = entry
                    .identity
                    .qualifiers
                    .iter()
                    .map(|(name, value)| format!("{name}={value:?}"))
                    .collect::<Vec<_>>();
                details.push('\n');
                details
                    .push_str(&t!("evidence.cli.query_population_qualifiers", qualifiers = format::list(&qualifiers)));
            }
            t!(
                "evidence.cli.statement_work_entry",
                query = entry.identity.query_id.as_str(),
                observed = entry.observed_at.as_str(),
                work = details
            )
        })
        .collect::<Vec<_>>();
    let mut text = render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        |text| {
            crate::presentation::text::append_brief_details(
                text,
                titles.iter().map(String::as_str),
                OBSERVATION_DETAIL_CHARS,
            )
        },
    );
    if let Some(context) = &report.context {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.statement_work_bounds",
            from = &context.observed_from,
            until = &context.observed_until
        ));
    }
    text
}

fn render<'a>(report: Summary<'_, impl AsRef<str>>, titles: impl Iterator<Item = &'a str>) -> String {
    render_summary(report, |text| crate::presentation::text::append_brief_titles(text, titles))
}

fn render_explanations<'a>(
    report: Summary<'_, impl AsRef<str>>,
    entries: impl Iterator<Item = (&'a str, &'a str)>,
) -> String {
    let entries = entries
        .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
        .map(|(title, explanation)| t!("evidence.cli.observation_entry", title = title, explanation = explanation))
        .collect::<Vec<_>>();
    render_summary(report, |text| {
        crate::presentation::text::append_brief_details(
            text,
            entries.iter().map(String::as_str),
            OBSERVATION_DETAIL_CHARS,
        );
    })
}

fn render_summary(report: Summary<'_, impl AsRef<str>>, append_entries: impl FnOnce(&mut String)) -> String {
    let mut text = format!("{}\n{}", report.title, report.summary);
    match report.source {
        SourceQualification::Single { state, reason } => append_single_source(&mut text, state, reason),
        SourceQualification::Multiple(sources) => append_native_sources(&mut text, sources),
    }
    append_entries(&mut text);
    // Pure views put their general observation qualification first; words never drive a decision here.
    if let Some(limitation) = report.limitations.first() {
        text.push('\n');
        text.push_str(limitation.as_ref());
    }
    text
}

pub fn runtime_distributions(report: &RuntimeDistributionReport) -> String {
    render(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| entry.title.as_str()),
    )
}

fn append_single_source(text: &mut String, state: Option<SourceState>, reason: Option<&str>) {
    let qualification = match state {
        Some(SourceState::Collected | SourceState::Empty) => None,
        Some(SourceState::Partial) => Some(t!("evidence.cli.source_partial")),
        Some(SourceState::Unavailable | SourceState::NotApplicable) => Some(t!("evidence.cli.source_unavailable")),
        None => Some(t!("evidence.cli.source_unknown")),
    };
    for line in qualification.iter().map(String::as_str).chain(reason) {
        text.push('\n');
        text.push_str(line);
    }
}

fn append_native_sources(text: &mut String, sources: &[SourceOutcome]) {
    if sources.is_empty() {
        append_single_source(text, None, None);
    }
    for source in sources {
        let message = match source.state {
            SourceState::Collected => culprit_model::key!("evidence.cli.native_source.collected"),
            SourceState::Empty => culprit_model::key!("evidence.cli.native_source.empty"),
            SourceState::Partial => culprit_model::key!("evidence.cli.native_source.partial"),
            SourceState::Unavailable => culprit_model::key!("evidence.cli.native_source.unavailable"),
            SourceState::NotApplicable => culprit_model::key!("evidence.cli.native_source.not_applicable"),
        };
        text.push('\n');
        text.push_str(&culprit_model::i18n::t(message, &[("source", source.source.as_str().into())]));
        if let Some(reason) = &source.reason {
            text.push('\n');
            text.push_str(reason.text());
        }
    }
}

#[cfg(test)]
mod tests {
    use culprit_mssql_portable::reports::task_space::TaskSpaceReport;

    use crate::reports::mssql::CompilationReport;

    use culprit_model::{
        coverage::{SourceOutcome, SourceState},
        derived_diagnosis::CollectedQueryPopulation,
        format, t,
    };
    use culprit_mysql_portable::reports::RuntimeDistributionReport;

    use super::*;
    use crate::reports::mssql::PageWaitReport;
    use culprit_model::i18n::ReportText;

    #[test]
    fn compilation_changes_show_exact_native_bounds_and_all_coverage_qualifications_without_implied_cost() {
        use culprit_model::identity::NativeQueryIdentity;
        use culprit_mssql_portable::reports::compilation::{
            CompilationChange, CompilationComparisonIssue, CompilationComparisonReport,
        };
        let identity = NativeQueryIdentity {
            query_id: "42".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "1999".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2026-11-13T06:00:00Z".into()),
            ]
            .into(),
        };
        let key = culprit_mssql::query_store::compilation::MssqlQueryCompilation::identity_key(&identity).unwrap();
        let report = CompilationReport {
            definition_read: None,
            source_state: Some(SourceState::Collected),
            source_reason: None,
            title: culprit_model::i18n::ReportText::display_only("Retained compilations"),
            summary: "Native lifetime entries.".into(),
            limitations: vec![],
            entries: vec![],
            comparison: Some(CompilationComparisonReport {
                baseline: None,
                observed_from: Some("2026-11-13T09:59:00.000000001Z".into()),
                observed_until: Some("2026-11-13T10:00:01.000000002Z".into()),
                missing_before: 0,
                missing_after: 1,
                issues: vec![CompilationComparisonIssue::PartialRead, CompilationComparisonIssue::UnmatchedEntries],
                title: t!("view.compilation.comparison.title"),
                summary: t!("view.compilation.comparison.summary", n = 1, count = "1"),
                limitations: vec![
                    t!("view.compilation.comparison.limit.interval"),
                    t!("view.compilation.comparison.limit.cost"),
                    t!("view.compilation.comparison.issue.partial"),
                    t!("view.compilation.comparison.issue.entries"),
                ],
                entries: vec![CompilationChange {
                    observation_key: key.clone(),
                    baseline_observation_key: key,
                    identity,
                    compilations: "18446744073709551615".into(),
                    last_compile_at: "2026-11-13T10:00:00Z".into(),
                    explanation: t!("view.compilation.comparison.entry.changed", count = "18446744073709551615"),
                    investigation: t!("view.compilation.comparison.investigate.cadence"),
                    verify: t!("view.compilation.comparison.verify"),
                }],
            }),
        };
        let text = compilation(&report);
        assert!(text.contains("18446744073709551615"));
        assert!(text.contains("2026-11-13T09:59:00.000000001Z"));
        assert!(text.contains("2026-11-13T10:00:01.000000002Z"));
        for limitation in &report.comparison.as_ref().unwrap().limitations {
            assert!(text.contains(limitation), "{limitation}");
        }
        let change = &report.comparison.as_ref().unwrap().entries[0];
        assert!(text.contains(&change.investigation), "the native entry's bounded next step remains visible");
        assert!(text.contains(&change.verify), "the independent query-behavior check remains visible");
        assert!(!text.contains("duration_delta") && !text.contains("memory_total"));
    }

    fn replication_report() -> culprit_protocol::reports::replication_report::ReplicationReport {
        use culprit_model::replication::{
            ReplicationEntry, ReplicationField, ReplicationFieldGroup, ReplicationReference,
        };
        use culprit_protocol::{NativeReadContext, ObservationReadContext, SourcePartition};
        culprit_protocol::reports::replication_report::ReplicationReport {
            context: ObservationReadContext::Native {
                context: Box::new(NativeReadContext {
                    target: culprit_model::identity::DatabaseIdentity::server(
                        culprit_portable_roster::engine_ids::MYSQL,
                        "app",
                        "private-cli-replication-member.invalid",
                        3306,
                        None,
                    )
                    .into(),
                    partition: SourcePartition::Target,
                    observed_from: "2026-11-16T10:00:00Z".into(),
                    observed_until: "2026-11-16T10:00:01Z".into(),
                    database_writable: None,
                }),
            },
            sources: vec![SourceOutcome {
                source: culprit_model::SourceId::parse("replication-channels").expect("a valid source identifier"),
                state: SourceState::Partial,
                reason: Some(culprit_model::LocalizedText::raw("Native visibility is incomplete.")),
            }],
            read_complete: false,
            native_rows: 7,
            observed_rows: 5,
            state_rows: 1,
            presented_rows: 5,
            entries_limited: false,
            title: culprit_model::i18n::ReportText::display_only("Native replication"),
            summary: "Five original points.".into(),
            limitations: vec![
                "A recorded error is not an application owner.".into(),
                "The archive read is incomplete.".into(),
            ],
            entries: (0..5)
                .map(|i| ReplicationEntry {
                    reference: ReplicationReference {
                        source: "replication-channels".into(),
                        observation_key: format!("point-{i}"),
                    },
                    scope: culprit_model::MeasurementScope::Server,
                    conditions: vec![culprit_model::replication::ReplicationCondition::ReceiverStopped],
                    title: format!("Channel-{i}"),
                    explanation: culprit_model::message!("view.replication.mysql.explanation").into(),
                    fields: vec![ReplicationField {
                        key: "received-source-log-position".into(),
                        label: "Received position".into(),
                        value: Some(format::digits("9007199254740993".into())),
                    }],
                    groups: vec![ReplicationFieldGroup {
                        title: "Recorded coordinates".into(),
                        fields: vec![
                            ReplicationField {
                                key: "source_log_file".into(),
                                label: "Source file".into(),
                                value: Some("bin.000007".into()),
                            },
                            ReplicationField {
                                key: "io_error_at_without_offset".into(),
                                label: "Native error time".into(),
                                value: Some("261115 01:02:03".into()),
                            },
                            ReplicationField {
                                key: "configured-delay".into(),
                                label: "Configured delay".into(),
                                value: Some("0".into()),
                            },
                            ReplicationField {
                                key: "source_uuid".into(),
                                label: "Source identifier".into(),
                                value: None,
                            },
                            ReplicationField {
                                key: "channel".into(),
                                label: "Native channel name".into(),
                                value: Some("".into()),
                            },
                        ],
                    }],
                    session: None,
                    unresolved_session_id: None,
                    investigation: String::new(),
                    verify: String::new(),
                })
                .collect(),
        }
    }

    #[test]
    fn replication_text_keeps_exact_fields_refs_read_gaps_and_an_explicit_printed_entry_bound() {
        culprit_model::i18n::scope("en", || {
            let report = replication_report();
            let text = replication(&report);
            assert!(text.contains(&format::digits("9007199254740993".into())));
            assert!(text.contains("bin.000007") && text.contains("261115 01:02:03"));
            assert!(text.contains("Recorded coordinates") && text.contains("2026-11-16T10:00:00Z"));
            assert!(text.contains(&t!("evidence.cli.replication_field", label = "Configured delay", value = "0")));
            assert!(
                text.contains(&t!("evidence.cli.replication_unknown"))
                    && text.contains(&t!("evidence.cli.replication_empty"))
            );
            assert!(text.contains(&t!(
                "evidence.cli.replication_counts",
                native = "7",
                observed = "5",
                states = "1",
                presented = "5",
                printed = "3"
            )));
            assert!(text.contains("point-0") && text.contains("point-2"));
            assert!(!text.contains("point-3") && !text.contains("Channel-3"));
            assert!(
                text.contains("Native visibility is incomplete.") && text.contains("The archive read is incomplete.")
            );
            assert!(!text.contains("private-cli-replication-member") && !text.contains("9007199254740992"));
        });
    }

    #[test]
    fn replication_empty_partial_and_unavailable_text_keep_independent_source_qualification() {
        for (state, key) in [
            (SourceState::Empty, "evidence.cli.native_source.empty"),
            (SourceState::Partial, "evidence.cli.native_source.partial"),
            (SourceState::Unavailable, "evidence.cli.native_source.unavailable"),
        ] {
            let mut report = replication_report();
            report.sources[0].state = state;
            report.entries.clear();
            report.presented_rows = 0;
            let text = replication(&report);
            assert!(text.contains(&culprit_model::i18n::t(key, &[("source", "replication-channels".into())])));
            assert!(text.contains("Native visibility is incomplete."));
            assert!(!text.contains("point-0"));
        }
    }

    #[test]
    fn query_sections_keep_exact_native_context_and_distinguish_unknown_from_unpartitioned_history() {
        use culprit_model::analysis_provenance::{AnalysisOrigin, AnalysisProvenance, PipelineProvenance};

        let mut result = CollectedQueryAnalysisResult {
            runtime_totals: None,
            population: CollectedQueryPopulation::Population {
                identity: culprit_model::identity::NativeIdentity::new("17")
                    .qualified("native-context", "readonly, original generation"),
            },
            query_inputs: vec![],
            workload: None,
            findings: vec![],
            assessments: vec![],
            locked: vec![],
            limitations: vec![culprit_model::derived_diagnosis::CollectedAnalysisLimitation {
                record_id: None,
                reason: culprit_model::derived_diagnosis::CollectedAnalysisLimit::RuntimeDenominatorUnavailable,
            }],
            provenance: AnalysisProvenance {
                analyzer: culprit_model::ComponentVersion::unknown("query-section-fixture"),
                pipeline: PipelineProvenance { prepare: vec![], checks: vec![], refine: vec![] },
                extensions: vec![],
                origin: AnalysisOrigin::ArchivedTelemetry,
                collection: None,
                previous_analyzer: None,
                baselines: vec![],
            },
        };
        let text = query_result(&result);
        assert!(text.starts_with(&t!("evidence.cli.query_population", id = "17")));
        assert!(text.contains("native-context=\"readonly, original generation\""));
        assert!(text.contains(&t!("evidence.cli.query_population_unavailable")));
        assert!(text.contains(&t!("evidence.cli.query_population_summary", findings = "0", limitations = "1")));
        assert!(!text.contains(&t!("evidence.cli.query_population_unknown")));
        assert!(!text.contains(&t!("evidence.cli.query_population_unpartitioned")));

        result.population = CollectedQueryPopulation::Unknown;
        let unknown = query_result(&result);
        assert!(unknown.starts_with(&t!("evidence.cli.query_population_unknown")));
        assert!(
            !unknown.contains("native-context")
                && !unknown.contains(&t!("evidence.cli.query_population_unpartitioned"))
        );
        result.population = CollectedQueryPopulation::Unpartitioned;
        assert!(query_result(&result).starts_with(&t!("evidence.cli.query_population_unpartitioned")));
    }

    #[test]
    fn cleanup_text_keeps_native_mechanisms_and_source_failures_with_a_bounded_entry_list() {
        let mut report = culprit_model::cleanup_report::CleanupReport {
            title: culprit_model::i18n::ReportText::display_only("Cleanup evidence"),
            summary: "Eight native observations.".into(),
            sources: vec![SourceOutcome {
                source: culprit_model::SourceId::parse("cleanup-source").expect("a valid source identifier"),
                state: SourceState::Partial,
                reason: Some(culprit_model::LocalizedText::raw("Original native visibility was incomplete.")),
            }],
            boundaries: vec![],
            limitations: vec![ReportText::display_only("This observation has no qualified rate window.")],
            entries: (0..8)
                .map(|id| culprit_model::cleanup_report::CleanupExplanation {
                    reference: culprit_model::cleanup_report::CleanupReference {
                        source: "cleanup-source".into(),
                        observation_key: format!("row-{id}"),
                        identity: None,
                    },
                    mechanisms: vec![culprit_model::cleanup_report::CleanupMechanism::LongSnapshotScan],
                    title: ReportText::display_only(format!("Native cleanup record {id}")),
                    explanation: ReportText::display_only("Recorded snapshot-scan pages: 9007199254740993."),
                    metrics: vec![],
                    investigation: ReportText::display_only(String::new()),
                    verify: ReportText::display_only(String::new()),
                })
                .collect(),
        };
        let text = cleanup(&report);
        assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
        assert!(text.contains("Recorded snapshot-scan pages: 9007199254740993."));
        assert!(!text.contains("9007199254740992"));
        assert!(text.contains("Original native visibility was incomplete."));
        assert!(text.contains("This observation has no qualified rate window."));
        assert!(!text.contains("Native cleanup record 7"));
        // A title-sized cutoff would hide the mechanism behind the leading native qualification.
        report.entries[0].explanation =
            ReportText::display_only(format!("{} Recorded pages: 9007199254740993.", "qualification ".repeat(20)));
        let detailed = cleanup(&report);
        assert!(detailed.contains("Recorded pages: 9007199254740993."));
        report.entries[0].explanation = ReportText::display_only("é".repeat(OBSERVATION_DETAIL_CHARS * 2));
        let bounded = cleanup(&report);
        let first = bounded.lines().find(|line| line.starts_with('•')).unwrap();
        assert!(first.ends_with('…'));
        assert!(first.chars().count() <= OBSERVATION_DETAIL_CHARS + 3);
    }

    #[test]
    fn cached_plan_output_bounds_entries_and_keeps_unavailable_plan_and_source_reasons() {
        let mut report = culprit_checks::plan_presentation::cached::report(
            vec![SourceOutcome {
                source: culprit_model::SourceId::parse("native-definitions").expect("a valid source identifier"),
                state: SourceState::Partial,
                reason: Some(culprit_model::LocalizedText::raw("Original native visibility was incomplete.")),
            }],
            (0..8)
                .map(|id| CachedPlanEntry {
                    source: "native-definitions".into(),
                    definition_key: format!("definition-{id}"),
                    definition_version: "version".into(),
                    identity: None,
                    plan: None,
                    limitations: vec![culprit_protocol::reports::cached_plans::CachedPlanLimitation {
                        reason: culprit_protocol::reports::cached_plans::CachedPlanLimit::UnusablePlan,
                        explanation: culprit_model::message!("engine.cached_plans.limit.unusable").into(),
                    }],
                })
                .collect(),
        );
        let text = cached_plans(&report);
        assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
        assert!(text.contains("Original native visibility was incomplete."));
        let reason = t!("engine.cached_plans.limit.unusable");
        for entry in report.entries.iter().take(crate::presentation::text::BRIEF_FINDING_LIMIT) {
            let expected = t!(
                "evidence.cli.cached_plan_entry",
                definition = entry.definition_key.as_str(),
                observations = reason.as_str()
            );
            assert!(text.contains(&expected), "missing cached plan explanation: {expected}");
        }
        let population = t!("engine.cached_plans.limitation.population");
        assert_eq!(text.lines().last(), Some(population.as_str()));
        assert!(!text.contains("definition-7"));

        report.limitations = vec![ReportText::display_only("Retained evidence has its own lifetime.")];
        let text = cached_plans(&report);
        assert!(text.contains("Retained evidence has its own lifetime."));
    }

    #[test]
    fn distribution_output_keeps_independent_source_coverage_and_bounds_details() {
        let mut report = RuntimeDistributionReport {
            sources: vec![
                SourceOutcome {
                    source: culprit_model::SourceId::parse("native-summary").expect("a valid source identifier"),
                    state: SourceState::Collected,
                    reason: None,
                },
                SourceOutcome {
                    source: culprit_model::SourceId::parse("native-histogram").expect("a valid source identifier"),
                    state: SourceState::Unavailable,
                    reason: Some(culprit_model::LocalizedText::raw("Histogram visibility was not established.")),
                },
            ],
            title: "Recorded distributions".into(),
            summary: "The summary and histogram have separate populations.".into(),
            limitations: vec!["These points establish neither a complete history nor a cause.".into()],
            entries: (0..8)
                .map(|index| culprit_mysql_portable::reports::RuntimeDistributionExplanation {
                    observation_key: format!("private-record-{index}"),
                    identity: culprit_model::identity::NativeIdentity::new("private-native-identity"),
                    observed_at: "2026-11-14T00:00:00Z".into(),
                    reset: culprit_model::time::ResetMarker::Unknown,
                    title: "x".repeat(1000),
                    explanation: "private detailed evidence".into(),
                    metrics: vec![],
                    investigation: "private investigation details".into(),
                    verify: "private verification details".into(),
                })
                .collect(),
        };
        let text = runtime_distributions(&report);
        assert!(text.contains(&culprit_model::i18n::t(
            "evidence.cli.native_source.collected",
            &[("source", "native-summary".into())]
        )));
        assert!(text.contains(&culprit_model::i18n::t(
            "evidence.cli.native_source.unavailable",
            &[("source", "native-histogram".into())]
        )));
        assert!(text.contains(report.sources[1].reason_text().unwrap()));
        assert!(text.contains(&report.limitations[0]));
        assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
        assert!(!text.contains("private-"));
        assert!(!text.contains("private detailed"));

        report.sources.clear();
        assert!(runtime_distributions(&report).contains(&t!("evidence.cli.source_unknown")));
    }

    #[test]
    fn concise_retained_output_preserves_native_source_qualification_and_reason() {
        let incident_input = culprit_core::telemetry::DiagnosticInputQualification::Ineligible {
            reason: culprit_protocol::DiagnosticInputIneligibility::SharedOwnershipUnavailable,
        };
        let mut report = RetainedFailureReport {
            incident_input,
            incident_input_explanation: incident_input.explanation(),
            source_state: None,
            source_reason: Some(culprit_model::i18n::ReportText::display_only("native source reason")),
            title: culprit_model::i18n::ReportText::display_only("retained diagnostics"),
            summary: "observations are not incident counts".into(),
            limitations: vec![ReportText::display_only("native retained-buffer limitation")],
            entries: vec![],
        };
        for (state, key) in [
            (None, "evidence.cli.source_unknown"),
            (Some(SourceState::Partial), "evidence.cli.source_partial"),
            (Some(SourceState::Unavailable), "evidence.cli.source_unavailable"),
            (Some(SourceState::NotApplicable), "evidence.cli.source_unavailable"),
        ] {
            report.source_state = state;
            let text = retained(&report);
            assert!(text.contains(&culprit_model::i18n::t(key, &[])));
            assert!(text.contains("native source reason"));
            assert!(text.contains("native retained-buffer limitation"));
            assert!(text.contains(&report.incident_input_explanation));
        }
    }

    #[test]
    fn participant_summaries_keep_partial_source_qualification_and_bound_native_entry_titles() {
        let report = MemoryParticipantsReport {
            source_state: Some(SourceState::Partial),
            source_reason: Some(culprit_model::i18n::ReportText::display_only("native ownership remains unresolved")),
            title: culprit_model::i18n::ReportText::display_only("observed request-memory participants"),
            summary: "one waiter and one reservation".into(),
            limitations: vec![ReportText::display_only("only the recorded observation is covered")],
            admission_resources: vec![],
            entries: (0..8)
                .map(|index| culprit_model::reports::memory_participants::MemoryParticipantExplanation {
                    observation_key: format!("native-{index}"),
                    observation_identity: culprit_model::identity::NativeIdentity::new(format!("native-{index}")),
                    mechanism: None,
                    qualified_request: None,
                    title: ReportText::display_only("界".repeat(OBSERVATION_DETAIL_CHARS + 1)),
                    explanation: ReportText::display_only("canonical native memory explanation"),
                    investigation: ReportText::display_only("resource-first investigation"),
                    verify: ReportText::display_only("equivalent work"),
                    grant_admission: None,
                })
                .collect(),
        };
        let text = participants(&report);
        assert!(text.contains(&t!("evidence.cli.source_partial")));
        assert!(text.contains(report.source_reason.as_deref().unwrap()));
        assert!(text.contains(report.limitations[0].as_str()));
        assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
        assert_eq!(
            text.chars().filter(|character| *character == '界').count(),
            crate::presentation::text::BRIEF_FINDING_LIMIT * OBSERVATION_DETAIL_CHARS
        );
        assert!(!text.contains("native-"));
        assert!(text.contains("canonical native memory explanation"));
        assert!(text.contains("resource-first investigation"));
        assert!(text.contains("equivalent work"));
    }

    #[test]
    fn task_space_summaries_preserve_source_limits_and_bound_details_without_native_payload_copies() {
        let report = TaskSpaceReport {
            source_state: Some(SourceState::Partial),
            source_reason: Some(culprit_model::i18n::ReportText::display_only("request context was incomplete")),
            title: ReportText::display_only("native task space"),
            summary: ReportText::display_only("allocation counters are not current footprint"),
            limitations: vec![ReportText::display_only(
                "task incarnations and allocating statements remain unresolved",
            )],
            entries: (0..8)
                .map(|index| culprit_mssql_portable::reports::task_space::TaskSpaceExplanation {
                    activity: culprit_mssql_portable::reports::task_space::TaskAllocationActivity::Unknown,
                    current_request: None,
                    observation_key: format!("private-proof-{index}"),
                    task: culprit_mssql_portable::reports::task_space::TaskSpaceIdentity {
                        session_id: "42".into(),
                        request_id: "0".into(),
                        execution_context_id: index.to_string(),
                    },
                    title: ReportText::display_only("x".repeat(1000)),
                    explanation: ReportText::display_only("Recorded allocation activity. ".repeat(1000)),
                    investigation: ReportText::display_only("bounded native investigation"),
                    verify: ReportText::display_only("equivalent useful work"),
                })
                .collect(),
        };
        let text = task_space(&report);
        assert!(text.contains(&t!("evidence.cli.source_partial")));
        assert!(text.contains(report.source_reason.as_deref().unwrap()));
        assert!(text.contains(report.limitations[0].as_str()));
        assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with('•'))
                .flat_map(str::chars)
                .filter(|character| *character == 'x')
                .count(),
            crate::presentation::text::BRIEF_FINDING_LIMIT * 1000
        );
        assert!(
            text.lines()
                .filter(|line| line.starts_with('•'))
                .all(|line| { line.strip_prefix("• ").unwrap().chars().count() <= 2 * OBSERVATION_DETAIL_CHARS + 4 })
        );
        assert!(text.contains("Recorded allocation"));
        assert!(!text.contains("private-proof"));
    }

    #[test]
    fn page_wait_summary_names_observed_session_and_resource_without_repeating_native_payloads() {
        let report = PageWaitReport {
            source_state: Some(SourceState::Partial),
            source_reason: Some(culprit_model::i18n::ReportText::display_only("page metadata visibility was partial")),
            title: culprit_model::i18n::ReportText::display_only("observed page waits"),
            summary: "one original waiter".into(),
            recorded_incident: None,
            limitations: vec![ReportText::display_only("an observed waiter is not a transient latch owner")],
            entries: vec![crate::reports::mssql::PageWaitExplanation {
                recorded_request: None,
                task: None,
                observation_key: "native-key".into(),
                request_key: culprit_model::ActivityKey {
                    session: culprit_model::NativeActivityIdentity {
                        id: "61".into(),
                        generation: "native-generation".into(),
                    },
                    request: Some(culprit_model::NativeActivityIdentity {
                        id: "0".into(),
                        generation: "request-generation".into(),
                    }),
                    transaction: None,
                },
                resource: culprit_model::wait_resources::ObservedWaitResource {
                    kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
                    native: culprit_model::identity::NativeIdentity::new("5:1:42"),
                },
                title: "memory-page wait".into(),
                blocking: crate::reports::mssql::PageWaitBlockingParticipation::unavailable(),
                explanation: ReportText::display_only("private detailed explanation"),
                investigation: ReportText::display_only("resource investigation"),
                verify: ReportText::display_only("equivalent load"),
            }],
        };
        let text = page_waits(&report);
        assert!(text.contains("61") && text.contains("5:1:42"));
        assert!(text.contains(&t!("evidence.cli.source_partial")));
        assert!(text.contains(report.limitations[0].as_str()));
        assert!(!text.contains("native-generation") && !text.contains("private detailed explanation"));
    }

    #[test]
    fn statement_work_summary_retains_point_identity_and_source_qualification_without_repeating_native_rows() {
        let mut report = StatementWorkReport {
            source: "native-counters".into(),
            context: None,
            source_state: Some(SourceState::Partial),
            source_reason: Some(culprit_model::i18n::ReportText::display_only("native source is incomplete")),
            title: culprit_model::i18n::ReportText::display_only("native statement work"),
            summary: "counter points, not a measured interval".into(),
            limitations: vec!["native reset remains unknown".into()],
            entries: (0..8)
                .map(|index| culprit_core::StatementWorkEntry {
                    source: "native-counters".into(),
                    outcomes: Default::default(),
                    outcome_metrics: vec![],
                    observation_key: "proof-reference".into(),
                    identity: culprit_model::identity::NativeQueryIdentity {
                        query_id: format!("query-{index}"),
                        qualifiers: Default::default(),
                    },
                    scope: culprit_model::MeasurementScope::Database,
                    observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456789Z").unwrap(),
                    reset: culprit_model::time::ResetMarker::Unknown,
                    work: vec![],
                })
                .collect(),
        };
        report.context = Some(Box::new(culprit_protocol::NativeReadContext {
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MYSQL,
                "app",
                "fixture.invalid",
                3306,
                None,
            )
            .into(),
            partition: culprit_protocol::SourcePartition::Target,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        }));
        report.entries[0].identity.qualifiers.insert("schema".into(), "app".into());
        report.entries[1].identity.query_id = report.entries[0].identity.query_id.clone();
        report.entries[1].identity.qualifiers.insert("schema".into(), "another_schema".into());
        report.entries[0].outcomes = culprit_core::StatementOutcomeCounts {
            errors: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
            warnings: Some(culprit_model::Counter::new(0)),
            ..Default::default()
        };
        report.entries[0].outcome_metrics = vec![
            culprit_model::Metric::said_text("view.statement_work.outcome.errors", "9007199254740993"),
            culprit_model::Metric::said_text("view.statement_work.outcome.warnings", "0"),
        ];
        let text = statement_work(&report);
        assert!(text.contains("query-0") && text.contains("2020-01-01T12:00:00.123456789Z"));
        assert!(text.contains(&t!("evidence.cli.statement_work_unmeasured")));
        assert!(text.contains(&t!("evidence.cli.source_partial")));
        assert!(text.contains("native reset remains unknown"));
        assert!(text.contains("native-counters") && text.contains("another_schema"));
        assert!(text.contains("9007199254740993") && !text.contains("9,007,199,254,740,993"));
        assert!(text.contains(&format!("{}: 0", t!("view.statement_work.outcome.warnings"))));
        assert!(text.contains("2020-01-01T12:00:00Z") && text.contains("2020-01-01T12:00:01Z"));
        assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
        assert!(!text.contains("proof-reference") && !text.contains("query-7"));
        let long_context = "x".repeat(OBSERVATION_DETAIL_CHARS * 2);
        report.entries[0].identity.qualifiers.insert("long-native-context".into(), long_context.clone());
        let bounded = statement_work(&report);
        assert!(bounded.contains('…') && !bounded.contains(&long_context));
        assert!(bounded.contains("9007199254740993"), "exact outcomes precede bounded context details");
    }
}

mod storage;
pub use storage::storage;

mod session_census;
pub use session_census::session_census;

#[cfg(test)]
mod jobs_tests;

mod member_replication;
pub use member_replication::member_replication;

#[cfg(test)]
mod hyperscale_replication_tests {
    use super::*;
    use crate::capture_fixtures::replication::ReplicationCase;
    use crate::capture_fixtures::replication::replication_evidence;
    use culprit_core::telemetry::*;
    #[test]
    fn canonical_replication_text_keeps_hyperscale_roles_nullable_parents_and_bounded_next_steps() {
        let (source, records) = replication_evidence(ReplicationCase::MssqlHyperscale);
        let read = ReplicationSnapshot::from_source(
            &source,
            records
                .into_iter()
                .map(|row| {
                    let TelemetryRecord::Replication(row) = row else { panic!() };
                    row
                })
                .collect(),
        )
        .unwrap();
        let report = culprit_core::analysis::replication::explain(&read, true).unwrap();
        let text = replication(&report);
        assert!(text.contains(&report.summary));
        assert!(text.contains(&culprit_model::t!("view.replication.mssql.hyperscale.limit")));
        for entry in &report.entries {
            assert!(text.contains(&entry.investigation));
            assert!(text.contains(&entry.verify));
        }
        assert!(text.contains("orders-logical-server"));
        assert!(text.contains("HA SECONDARY"));
        assert!(text.contains("GEO FORWARDER"));
        assert!(text.contains("NAMED"));
    }
}

mod pool_settings;
pub use pool_settings::pool_settings;

mod managed_instance_resources;
pub use managed_instance_resources::managed_instance_resources;

mod index_configuration;
pub use index_configuration::index_configuration;

mod indexed_views;
pub use indexed_views::indexed_views;

mod provider_acquisition;
pub use provider_acquisition::{provider_acquisition, provider_acquisition_brief};

mod incidents;
pub use incidents::incidents;
#[cfg(test)]
mod mssql_current_request_work_tests {
    use culprit_model::t;

    use super::*;
    use culprit_core::telemetry::*;
    #[test]
    fn canonical_mssql_current_work_text_keeps_request_scope_exact_counts_and_unavailable_cache_context() {
        let (source, records) = crate::capture_fixtures::current_request_work::mssql::mssql_current_work_evidence(
            crate::capture_fixtures::current_request_work::mssql::MssqlWorkCase::CacheChanged,
        );
        let (profile, snapshot, result) = source.observation.current_request_work_result().unwrap();
        let observations = records
            .into_iter()
            .map(|record| {
                let TelemetryRecord::Operational(row) = record else { panic!() };
                row
            })
            .collect();
        let report = culprit_core::analysis::current_request_work::explain(
            &CurrentRequestWorkSnapshot {
                profile,
                source: source.source.clone(),
                context: result.read_context(&source, snapshot),
                coverage: snapshot.sources[0].clone(),
                result: result.clone(),
                observations,
            },
            true,
        )
        .unwrap();
        let text = current_request_work(&report);
        assert!(text.contains(&culprit_model::format::digits("9007199254740993".into())));
        assert!(text.contains(&t!("view.current_request_work.mssql.observed")));
        assert!(!text.contains("private-current-request-secret"));
    }
}

mod window;
pub use window::{artifacts, window, window_artifact_choices};

mod prepared;
pub(crate) use prepared::{PreparedSection, prepared_sections};
pub use prepared::{scan_markdown, scan_text};

#[cfg(test)]
fn assert_markdown_scan_section(text: String, fence: &str, populate: impl FnOnce(&mut culprit_core::Report)) {
    let mut scan: culprit_core::Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    scan.sections = Default::default();
    populate(&mut scan);
    assert_eq!(scan_markdown(&scan.sections), format!("{fence}text\n{text}\n{fence}\n"));
}

#[cfg(test)]
fn assert_no_json_keys(value: &serde_json::Value, forbidden: &[&str]) {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                assert!(!forbidden.contains(&key.as_str()), "private receipt field {key}");
                assert_no_json_keys(value, forbidden);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_json_keys(item, forbidden);
            }
        }
        _ => {}
    }
}
