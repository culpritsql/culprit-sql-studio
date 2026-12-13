use super::{OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, native_work_summary, render_summary, statement};
use crate::reports::mssql::{InstanceResourceReport, SchedulerReport};
use culprit_model::{format, t};
use culprit_mssql_portable::reports::instance::SchedulerFieldAvailability;

const NUMA_FIELD_LIMIT: usize = 13;
const MAX_SCHEDULER_FIELDS: usize = culprit_core::telemetry::MSSQL_SCHEDULER_FIELDS.len() - 1;
const MAX_SCHEDULER_LIMITATIONS: usize = 8;

pub fn instance_resources(report: &InstanceResourceReport) -> String {
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: Some(report.source_state), reason: None },
            limitations: &report.limitations,
        },
        |text| {
            if let Some(at) = &report.observed_at {
                text.push('\n');
                text.push_str(&t!("view.instance_resources.observed_at", at = at));
            }
            if let Some(context) = &report.context {
                let (from, until) = context.bounds();
                text.push('\n');
                text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            for group in &report.groups {
                text.push('\n');
                text.push_str(&group.title);
                for field in &group.fields {
                    let value = field
                        .value
                        .as_ref()
                        .map_or_else(|| t!("view.database_properties.unknown"), |value| format::digits(value.clone()));
                    text.push('\n');
                    text.push_str(&t!("view.counter_ratios.cli.metric", label = &field.label, value = value));
                }
            }
            if let Some(nodes) = &report.numa_nodes {
                if let Some(context) = &nodes.context {
                    let (from, until) = context.bounds();
                    text.push('\n');
                    text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
                }
                for population in &nodes.populations {
                    text.push('\n');
                    text.push_str(&native_work_summary(
                        Summary {
                            title: &population.title,
                            summary: &population.summary,
                            source: SourceQualification::Single { state: Some(population.source_state), reason: None },
                            limitations: &nodes.limitations,
                        },
                        population.entries.iter().map(|entry| {
                            let fields = entry
                                .fields
                                .iter()
                                .take(NUMA_FIELD_LIMIT)
                                .map(|field| {
                                    t!(
                                        "view.counter_ratios.cli.metric",
                                        label = &field.label,
                                        value = match field.availability {
                                            culprit_mssql_portable::reports::instance::NumaNodeFieldAvailability::Observed => field
                                                .value
                                                .as_deref()
                                                .map(statement::preview)
                                                .unwrap_or_else(|| t!("view.database_properties.unknown")),
                                            culprit_mssql_portable::reports::instance::NumaNodeFieldAvailability::NativeNull =>
                                                t!("view.schedulers.value.null"),
                                            culprit_mssql_portable::reports::instance::NumaNodeFieldAvailability::ColumnUnavailable =>
                                                t!("view.schedulers.value.unavailable"),
                                        }
                                    )
                                })
                                .collect();
                            (entry.title.as_str(), fields)
                        }),
                    ));
                }
            }
            if let Some(schedulers) = &report.schedulers {
                text.push('\n');
                text.push_str(&scheduler_text(schedulers));
            }
            if let Some(cpu) = &report.process_cpu {
                text.push('\n');
                text.push_str(&cpu_text(cpu));
            }
            if let Some(originals) = &report.process_cpu_originals {
                for original in originals.iter().take(crate::presentation::text::BRIEF_FINDING_LIMIT) {
                    text.push('\n');
                    text.push_str(&cpu_text(original));
                }
            }
            if let Some(interval) = &report.process_cpu_interval {
                text.push('\n');
                text.push_str(&render_summary(
                    Summary {
                        title: &interval.title,
                        summary: &interval.summary,
                        source: SourceQualification::Single {
                            state: Some(if interval.available {
                                culprit_model::coverage::SourceState::Collected
                            } else {
                                culprit_model::coverage::SourceState::Unavailable
                            }),
                            reason: None,
                        },
                        limitations: &interval.limitations,
                    },
                    |text| {
                        append_cpu_qualifications(text, &interval.limitations);
                        for context in [&interval.first_context, &interval.second_context].into_iter().flatten() {
                            text.push('\n');
                            text.push_str(&t!(
                                "view.wait_counters.bounds",
                                from = &context.observed_from,
                                until = &context.observed_until
                            ));
                        }
                        for field in interval.fields.iter().take(CPU_FIELD_LIMIT) {
                            text.push('\n');
                            text.push_str(&cpu_field(field));
                        }
                    },
                ));
            }
        },
    )
}

#[cfg(test)]
mod tests;

fn scheduler_text(report: &SchedulerReport) -> String {
    let mut text = native_work_summary(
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
            let fields = entry
                .fields
                .iter()
                .take(MAX_SCHEDULER_FIELDS)
                .map(|field| {
                    let value = match field.availability {
                        SchedulerFieldAvailability::Observed => field
                            .value
                            .as_deref()
                            .map(statement::preview)
                            .unwrap_or_else(|| t!("view.database_properties.unknown")),
                        SchedulerFieldAvailability::NativeNull => t!("view.schedulers.value.null"),
                        SchedulerFieldAvailability::ColumnUnavailable => t!("view.schedulers.value.unavailable"),
                        SchedulerFieldAvailability::InstrumentationUnqualified => field
                            .unqualified
                            .as_ref()
                            .map(|raw| {
                                t!("view.schedulers.value.unqualified", value = statement::preview(&raw.native_value))
                            })
                            .unwrap_or_else(|| t!("view.schedulers.value.unavailable")),
                    };
                    let mut line =
                        t!("view.counter_ratios.cli.metric", label = statement::preview(&field.label), value = value);
                    if let Some(explanation) = &field.explanation {
                        line.push(' ');
                        line.push_str(
                            &culprit_model::format::escaped_preview(explanation, OBSERVATION_DETAIL_CHARS).text,
                        );
                    }
                    line
                })
                .collect();
            (entry.title.as_str(), fields)
        }),
    );
    text.push('\n');
    text.push_str(&report.population);
    if let Some(context) = &report.context {
        let (from, until) = context.bounds();
        text.push('\n');
        text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
    }
    text.push('\n');
    text.push_str(&t!(
        "view.schedulers.entries_displayed",
        shown = format::digits(report.entries.len().min(crate::presentation::text::BRIEF_FINDING_LIMIT).to_string()),
        available = format::digits(report.entries.len().to_string())
    ));
    for limitation in report.limitations.iter().skip(1).take(MAX_SCHEDULER_LIMITATIONS - 1) {
        text.push('\n');
        text.push_str(&culprit_model::format::escaped_preview(limitation, OBSERVATION_DETAIL_CHARS).text);
    }
    text
}

const CPU_FIELD_LIMIT: usize = 8;
const CPU_LIMITATION_LIMIT: usize = 3;

fn append_cpu_qualifications(text: &mut String, limitations: &[String]) {
    for limitation in limitations.iter().skip(1).take(CPU_LIMITATION_LIMIT - 1) {
        text.push('\n');
        text.push_str(&culprit_model::format::escaped_preview(limitation, OBSERVATION_DETAIL_CHARS).text);
    }
}

fn cpu_field(field: &culprit_mssql_portable::reports::instance::InstanceResourceField) -> String {
    t!(
        "view.counter_ratios.cli.metric",
        label = statement::preview(&field.label),
        value =
            field.value.as_deref().map(statement::preview).unwrap_or_else(|| t!("view.database_properties.unknown"))
    )
}
fn cpu_text(cpu: &crate::reports::mssql::ProcessCpuReport) -> String {
    render_summary(
        Summary {
            title: &cpu.title,
            summary: &cpu.summary,
            source: SourceQualification::Single { state: Some(cpu.source_state), reason: None },
            limitations: &cpu.limitations,
        },
        |text| {
            append_cpu_qualifications(text, &cpu.limitations);
            if let Some(original) = &cpu.capture {
                text.push('\n');
                text.push_str(&t!(
                    "view.counter_ratios.cli.metric",
                    label = t!("ui.source_acquisitions.scope"),
                    value = statement::preview(&original.capture.observation_id)
                ));
            }
            if let Some(at) = &cpu.observed_at {
                text.push('\n');
                text.push_str(&t!("view.instance_resources.observed_at", at = statement::preview(at)));
            }
            if let Some(context) = &cpu.context {
                let (from, until) = context.bounds();
                text.push('\n');
                text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            for field in cpu.fields.iter().take(CPU_FIELD_LIMIT) {
                text.push('\n');
                text.push_str(&cpu_field(field));
            }
            for population in cpu.populations.iter().take(2) {
                text.push('\n');
                text.push_str(&native_work_summary(
                    Summary {
                        title: &population.title,
                        summary: &population.summary,
                        source: SourceQualification::Single { state: Some(population.source_state), reason: None },
                        limitations: &population.limitations,
                    },
                    population.entries.iter().map(|entry| {
                        (entry.title.as_str(), entry.fields.iter().take(CPU_FIELD_LIMIT).map(cpu_field).collect())
                    }),
                ));
                append_cpu_qualifications(text, &population.limitations);
            }
        },
    )
}
