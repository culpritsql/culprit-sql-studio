use culprit_core::Report;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use culprit_mssql_portable::reports::instance::SchedulerEntry;
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, is_exact_measurement, is_timestamp};

const ENTRY_LIMIT: usize = 5;
const NUMA_FIELD_LIMIT: usize = 13;
const NATIVE_TEXT_LIMIT: usize = 512;
const LIMITATION_LIMIT: usize = 8;

pub(super) fn attach(response: &mut Value, report: &Report, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    match crate::presentation::waits::instance_resources(report) {
        Ok(Some(view)) => response["instance_resources"] = value_with(view, policy, masker),
        Ok(None) => {}
        Err(reason) => {
            let reason = if policy.allows_original() { reason } else { policy.opaque(&reason).to_owned() };
            response["instance_resources"] = json!({"available": false, "reason": reason});
        }
    }
}

pub fn value(report: &crate::reports::mssql::InstanceResourceReport, policy: SqlDisclosure) -> Value {
    value_with(report, policy, &IdentityMasker::unstamped())
}

pub fn value_with(
    report: &crate::reports::mssql::InstanceResourceReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    render(report, Some(policy), masker)
}

pub(crate) fn local_operator_value(report: &crate::reports::mssql::InstanceResourceReport) -> Value {
    render(report, None, &IdentityMasker::unstamped())
}

fn disclosed_value(raw: &str, policy: Option<SqlDisclosure>) -> String {
    match policy {
        Some(policy) if !policy.allows_original() && !is_exact_measurement(raw) && !is_timestamp(raw) => {
            bounded(policy.opaque(raw))
        }
        _ => bounded(raw),
    }
}

fn disclosed_id(raw: &str, kind: SensitiveKind, policy: Option<SqlDisclosure>, masker: &IdentityMasker<'_>) -> String {
    match policy {
        Some(policy) if !policy.allows_original() && !is_exact_measurement(raw) => bounded(&masker.mask(kind, raw)),
        _ => bounded(raw),
    }
}

fn disclosed_observation(raw: &str, policy: Option<SqlDisclosure>, masker: &IdentityMasker<'_>) -> String {
    match policy {
        Some(policy) if !policy.allows_original() => bounded(&masker.mask(SensitiveKind::ObservationId, raw)),
        _ => bounded(raw),
    }
}

fn render(
    report: &crate::reports::mssql::InstanceResourceReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({
        "title":report.title,"summary":report.summary,"source_state":report.source_state,
        "read_complete":report.read_complete,"observed_at":report.observed_at,
        "native_populations_complete":report.native_populations_complete,"limitations":report.limitations,
        "schedulers":report.schedulers.as_deref().map(|s| scheduler_value(s, policy, masker)),
        "numa_nodes":report.numa_nodes.as_deref().map(|n| numa_value(n, policy, masker)),
        "process_cpu":report.process_cpu.as_deref().map(|c| cpu_value(c, policy, masker)),
        "process_cpu_originals":report.process_cpu_originals.as_ref().map(|originals| originals.iter().take(ENTRY_LIMIT).map(|c| cpu_value(c, policy, masker)).collect::<Vec<_>>()),
        "process_cpu_originals_available":report.process_cpu_originals.as_ref().map(Vec::len),
        "process_cpu_interval":report.process_cpu_interval.as_deref().map(|interval|json!({
            "available":interval.available,"title":bounded(&interval.title),"summary":bounded(&interval.summary),
            "first_observation":interval.first.as_ref().map(|original| disclosed_observation(&original.capture.observation_id, policy, masker)),
            "second_observation":interval.second.as_ref().map(|original| disclosed_observation(&original.capture.observation_id, policy, masker)),
            "first_read_bounds":interval.first_context.as_ref().map(|context|json!({"from":context.observed_from,"until":context.observed_until})),
            "second_read_bounds":interval.second_context.as_ref().map(|context|json!({"from":context.observed_from,"until":context.observed_until})),
            "fields":interval.fields.iter().take(CPU_FIELD_LIMIT).map(|f| cpu_field(f, policy)).collect::<Vec<_>>(),
            "limitations":interval.limitations.iter().take(LIMITATION_LIMIT).map(|text|bounded(text)).collect::<Vec<_>>()
        })),
        "groups":report.groups.iter().take(ENTRY_LIMIT).map(|group|json!({
            "key":group.key,"title":group.title,
            "fields":group.fields.iter().take(ENTRY_LIMIT).map(|field|json!({
                "key":field.key,"label":field.label,
                "value":field.value.as_deref().map(|v| disclosed_value(v, policy)),
            })).collect::<Vec<_>>(),
            "fields_available":group.fields.len(),"fields_presented":group.fields.len().min(ENTRY_LIMIT),
            "fields_omitted":group.fields.len().saturating_sub(ENTRY_LIMIT),
        })).collect::<Vec<_>>(),
        "groups_available":report.groups.len(),"groups_presented":report.groups.len().min(ENTRY_LIMIT),
        "groups_omitted":report.groups.len().saturating_sub(ENTRY_LIMIT),
    })
}

fn numa_value(
    nodes: &crate::reports::mssql::NumaNodeReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({
        "scope":nodes.scope,"read_complete":nodes.read_complete,"title":nodes.title,"summary":nodes.summary,"limitations":nodes.limitations,
        "original_read_bounds":nodes.context.as_ref().map(|context|{let(from,until)=context.bounds();json!({"from":from,"until":until})}),
        "populations":nodes.populations.iter().take(2).map(|population|json!({"kind":population.kind,"title":population.title,"summary":population.summary,"native_source":population.native_source,"source_state":population.source_state,"native_rows":population.native_rows,"observed_rows":population.observed_rows,"entries_limited":population.entries_limited,
            "entries_available":population.entries.len(),"entries_presented":population.entries.len().min(ENTRY_LIMIT),
            "entries":population.entries.iter().take(ENTRY_LIMIT).map(|entry|json!({"node_id":disclosed_id(&entry.node_id, SensitiveKind::Node, policy, masker),"title":bounded(&entry.title),"fields":entry.fields.iter().take(NUMA_FIELD_LIMIT).map(|field|json!({"native_name":bounded(&field.native_name),"label":bounded(&field.label),"value":field.value.as_deref().map(|v| disclosed_value(v, policy)),"availability":field.availability,"unit":field.unit,"nature":field.nature,"reset":field.reset})).collect::<Vec<_>>()})).collect::<Vec<_>>()
        })).collect::<Vec<_>>()
    })
}

fn scheduler_value(
    report: &crate::reports::mssql::SchedulerReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Value {
    let allow_free_text = policy.is_none_or(SqlDisclosure::allows_original);
    let source_reason = report.source_reason.as_ref().and_then(|reason| match policy {
        Some(policy) => policy.sentence(reason.localized()),
        None => Some(reason.to_string()),
    });
    json!({
        "scope":report.scope, "title":bounded(&report.title), "summary":bounded(&report.summary), "source_state":report.source_state,
        "source_reason":source_reason.as_deref().map(bounded), "native_source":report.native_source,
        "read_complete":report.read_complete, "native_rows":report.native_rows, "observed_rows":report.observed_rows,
        "entries_limited":report.entries_limited, "population":bounded(&report.population),
        "original_read_bounds":report.context.as_ref().map(|context| { let (from,until)=context.bounds(); json!({"from":from,"until":until}) }),
        "limitations":report.limitations.iter().take(LIMITATION_LIMIT).map(|value| bounded(value)).collect::<Vec<_>>(),
        "entries":report.entries.iter().take(ENTRY_LIMIT).map(|entry| json!({
            "observation_key":disclosed_observation(&entry.observation_key, policy, masker),
            "scheduler_id":disclosed_id(&entry.scheduler_id, SensitiveKind::NativeIdentity, policy, masker),
            "title":bounded(&entry.title),
            "fields":entry.fields.iter().take(SchedulerEntry::MAX_FIELDS).map(|field| json!({
                "native_name":bounded(&field.native_name), "label":bounded(&field.label),
                "value":field.value.as_deref().map(|v| disclosed_value(v, policy)),
                "unqualified":field.unqualified.as_ref().map(|raw|json!({"native_value":disclosed_value(&raw.native_value, policy),"required_global_trace_flag":raw.required_global_trace_flag})),
                "availability":field.availability, "unit":field.unit, "nature":field.nature, "reset":field.reset,
                "explanation":field.explanation.as_deref().filter(|_| allow_free_text).map(bounded),
            })).collect::<Vec<_>>(),
            "fields_available":entry.fields.len(), "fields_presented":entry.fields.len().min(SchedulerEntry::MAX_FIELDS),
            "fields_omitted":entry.fields.len().saturating_sub(SchedulerEntry::MAX_FIELDS),
        })).collect::<Vec<_>>(),
        "entries_available":report.entries.len(), "entries_presented":report.entries.len().min(ENTRY_LIMIT),
        "entries_omitted":report.entries.len().saturating_sub(ENTRY_LIMIT),
    })
}
fn bounded(value: &str) -> String {
    value.chars().take(NATIVE_TEXT_LIMIT).collect()
}

#[cfg(test)]
mod tests;

const CPU_FIELD_LIMIT: usize = 8;
fn cpu_field(
    field: &culprit_mssql_portable::reports::instance::InstanceResourceField,
    policy: Option<SqlDisclosure>,
) -> Value {
    json!({"key":bounded(&field.key),"label":bounded(&field.label),"value":field.value.as_deref().map(|v| disclosed_value(v, policy))})
}
fn cpu_value(
    cpu: &crate::reports::mssql::ProcessCpuReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({"title":bounded(&cpu.title),"summary":bounded(&cpu.summary),"source_state":cpu.source_state,"native_source":cpu.native_source,
        "read_complete":cpu.read_complete,"observed_at":cpu.observed_at,
        "original_observation":cpu.capture.as_ref().map(|capture| disclosed_observation(&capture.capture.observation_id, policy, masker)),
        "original_read_bounds":cpu.context.as_ref().map(|context|{let(from,until)=context.bounds();json!({"from":from,"until":until})}),
        "limitations":cpu.limitations.iter().take(LIMITATION_LIMIT).map(|text|bounded(text)).collect::<Vec<_>>(),
        "fields":cpu.fields.iter().take(CPU_FIELD_LIMIT).map(|f| cpu_field(f, policy)).collect::<Vec<_>>(),
        "populations":cpu.populations.iter().take(2).map(|population|json!({"title":bounded(&population.title),"summary":bounded(&population.summary),"native_source":population.native_source,"source_state":population.source_state,"observed_at":population.observed_at,"read_complete":population.read_complete,"native_rows":population.native_rows,"observed_rows":population.observed_rows,
            "limitations":population.limitations.iter().take(LIMITATION_LIMIT).map(|text|bounded(text)).collect::<Vec<_>>(),
            "entries_available":population.entries.len(),"entries_presented":population.entries.len().min(ENTRY_LIMIT),
            "entries":population.entries.iter().take(ENTRY_LIMIT).map(|entry|json!({
                "key":disclosed_id(&entry.key, SensitiveKind::NativeIdentity, policy, masker),
                "title":disclosed_id(&entry.title, SensitiveKind::NativeIdentity, policy, masker),
                "fields":entry.fields.iter().take(CPU_FIELD_LIMIT).map(|f| cpu_field(f, policy)).collect::<Vec<_>>(),
            })).collect::<Vec<_>>()
        })).collect::<Vec<_>>()})
}
