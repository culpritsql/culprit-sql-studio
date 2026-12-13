//! Compact informational values do not disclose private native labels or make per-database pressure claims.
use crate::reports::mssql::PerformanceCounterReport;
use culprit_core::Report;
use serde_json::{Value, json};
const ENTRY_LIMIT: usize = 5;

pub(super) fn attach(response: &mut Value, report: &Report) {
    match crate::presentation::waits::performance_counters(report) {
        Ok(Some(views)) => response["performance_counters"] = Value::Array(views.iter().map(value).collect()),
        Ok(None) => {}
        Err(reason) => response["performance_counters_unavailable"] = json!(reason),
    }
}

pub fn value(counters: &PerformanceCounterReport) -> Value {
    json!({
        "population":counters.population,
        "title":counters.title,"summary":counters.summary,"source_state":counters.source_state,
        "native_database_id":counters.native_database_id,"database":counters.database,
        "read_bounds":counters.context.as_ref().map(|context| {
            let (from, until) = context.bounds();
            json!({"observed_from":from,"observed_until":until})
        }),
        "read_complete":counters.read_complete,"native_observations":counters.native_observations,"observed_observations":counters.observed_observations,
        "native_counter_rows":counters.native_counter_rows,"observed_counter_rows":counters.observed_counter_rows,
        "presented_counter_rows":counters.presented_counter_rows,"returned_counter_rows":counters.entries.len().min(ENTRY_LIMIT),"omitted_counter_rows":counters.entries.len().saturating_sub(ENTRY_LIMIT),"entries_limited":counters.entries_limited || counters.entries.len()>ENTRY_LIMIT,
        "ratios":counters.ratios.as_deref().map(super::counter_ratios::value),
        "fields_withheld":counters.fields_withheld,"missing_fields":counters.missing_fields,
        "entries":counters.entries.iter().take(ENTRY_LIMIT).map(|entry|json!({
            "reference":culprit_model::plan::digest(format!("{}:{}",entry.observation_key,entry.counter_key).as_bytes()),
            "field":entry.field,"family":entry.family,"scope":entry.scope,"availability":entry.availability,
            "resource_governor":entry.resource_governor,
            "observed_at":entry.observed_at,"nature":entry.nature,"unit":entry.unit,"reset":entry.reset,
            "metric":entry.metric,"explanation":entry.explanation,
        })).collect::<Vec<_>>(),"limitations":counters.limitations,
    })
}

#[cfg(test)]
mod tests;
