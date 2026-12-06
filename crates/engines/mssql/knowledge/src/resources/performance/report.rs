//! Exact native counter inputs remain informational and independently scoped, without inferred rates or owners.
use std::collections::BTreeSet;

use culprit_model::{
    Error, LocalizedText, MeasurementScope, Metric, ResetMarker, Result, SourceOutcome, SourceState,
    StateSourceCoverage,
    coverage::consistent_source,
    format, i18n, locate_error,
    measurement::CounterUnit,
    native_counters::{CounterNature, CounterRatioIssue, CounterRatioKind, MeasurementValue, NativeCounterSet},
    t,
};
use culprit_protocol::CollectionBudget;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    MssqlResourceGovernorCounterContext, MssqlResourceGovernorCounterSet, PERFORMANCE_COUNTER_WITHHELD_PROPERTY,
    PerformanceCounterFamily, PerformanceCounterInstances, PerformanceCounterProfile, PerformanceCounterSpec,
    resource_governor_candidate, resource_governor_counter_set, resource_governor_requested_rows,
};

pub const MAX_PERFORMANCE_COUNTER_ENTRIES: usize = 256;

/// Native populations remain distinct even when an original identity has been withheld.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PerformanceCounterPopulation {
    SharedServer,
    /// The native bodies keep Server scope; an authenticated pool anchor owns this current population.
    SharedPool,
    SelectedDatabase,
}

impl PerformanceCounterPopulation {
    pub fn scope(self) -> MeasurementScope {
        match self {
            Self::SharedServer | Self::SharedPool => MeasurementScope::Server,
            Self::SelectedDatabase => MeasurementScope::Database,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PerformanceCounterAvailability {
    Observed,
    UnknownNativeType,
    RejectedNativeValue,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PerformanceCounterEntry {
    /// Native Resource Governor context only. These are not Azure elastic-pool or database/query identities.
    pub resource_governor: Option<MssqlResourceGovernorCounterContext>,
    pub observation_key: String,
    pub counter_key: String,
    pub field: String,
    pub family: PerformanceCounterFamily,
    pub family_label: String,
    pub availability: PerformanceCounterAvailability,
    pub native_object: String,
    pub native_name: String,
    pub native_instance: Option<String>,
    pub native_type: Option<String>,
    pub observed_at: Option<String>,
    pub scope: MeasurementScope,
    pub nature: CounterNature,
    pub unit: CounterUnit,
    pub reset: ResetMarker,
    /// Exact signed native text is preserved even when it cannot authorize a measurement.
    pub raw_value: String,
    pub metric: Metric,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterRatioEntry {
    pub observation_key: String,
    pub kind: CounterRatioKind,
    pub scope: MeasurementScope,
    pub observed_at: Option<String>,
    /// Absent when neither expected native input was observed; the source expectation is not a native object.
    pub native_object: Option<String>,
    pub native_instance: Option<String>,
    pub issues: Vec<CounterRatioIssue>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterRatioReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub read_complete: bool,
    pub declared_ratios: u32,
    pub presented_ratios: u32,
    pub entries_limited: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CounterRatioEntry>,
}

/// Pure presentation produced by SQL Server's counter interpreter before attaching portable ratio summaries.
#[derive(Clone, Debug)]
pub struct PerformanceCounterPresentation {
    pub population: PerformanceCounterPopulation,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub read_complete: Option<bool>,
    pub observed_observations: u32,
    pub native_counter_rows: Option<u32>,
    pub observed_counter_rows: u32,
    pub presented_counter_rows: u32,
    pub entries_limited: bool,
    pub fields_withheld: bool,
    pub missing_fields: Vec<Metric>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<PerformanceCounterEntry>,
}

pub fn captured_source_outcome(coverage: &StateSourceCoverage, read_complete: bool) -> Result<SourceOutcome> {
    let missing =
        !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    Ok(SourceOutcome {
        source: coverage.source_id()?,
        state: if missing { SourceState::Partial } else { coverage.state },
        reason: (if missing {
            Some(t!("view.performance_counters.limit.read"))
        } else {
            coverage
                .stopped
                .map(|stop| stop.error().message)
                .or_else(|| coverage.error_code.map(|_| t!("view.performance_counters.summary.unavailable")))
        })
        .map(LocalizedText::raw),
    })
}

pub fn unavailable_presentation(
    population: PerformanceCounterPopulation,
    reason: &i18n::Message,
) -> PerformanceCounterPresentation {
    PerformanceCounterPresentation {
        population,
        source_state: Some(SourceState::Unavailable),
        source_reason: Some(reason.render()),
        read_complete: None,
        observed_observations: 0,
        native_counter_rows: None,
        observed_counter_rows: 0,
        presented_counter_rows: 0,
        entries_limited: false,
        fields_withheld: false,
        missing_fields: Vec::new(),
        title: t!("view.performance_counters.title"),
        summary: reason.render(),
        limitations: match population {
            PerformanceCounterPopulation::SelectedDatabase => vec![
                t!("view.performance_counters.limit.database"),
                t!("view.performance_counters.limit.historical"),
                t!("view.performance_counters.limit.original"),
            ],
            PerformanceCounterPopulation::SharedServer | PerformanceCounterPopulation::SharedPool => {
                vec![t!("view.performance_counters.limit.scope"), t!("view.performance_counters.limit.original")]
            }
        },
        entries: Vec::new(),
    }
}

pub fn render_samples(
    profile: &PerformanceCounterProfile,
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
    population: PerformanceCounterPopulation,
) -> Result<PerformanceCounterPresentation> {
    let source_name = crate::read_sources::resources::PERFORMANCE_COUNTERS.id;
    if samples.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize
        || source.is_some_and(|source| source.source != source_name)
        || !consistent_source(source, samples.iter().map(|_| source_name))
    {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    let mut withheld = false;
    let mut native_rows = Some(0_u32);
    for sample in samples {
        if !sample.is_valid() || sample.scope != population.scope() || !keys.insert(sample.key()?) {
            return Err(locate_error!(invalid()));
        }
        if sample.properties.get(PERFORMANCE_COUNTER_WITHHELD_PROPERTY).is_some_and(|value| value == "true") {
            withheld = true;
            native_rows = None;
        } else {
            profile.validate(sample)?;
            native_rows =
                native_rows.zip(profile.native_rows(sample)?).and_then(|(total, rows)| total.checked_add(rows));
        }
    }
    // Missing bodies do not establish how many DMV rows the missing aggregate originally contained.
    if read_complete == Some(false)
        || samples.is_empty() && source.is_none_or(|source| source.state != SourceState::Empty)
    {
        native_rows = None;
    }
    let observed = samples.iter().map(|sample| sample.counters.len() + sample.ratio_gaps.len()).sum::<usize>();
    let mut entries = Vec::new();
    for sample in samples
        .iter()
        .copied()
        .filter(|sample| resource_governor_counter_set(sample))
        .chain(samples.iter().copied().filter(|sample| !resource_governor_counter_set(sample)))
    {
        if sample.properties.get(PERFORMANCE_COUNTER_WITHHELD_PROPERTY).is_some_and(|value| value == "true") {
            continue;
        }
        append_entries(profile, sample, &mut entries)?;
    }
    let limited = entries.len() < observed && !withheld;
    let partial = read_complete == Some(false) || source.is_some_and(|source| source.state == SourceState::Partial);
    let unavailable =
        source.is_some_and(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable));
    let mut limitations = vec![
        if population == PerformanceCounterPopulation::SelectedDatabase {
            t!("view.performance_counters.limit.database")
        } else {
            t!("view.performance_counters.limit.scope")
        },
        t!("view.performance_counters.limit.lifetime"),
        t!("view.performance_counters.limit.cause"),
    ];
    if matches!(population, PerformanceCounterPopulation::SharedServer | PerformanceCounterPopulation::SharedPool) {
        limitations.push(t!("view.performance_counters.limit.overlap"));
    }
    if read_complete.is_none() {
        limitations.push(t!("view.performance_counters.limit.original"));
        limitations.push(t!("view.performance_counters.limit.owner"));
    }
    if source.is_none() {
        limitations.push(t!("view.performance_counters.limit.coverage"));
    }
    if partial {
        limitations.push(t!("view.performance_counters.limit.read"));
    }
    if limited {
        limitations.push(t!("view.performance_counters.limit.presentation"));
    }
    if withheld {
        limitations.push(t!("view.performance_counters.limit.withheld"));
    }
    if samples.iter().any(|sample| !profile.declares_selection(sample)) {
        limitations.push(t!("view.performance_counters.limit.selection"));
    }
    if samples.iter().any(|sample| resource_governor_candidate(sample)) {
        limitations.push(t!("view.performance_counters.limit.resource_governor"));
        limitations.push(t!("view.performance_counters.limit.governor_clock"));
        if samples.iter().any(|sample| resource_governor_requested_rows(sample).is_ok_and(|rows| rows == Some(0))) {
            limitations.push(t!("view.performance_counters.limit.governor_unavailable"));
        }
    }
    if samples.iter().any(|sample| !withheld && profile.observed_at(sample).ok().flatten().is_none()) {
        limitations.push(t!("view.performance_counters.limit.clock"));
    }
    let missing_fields = if withheld { Vec::new() } else { missing_fields(profile, samples, population) };
    Ok(PerformanceCounterPresentation {
        population,
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        read_complete,
        observed_observations: samples.len() as u32,
        native_counter_rows: native_rows,
        observed_counter_rows: observed as u32,
        presented_counter_rows: entries.len() as u32,
        entries_limited: limited,
        fields_withheld: withheld,
        missing_fields,
        title: t!("view.performance_counters.title"),
        summary: if unavailable {
            t!("view.performance_counters.summary.unavailable")
        } else if withheld {
            t!("view.performance_counters.limit.withheld")
        } else if partial {
            t!("view.performance_counters.summary.partial")
        } else if entries.is_empty() {
            t!("view.performance_counters.summary.empty")
        } else {
            t!(
                "view.performance_counters.summary.observed",
                observed = format::digits(observed.to_string()),
                presented = format::digits(entries.len().to_string())
            )
        },
        limitations,
        entries,
    })
}

fn append_entries(
    profile: &PerformanceCounterProfile,
    sample: &NativeCounterSet,
    entries: &mut Vec<PerformanceCounterEntry>,
) -> Result<()> {
    let observation_key = sample.key()?;
    let at = profile.observed_at(sample)?.map(str::to_owned);
    for row in &sample.counters {
        if entries.len() >= MAX_PERFORMANCE_COUNTER_ENTRIES {
            break;
        }
        let field = profile
            .field_in_sample(sample, &row.native_object, &row.native_name, row.native_instance.as_deref())
            .ok_or_else(|| locate_error!(invalid()))?;
        let raw = match &row.value {
            MeasurementValue::Integer(value) => value,
            _ => return Err(locate_error!(invalid())),
        };
        entries.push(PerformanceCounterEntry {
            resource_governor: if resource_governor_counter_set(sample) {
                Some(MssqlResourceGovernorCounterSet::from_sample(sample)?.context())
            } else {
                None
            },
            observation_key: observation_key.clone(),
            counter_key: row.key.clone(),
            field: field.id.into(),
            family: field.family,
            family_label: family_label(field.family),
            availability: if row.nature == CounterNature::Unknown {
                PerformanceCounterAvailability::UnknownNativeType
            } else {
                PerformanceCounterAvailability::Observed
            },
            native_object: row.native_object.clone(),
            native_name: row.native_name.clone(),
            native_instance: row.native_instance.clone(),
            native_type: row.native_type.clone(),
            observed_at: at.clone(),
            scope: row.scope,
            nature: row.nature,
            unit: row.unit,
            reset: row.reset.clone(),
            raw_value: raw.clone(),
            metric: Metric::said_text(field.label_key, value(raw, row.unit)),
            explanation: if row.nature == CounterNature::Unknown {
                t!("view.performance_counters.limit.native_type")
            } else {
                explanation(field)
            },
        });
    }
    for gap in &sample.ratio_gaps {
        if entries.len() >= MAX_PERFORMANCE_COUNTER_ENTRIES {
            break;
        }
        let field = profile
            .field(&gap.native_object, &gap.native_name, gap.native_instance.as_deref())
            .ok_or_else(|| locate_error!(invalid()))?;
        entries.push(PerformanceCounterEntry {
            resource_governor: None,
            observation_key: observation_key.clone(),
            counter_key: gap.key.clone(),
            field: field.id.into(),
            family: field.family,
            family_label: family_label(field.family),
            availability: PerformanceCounterAvailability::RejectedNativeValue,
            native_object: gap.native_object.clone(),
            native_name: gap.native_name.clone(),
            native_instance: gap.native_instance.clone(),
            native_type: Some(gap.native_type.clone()),
            observed_at: at.clone(),
            scope: sample.scope,
            nature: CounterNature::Unknown,
            unit: CounterUnit::Unknown,
            reset: ResetMarker::Unknown,
            raw_value: gap.raw_value.clone(),
            metric: Metric::said_text(field.label_key, t!("view.performance_counters.unknown")),
            explanation: t!("view.performance_counters.limit.rejected"),
        });
    }
    Ok(())
}

fn value(raw: &str, unit: CounterUnit) -> String {
    let value = format::digits(raw.to_owned());
    match unit {
        CounterUnit::Count => value,
        CounterUnit::Kibibytes => t!("view.performance_counters.value.kibibytes", value = value),
        CounterUnit::Bytes => t!("view.performance_counters.value.bytes", value = value),
        CounterUnit::Milliseconds => t!("view.performance_counters.value.milliseconds", value = value),
        CounterUnit::Seconds => t!("view.performance_counters.value.seconds", value = value),
        CounterUnit::Pages { bytes_per_page } => t!(
            "view.performance_counters.value.pages",
            value = value,
            bytes = format::digits(bytes_per_page.to_string())
        ),
        _ => t!("view.performance_counters.value.raw", value = value),
    }
}

fn missing_fields(
    profile: &PerformanceCounterProfile,
    samples: &[&NativeCounterSet],
    population: PerformanceCounterPopulation,
) -> Vec<Metric> {
    if samples.is_empty() || samples.iter().any(|sample| !profile.declares_selection(sample)) {
        return Vec::new();
    }
    let mut missing = Vec::new();
    let common_requested = samples.iter().any(|sample| profile.common_requested(sample));
    for field in profile
        .fields
        .iter()
        .chain(profile.common_fields.iter().chain(profile.detailed_fields).filter(|_| common_requested))
    {
        if population == PerformanceCounterPopulation::SelectedDatabase
            && !profile.database_field_ids.contains(&field.id)
        {
            continue;
        }
        let observed = |instance: Option<&str>| {
            samples.iter().any(|sample| {
                sample.counters.iter().any(|row| {
                    profile
                        .field_in_sample(sample, &row.native_object, &row.native_name, row.native_instance.as_deref())
                        .is_some_and(|observed| observed.id == field.id)
                        && instance.is_none_or(|instance| row.native_instance.as_deref() == Some(instance))
                }) || sample.ratio_gaps.iter().any(|row| {
                    profile
                        .field_in_sample(sample, &row.native_object, &row.native_name, row.native_instance.as_deref())
                        .is_some_and(|observed| observed.id == field.id)
                        && instance.is_none_or(|instance| row.native_instance.as_deref() == Some(instance))
                })
            })
        };
        if population == PerformanceCounterPopulation::SelectedDatabase {
            if !observed(None) {
                missing.push(Metric::said_text(field.label_key, t!("view.performance_counters.unknown")));
            }
            continue;
        }
        match field.instances {
            PerformanceCounterInstances::Named(instances) => {
                for instance in instances {
                    if !observed(Some(instance)) {
                        missing.push(
                            Metric::text(
                                t!(
                                    "view.performance_counters.field_instance",
                                    field = i18n::t(field.label_key, &[]),
                                    instance = *instance
                                ),
                                t!("view.performance_counters.unknown"),
                            )
                            .keyed(field.label_key),
                        );
                    }
                }
            }
            _ => {
                if !observed(None) {
                    missing.push(Metric::said_text(field.label_key, t!("view.performance_counters.unknown")));
                }
            }
        }
    }
    missing
}

fn family_label(family: PerformanceCounterFamily) -> String {
    match family {
        PerformanceCounterFamily::Compilation => t!("view.performance_counters.family.compilation"),
        PerformanceCounterFamily::Connections => t!("view.performance_counters.family.connections"),
        PerformanceCounterFamily::BufferCache => t!("view.performance_counters.family.buffer_cache"),
        PerformanceCounterFamily::WorkspaceMemory => t!("view.performance_counters.family.workspace_memory"),
        PerformanceCounterFamily::PlanCache => t!("view.performance_counters.family.plan_cache"),
        PerformanceCounterFamily::TemporaryTables => t!("view.performance_counters.family.temporary_tables"),
        PerformanceCounterFamily::TransactionLog => t!("view.performance_counters.family.transaction_log"),
        PerformanceCounterFamily::LocalSsdCache => t!("view.performance_counters.family.local_ssd_cache"),
        PerformanceCounterFamily::WorkloadGroup => t!("view.performance_counters.family.workload_group"),
        PerformanceCounterFamily::ResourcePool => t!("view.performance_counters.family.resource_pool"),
        PerformanceCounterFamily::Transactions => t!("view.performance_counters.family.transactions"),
        PerformanceCounterFamily::Concurrency => t!("view.performance_counters.family.concurrency"),
        PerformanceCounterFamily::Errors => t!("view.performance_counters.family.errors"),
        PerformanceCounterFamily::AccessMethods => t!("view.performance_counters.family.access_methods"),
        PerformanceCounterFamily::Locks => t!("view.performance_counters.family.locks"),
    }
}

fn explanation(field: &PerformanceCounterSpec) -> String {
    if let Some(key) = field.explanation_key {
        return i18n::t(key, &[]);
    }
    match field.family {
        PerformanceCounterFamily::Compilation => t!("view.performance_counters.explain.compilation"),
        PerformanceCounterFamily::Connections => t!("view.performance_counters.explain.connections"),
        PerformanceCounterFamily::BufferCache => t!("view.performance_counters.explain.buffer_cache"),
        PerformanceCounterFamily::WorkspaceMemory => t!("view.performance_counters.explain.workspace_memory"),
        PerformanceCounterFamily::PlanCache => t!("view.performance_counters.explain.plan_cache"),
        PerformanceCounterFamily::TemporaryTables => t!("view.performance_counters.explain.temporary_tables"),
        PerformanceCounterFamily::TransactionLog => t!("view.performance_counters.explain.transaction_log"),
        PerformanceCounterFamily::LocalSsdCache => t!("view.performance_counters.explain.local_ssd_cache"),
        PerformanceCounterFamily::WorkloadGroup => t!("view.performance_counters.explain.workload_group"),
        PerformanceCounterFamily::ResourcePool => t!("view.performance_counters.explain.resource_pool"),
        PerformanceCounterFamily::Transactions => t!("view.performance_counters.explain.transactions"),
        PerformanceCounterFamily::Concurrency => t!("view.performance_counters.explain.concurrency"),
        PerformanceCounterFamily::Errors => t!("view.performance_counters.explain.errors"),
        PerformanceCounterFamily::AccessMethods => t!("view.performance_counters.explain.access_methods"),
        PerformanceCounterFamily::Locks => t!("view.performance_counters.explain.locks"),
    }
}

pub fn append_owner_limitation(limitations: &mut Vec<String>, qualified_local_owner: bool) {
    if !qualified_local_owner {
        limitations.push(t!("view.performance_counters.limit.owner"));
    }
}

pub fn append_pool_scope_limitation(limitations: &mut Vec<String>) {
    limitations.push(t!("view.pool_operational.limit.scope"));
}

pub fn append_historical_limitation(limitations: &mut Vec<String>) {
    limitations.push(t!("view.performance_counters.limit.historical"));
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.performance_counters.invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_limitations_append_owner_pool_and_historical_notes_in_order() {
        let mut limitations = Vec::new();
        append_owner_limitation(&mut limitations, true);
        assert!(limitations.is_empty());
        append_owner_limitation(&mut limitations, false);
        append_pool_scope_limitation(&mut limitations);
        append_historical_limitation(&mut limitations);
        assert_eq!(
            limitations,
            vec![
                t!("view.performance_counters.limit.owner"),
                t!("view.pool_operational.limit.scope"),
                t!("view.performance_counters.limit.historical"),
            ]
        );
    }
}
