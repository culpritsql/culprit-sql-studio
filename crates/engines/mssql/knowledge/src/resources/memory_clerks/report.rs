//! Native allocation dimensions remain separate exact gauges, without pressure or statement ownership.
use std::collections::BTreeSet;

use culprit_model::{
    Error, LocalizedText, MeasurementScope, ResetMarker, Result, SourceOutcome, SourceState, StateSourceCoverage,
    coverage::consistent_source,
    format, locate_error,
    measurement::CounterUnit,
    native_counters::{CounterNature, MeasurementValue, NativeCounterSet},
    plan::digest,
    t,
};
use culprit_protocol::{CollectionBudget, NativeReadContext, ObservationReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MSSQL_MEMORY_CLERK_OBJECT, memory_clerk_source_is_valid};

pub const MAX_MEMORY_CLERK_ENTRIES: usize = 256;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MemoryClerkField {
    pub key: String,
    /// The localized label includes the native unit; value retains exact unformatted digits.
    pub label: String,
    pub value: Option<String>,
    pub unit: CounterUnit,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MemoryClerkEntry {
    pub observation_key: String,
    pub scope: MeasurementScope,
    pub clerk_type: String,
    pub name: String,
    pub memory_node_id: String,
    pub explanation: String,
    pub fields: Vec<MemoryClerkField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MemoryClerkReport {
    /// A read interval is not a per-group timestamp or an allocation lifetime.
    pub context: Option<ObservationReadContext>,
    /// Original native coverage is independent from missing retained bodies and presentation limits.
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    /// None when a snapshot retained no original body-completion declaration.
    pub read_complete: Option<bool>,
    /// Native group rows, never the sum of clerk_count or allocation dimensions.
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<MemoryClerkEntry>,
}

pub fn explain_captured_samples(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    samples: &[&NativeCounterSet],
    read_complete: bool,
) -> Result<MemoryClerkReport> {
    if !context.is_valid()
        || !memory_clerk_source_is_valid(coverage)
        || samples.len() > coverage.records as usize
        || read_complete && samples.len() != coverage.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    let missing =
        !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    let source = SourceOutcome {
        source: coverage.source_id()?,
        state: if missing { SourceState::Partial } else { coverage.state },
        reason: (if missing { Some(t!("collected.memory_clerks.limit.read")) } else { source_reason(coverage) })
            .map(LocalizedText::raw),
    };
    let mut report = render(samples, Some(&source), Some(read_complete))?;
    report.context = Some(ObservationReadContext::Native { context: Box::new(context.clone()) });
    report.native_source = Some(coverage.clone());
    report.native_rows = Some(coverage.records);
    if !context.has_qualified_local_owner() {
        report.limitations.push(t!("collected.memory_clerks.limit.owner"));
    }
    Ok(report)
}

pub fn explain_snapshot_samples(
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
) -> Result<MemoryClerkReport> {
    render(samples, source, None)
}

fn render(
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
) -> Result<MemoryClerkReport> {
    let source_name = crate::read_sources::resources::MEMORY_CLERKS.id;
    if samples.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize
        || source.is_some_and(|source| source.source != source_name)
        || !consistent_source(source, samples.iter().map(|_| source_name))
    {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    let groups = samples.iter().map(|sample| validate(sample)).collect::<Result<Vec<_>>>()?;
    for group in &groups {
        if !keys.insert(&group.observation_key) {
            return Err(locate_error!(invalid()));
        }
    }
    let entries = groups.iter().take(MAX_MEMORY_CLERK_ENTRIES).map(entry).collect::<Vec<_>>();
    let entries_limited = entries.len() < samples.len();
    let partial = read_complete == Some(false) || source.is_some_and(|source| source.state == SourceState::Partial);
    let unavailable =
        source.is_some_and(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable));
    let mut limitations = vec![
        t!("collected.memory_clerks.limit.scope"),
        t!("collected.memory_clerks.limit.dimensions"),
        t!("collected.memory_clerks.limit.cause"),
        t!("collected.memory_clerks.limit.clock"),
        t!("collected.memory_clerks.investigation"),
        t!("collected.memory_clerks.verify"),
    ];
    if read_complete.is_none() {
        limitations.push(t!("collected.memory_clerks.limit.original"));
    }
    if source.is_none() {
        limitations.push(t!("collected.memory_clerks.limit.coverage"));
    }
    if read_complete == Some(false) {
        limitations.push(t!("collected.memory_clerks.limit.read"));
    }
    if partial {
        limitations.push(t!("collected.memory_clerks.limit.partial"));
    }
    if entries_limited {
        limitations.push(t!("collected.memory_clerks.limit.presentation"));
    }
    Ok(MemoryClerkReport {
        context: None,
        native_source: None,
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        read_complete,
        native_rows: None,
        observed_rows: samples.len() as u32,
        presented_rows: entries.len() as u32,
        entries_limited,
        title: t!("collected.memory_clerks.title"),
        summary: if unavailable {
            t!("collected.memory_clerks.summary.unavailable")
        } else if partial {
            t!("collected.memory_clerks.summary.partial")
        } else if samples.is_empty() {
            t!("collected.memory_clerks.summary.empty")
        } else {
            t!("collected.memory_clerks.summary.observed", count = format::digits(samples.len().to_string()))
        },
        limitations,
        entries,
    })
}

struct Field {
    key: &'static str,
    native_name: &'static str,
    unit: CounterUnit,
    label: fn() -> String,
}
const FIELDS: &[Field] = &[
    Field {
        key: "clerk_count",
        native_name: "COUNT_BIG(*)",
        unit: CounterUnit::Count,
        label: || t!("collected.memory_clerks.field.clerk_count"),
    },
    Field {
        key: "pages_kb",
        native_name: "pages_kb",
        unit: CounterUnit::Kibibytes,
        label: || t!("collected.memory_clerks.field.pages_kb"),
    },
    Field {
        key: "virtual_memory_reserved_kb",
        native_name: "virtual_memory_reserved_kb",
        unit: CounterUnit::Kibibytes,
        label: || t!("collected.memory_clerks.field.virtual_memory_reserved_kb"),
    },
    Field {
        key: "virtual_memory_committed_kb",
        native_name: "virtual_memory_committed_kb",
        unit: CounterUnit::Kibibytes,
        label: || t!("collected.memory_clerks.field.virtual_memory_committed_kb"),
    },
    Field {
        key: "awe_allocated_kb",
        native_name: "awe_allocated_kb",
        unit: CounterUnit::Kibibytes,
        label: || t!("collected.memory_clerks.field.awe_allocated_kb"),
    },
    Field {
        key: "shared_memory_reserved_kb",
        native_name: "shared_memory_reserved_kb",
        unit: CounterUnit::Kibibytes,
        label: || t!("collected.memory_clerks.field.shared_memory_reserved_kb"),
    },
    Field {
        key: "shared_memory_committed_kb",
        native_name: "shared_memory_committed_kb",
        unit: CounterUnit::Kibibytes,
        label: || t!("collected.memory_clerks.field.shared_memory_committed_kb"),
    },
    Field {
        key: "minimum_page_size_in_bytes",
        native_name: "page_size_in_bytes",
        unit: CounterUnit::Bytes,
        label: || t!("collected.memory_clerks.field.minimum_page_size_in_bytes"),
    },
    Field {
        key: "maximum_page_size_in_bytes",
        native_name: "page_size_in_bytes",
        unit: CounterUnit::Bytes,
        label: || t!("collected.memory_clerks.field.maximum_page_size_in_bytes"),
    },
];

struct Group<'a> {
    sample: &'a NativeCounterSet,
    observation_key: String,
    clerk_type: &'a str,
    name: &'a str,
    node: &'a str,
}

fn validate(sample: &NativeCounterSet) -> Result<Group<'_>> {
    let get = |key: &str| sample.properties.get(key).map(String::as_str).ok_or_else(|| locate_error!(invalid()));
    let kind = get("type")?;
    let name = get("name")?;
    let node = get("memory_node_id")?;
    let count =
        sample.counters.iter().find(|counter| counter.key == "clerk_count").and_then(|counter| counter.value.integer());
    if !sample.is_valid()
        || sample.scope != MeasurementScope::Server
        || !sample.ratios.is_empty()
        || !sample.ratio_gaps.is_empty()
        || sample.identity.qualifiers.len() != 3
        || sample.properties.len() != 4
        || sample.identity.id != kind
        || kind.is_empty()
        || kind.chars().count() > 60
        || name.encode_utf16().count() > 256
        || node.parse::<i16>().ok().is_none_or(|value| value.to_string() != node)
        || sample.identity.qualifiers.get("native_object").map(String::as_str) != Some(MSSQL_MEMORY_CLERK_OBJECT)
        || sample.identity.qualifiers.get("memory_node_id").map(String::as_str) != Some(node)
        || sample.identity.qualifiers.get("name_sha256") != Some(&digest(name.as_bytes()))
        || get("aggregation")? != "clerk-type-name-and-memory-node"
        || count.is_none_or(|value| value == 0)
    {
        return Err(locate_error!(invalid()));
    }
    for counter in &sample.counters {
        let Some(field) = FIELDS.iter().find(|field| field.key == counter.key) else {
            return Err(locate_error!(invalid()));
        };
        if counter.unit != field.unit
            || counter.nature != CounterNature::Gauge
            || counter.scope != MeasurementScope::Server
            || counter.value.integer().is_none()
            || counter.native_object != MSSQL_MEMORY_CLERK_OBJECT
            || counter.native_name != field.native_name
            || counter.native_instance.is_some()
            || counter.native_type.is_some()
            || counter.reset != ResetMarker::Unknown
        {
            return Err(locate_error!(invalid()));
        }
    }
    let value = |key: &str| {
        sample.counters.iter().find(|counter| counter.key == key).and_then(|counter| counter.value.integer())
    };
    if value("minimum_page_size_in_bytes")
        .zip(value("maximum_page_size_in_bytes"))
        .is_some_and(|(minimum, maximum)| minimum > maximum)
    {
        return Err(locate_error!(invalid()));
    }
    Ok(Group { sample, observation_key: sample.key()?, clerk_type: kind, name, node })
}

fn entry(group: &Group<'_>) -> MemoryClerkEntry {
    let sample = group.sample;
    MemoryClerkEntry {
        observation_key: group.observation_key.clone(),
        scope: sample.scope,
        clerk_type: group.clerk_type.to_owned(),
        name: group.name.to_owned(),
        memory_node_id: group.node.to_owned(),
        explanation: t!("collected.memory_clerks.entry.explanation"),
        fields: FIELDS
            .iter()
            .map(|field| MemoryClerkField {
                key: field.key.into(),
                label: (field.label)(),
                unit: field.unit,
                value: sample.counters.iter().find(|counter| counter.key == field.key).and_then(
                    |counter| match &counter.value {
                        MeasurementValue::Integer(value) => Some(value.clone()),
                        _ => None,
                    },
                ),
            })
            .collect(),
    }
}

fn source_reason(source: &StateSourceCoverage) -> Option<String> {
    if let Some(stop) = source.stopped {
        Some(stop.error().message)
    } else if source.error_code.is_some() {
        Some(t!("collected.memory_clerks.source.unavailable"))
    } else if source.state == SourceState::Partial {
        Some(t!("collected.memory_clerks.limit.partial"))
    } else {
        None
    }
}

pub fn invalid() -> Error {
    Error::invalid(t!("collected.memory_clerks.invalid"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_model::{DatabaseIdentity, ErrorCode, NativeIdentity, SourceId, native_counters::NativeCounterSample};
    use culprit_protocol::SourcePartition;

    use super::*;

    fn sample(node: i16) -> NativeCounterSet {
        let name = "private clerk name";
        NativeCounterSet {
            identity: NativeIdentity::new("MEMORYCLERK_SQLBUFFERPOOL")
                .qualified("native_object", MSSQL_MEMORY_CLERK_OBJECT)
                .qualified("memory_node_id", node.to_string())
                .qualified("name_sha256", digest(name.as_bytes())),
            scope: MeasurementScope::Server,
            counters: vec![
                NativeCounterSample::gauge(
                    "clerk_count",
                    2,
                    CounterUnit::Count,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "COUNT_BIG(*)",
                ),
                NativeCounterSample::gauge(
                    "pages_kb",
                    9_007_199_254_740_993,
                    CounterUnit::Kibibytes,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "pages_kb",
                ),
                NativeCounterSample::gauge(
                    "virtual_memory_reserved_kb",
                    1_024,
                    CounterUnit::Kibibytes,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "virtual_memory_reserved_kb",
                ),
                NativeCounterSample::gauge(
                    "virtual_memory_committed_kb",
                    512,
                    CounterUnit::Kibibytes,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "virtual_memory_committed_kb",
                ),
                NativeCounterSample::gauge(
                    "awe_allocated_kb",
                    0,
                    CounterUnit::Kibibytes,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "awe_allocated_kb",
                ),
                NativeCounterSample::gauge(
                    "minimum_page_size_in_bytes",
                    8_192,
                    CounterUnit::Bytes,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "page_size_in_bytes",
                ),
                NativeCounterSample::gauge(
                    "maximum_page_size_in_bytes",
                    8_192,
                    CounterUnit::Bytes,
                    MeasurementScope::Server,
                    MSSQL_MEMORY_CLERK_OBJECT,
                    "page_size_in_bytes",
                ),
            ],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: BTreeMap::from([
                ("type".into(), "MEMORYCLERK_SQLBUFFERPOOL".into()),
                ("name".into(), name.into()),
                ("memory_node_id".into(), node.to_string()),
                ("aggregation".into(), "clerk-type-name-and-memory-node".into()),
            ]),
        }
    }

    fn context() -> NativeReadContext {
        NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None).into(),
            partition: SourcePartition::Target,
            database_writable: None,
            observed_from: "2026-11-18T12:00:00.000000001Z".into(),
            observed_until: "2026-11-18T12:00:00.000000009Z".into(),
        }
    }

    fn source(state: SourceState) -> SourceOutcome {
        SourceOutcome {
            source: SourceId::parse(crate::read_sources::resources::MEMORY_CLERKS.id)
                .expect("a valid source identifier"),
            state,
            reason: None,
        }
    }

    fn point(samples: &[NativeCounterSet]) -> Result<MemoryClerkReport> {
        let refs = samples.iter().collect::<Vec<_>>();
        explain_snapshot_samples(&refs, Some(&source(SourceState::Collected)))
    }

    fn field<'a>(entry: &'a MemoryClerkEntry, key: &str) -> &'a MemoryClerkField {
        entry.fields.iter().find(|field| field.key == key).unwrap()
    }

    #[test]
    fn exact_dimensions_stay_separate_and_nullable_without_a_total_or_database_owner() {
        let rows = [sample(0), sample(1)];
        let references = rows.iter().collect::<Vec<_>>();
        let context = context();
        let coverage = StateSourceCoverage::collected(crate::read_sources::resources::MEMORY_CLERKS.id.into(), 2);
        let report = explain_captured_samples(&context, &coverage, &references, true).unwrap();
        assert_eq!(report.native_source, Some(coverage));
        assert_eq!(
            report.context.as_ref().unwrap().bounds(),
            (context.observed_from.as_str(), context.observed_until.as_str())
        );
        assert_eq!((report.native_rows, report.observed_rows, report.presented_rows), (Some(2), 2, 2));
        let entry = &report.entries[0];
        assert_eq!(entry.scope, MeasurementScope::Server);
        assert_eq!(entry.fields.len(), 9);
        assert_eq!(field(entry, "pages_kb").value.as_deref(), Some("9007199254740993"));
        assert_eq!(field(entry, "virtual_memory_reserved_kb").value.as_deref(), Some("1024"));
        assert_eq!(field(entry, "virtual_memory_committed_kb").value.as_deref(), Some("512"));
        assert_eq!(field(entry, "awe_allocated_kb").value.as_deref(), Some("0"));
        assert_eq!(field(entry, "shared_memory_reserved_kb").value, None);
        assert_ne!(report.entries[0].observation_key, report.entries[1].observation_key);
        assert!(report.limitations.contains(&t!("collected.memory_clerks.limit.scope")));
        assert!(report.limitations.contains(&t!("collected.memory_clerks.limit.owner")));
        assert!(!serde_json::to_string(&report).unwrap().contains("\"severity\""));
    }

    #[test]
    fn native_visibility_and_warehouse_body_gaps_remain_independent() {
        let context = context();
        let source_name = crate::read_sources::resources::MEMORY_CLERKS.id;
        let original = StateSourceCoverage::collected(source_name.into(), 2);
        let report = explain_captured_samples(&context, &original, &[], false).unwrap();
        assert_eq!(report.source_state, Some(SourceState::Partial));
        assert_eq!(report.native_source, Some(original.clone()));
        assert_eq!((report.native_rows, report.observed_rows), (Some(2), 0));
        assert_eq!(report.read_complete, Some(false));
        assert!(explain_captured_samples(&context, &original, &[], true).is_err());
        for coverage in [
            StateSourceCoverage::unavailable(source_name.into(), ErrorCode::PermissionDenied, None),
            StateSourceCoverage::not_applicable(source_name.into()),
        ] {
            let report = explain_captured_samples(&context, &coverage, &[], false).unwrap();
            assert_eq!(report.source_state, Some(coverage.state));
            assert_eq!(report.summary, t!("collected.memory_clerks.summary.unavailable"));
        }
        let empty = StateSourceCoverage::collected(source_name.into(), 0);
        let report = explain_captured_samples(&context, &empty, &[], true).unwrap();
        assert_eq!(report.summary, t!("collected.memory_clerks.summary.empty"));
        assert!(report.entries.is_empty());
    }

    #[test]
    fn unknown_or_contradictory_native_schema_never_becomes_an_allocation() {
        for case in [
            "scope",
            "unit",
            "nature",
            "object",
            "column",
            "instance",
            "type",
            "reset",
            "zero_count",
            "duplicate_counter",
            "extra_qualifier",
            "extra_property",
            "node",
            "name_hash",
            "page_bounds",
        ] {
            let mut value = sample(0);
            match case {
                "scope" => value.scope = MeasurementScope::Database,
                "unit" => value.counters[1].unit = CounterUnit::Bytes,
                "nature" => value.counters[1].nature = CounterNature::Cumulative,
                "object" => value.counters[1].native_object = "other view".into(),
                "column" => value.counters[1].native_name = "different column".into(),
                "instance" => value.counters[1].native_instance = Some("foreign native instance".into()),
                "type" => value.counters[1].native_type = Some("65792".into()),
                "reset" => value.counters[1].reset = ResetMarker::Generation("unrelated-reset".into()),
                "zero_count" => value.counters[0].value = MeasurementValue::Integer("0".into()),
                "duplicate_counter" => value.counters.push(value.counters[0].clone()),
                "extra_qualifier" => {
                    value.identity.qualifiers.insert("invented discriminator".into(), "second group".into());
                }
                "extra_property" => {
                    value.properties.insert("private property".into(), "unused secret".into());
                }
                "node" => {
                    value.properties.insert("memory_node_id".into(), "65536".into());
                }
                "name_hash" => {
                    value.properties.insert("name".into(), "another group".into());
                }
                "page_bounds" => value.counters.last_mut().unwrap().value = MeasurementValue::Integer("4096".into()),
                _ => unreachable!(),
            }
            assert!(point(&[value]).is_err(), "{case}");
        }
    }

    #[test]
    fn duplicate_groups_cannot_be_split_with_an_extra_identity_qualifier() {
        let first = sample(0);
        assert!(point(&[first.clone(), first.clone()]).is_err());
        let mut duplicate = first.clone();
        duplicate.identity.qualifiers.insert("extra".into(), "not another native group".into());
        assert!(duplicate.is_valid());
        assert_ne!(first.key().unwrap(), duplicate.key().unwrap());
        assert!(point(&[first, duplicate]).is_err());
    }

    #[test]
    fn presentation_limit_never_discards_counts_or_validation_of_the_unrendered_tail() {
        let rows = (0..=MAX_MEMORY_CLERK_ENTRIES).map(|node| sample(node as i16)).collect::<Vec<_>>();
        let coverage =
            StateSourceCoverage::collected(crate::read_sources::resources::MEMORY_CLERKS.id.into(), rows.len() as u32);
        let refs = rows.iter().collect::<Vec<_>>();
        let report = explain_captured_samples(&context(), &coverage, &refs, true).unwrap();
        assert_eq!(report.native_rows, Some(257));
        assert_eq!(report.observed_rows, 257);
        assert_eq!(report.presented_rows, 256);
        assert!(report.entries_limited);
        let mut bad = rows;
        bad.last_mut().unwrap().counters[1].unit = CounterUnit::Bytes;
        let refs = bad.iter().collect::<Vec<_>>();
        assert!(explain_captured_samples(&context(), &coverage, &refs, true).is_err());
    }
}
