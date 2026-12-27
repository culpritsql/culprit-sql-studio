//! Native allocation dimensions remain separate exact gauges, without pressure or statement ownership.
use std::collections::BTreeSet;

use culprit_check_kit::{
    own_reports::ReportContext,
    sections::{GenericDecl, SectionTitle, read_between},
};
use culprit_model::{
    Counter, Error, GenericSection, LocalizedText, MeasurementScope, ResetMarker, Result, SectionBody, SectionCell,
    SectionEntry, SectionProvenance, SectionValue, SourceOutcome, SourceState, StateSourceCoverage, catalog_key,
    coverage::consistent_source,
    i18n::{Message, MessageValue},
    locate_error,
    measurement::CounterUnit,
    message,
    native_counters::{CounterNature, NativeCounterSet},
    plan::digest,
    t,
};
use culprit_protocol::{CollectionBudget, NativeReadContext, own_rows::HostRow, saved_report::OwnRead};

use super::{MSSQL_MEMORY_CLERK_OBJECT, memory_clerk_candidate, memory_clerk_source_is_valid, owns_population};
use crate::{
    facts::{scan::OwnScan, snapshot::FactIn},
    resources::{performance::report::counter_set, pool::operational::lent_pool},
};

pub const SECTION: GenericDecl = GenericDecl {
    id: "memory_clerks",
    source: crate::read_sources::resources::MEMORY_CLERKS.id,
    title: SectionTitle::new(catalog_key!("collected.memory_clerks.title")),
    invalid: catalog_key!("collected.memory_clerks.invalid"),
    fields: &[
        "source_rows",
        "name",
        "memory_node_id",
        "clerk_count",
        "pages_kb",
        "virtual_memory_reserved_kb",
        "virtual_memory_committed_kb",
        "awe_allocated_kb",
        "shared_memory_reserved_kb",
        "shared_memory_committed_kb",
        "minimum_page_size_in_bytes",
        "maximum_page_size_in_bytes",
    ],
};

pub const MAX_MEMORY_CLERK_ENTRIES: usize = 256;

pub(crate) fn explain_saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<GenericSection> {
    let pool = lent_pool::<Row>(read)?.and_then(|pool| Some((pool, pool.native.as_deref()?)));
    if !owns_population(&read.context.target, pool.map(|(pool, _)| pool)) {
        return Err(locate_error!(invalid()));
    }
    let samples = read.rows.iter().map(counter_set).collect::<Result<Vec<_>>>()?;
    let mut section = explain_captured_samples(&read.context, read.only_source()?, &samples, read.is_complete())?;
    if let Some((_, native)) = pool {
        section.header.limitations.extend(native.before.limitations().into_iter().map(Into::into));
    }
    Ok(section)
}

/// The clerks that the scan read itself.
pub(crate) fn explain_scanned(context: &ReportContext<'_>, scan: &impl OwnScan) -> Result<Option<GenericSection>> {
    let samples = of_the_scan(scan.counters());
    let outcome = context.source(SECTION.source);
    if samples.is_empty() && outcome.is_none() {
        return Ok(None);
    }
    explain_snapshot_samples(&samples, outcome, context.section_origin()?).map(Some)
}

/// A saved read beside these would count every clerk twice.
pub(crate) fn of_the_scan(counters: &[NativeCounterSet]) -> Vec<&NativeCounterSet> {
    counters.iter().filter(|sample| memory_clerk_candidate(sample)).collect()
}

fn explain_captured_samples(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    samples: &[&NativeCounterSet],
    read_complete: bool,
) -> Result<GenericSection> {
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
        reason: (if missing { Some(message!("collected.memory_clerks.limit.read")) } else { source_reason(coverage) })
            .map(LocalizedText::new),
    };
    let mut report =
        render(samples, Some(&source), context.section_origin()?, Some((coverage.records, read_complete)))?;
    if !context.has_qualified_local_owner() {
        report.header.limitations.push(message!("collected.memory_clerks.limit.owner").into());
    }
    let (from, until) = context.read_times()?;
    read_between(&mut report, from, until);
    Ok(report)
}

fn explain_snapshot_samples(
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
    origin: SectionProvenance,
) -> Result<GenericSection> {
    render(samples, source, origin, None)
}

fn render(
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
    origin: SectionProvenance,
    original: Option<(u32, bool)>,
) -> Result<GenericSection> {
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
    let read_complete = original.map(|(_, complete)| complete);
    let entries = groups.iter().take(MAX_MEMORY_CLERK_ENTRIES).map(entry).collect::<Vec<_>>();
    let entries_limited = entries.len() < samples.len();
    let partial = read_complete == Some(false) || source.is_some_and(|source| source.state == SourceState::Partial);
    let unavailable =
        source.is_some_and(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable));
    let unrecorded;
    let outcome = match source {
        Some(outcome) => outcome,
        // Rows whose read left no outcome may not be all there was.
        None => {
            unrecorded = SourceOutcome {
                source: SECTION.source_id(),
                state: SourceState::Partial,
                reason: Some(message!("collected.memory_clerks.limit.coverage").into()),
            };
            &unrecorded
        }
    };
    let limitations = [
        Some(message!("collected.memory_clerks.scope")),
        Some(message!("collected.memory_clerks.limit.scope")),
        Some(message!("collected.memory_clerks.limit.dimensions")),
        Some(message!("collected.memory_clerks.limit.cause")),
        Some(message!("collected.memory_clerks.limit.clock")),
        Some(message!("collected.memory_clerks.investigation")),
        Some(message!("collected.memory_clerks.verify")),
        original.is_none().then(|| message!("collected.memory_clerks.limit.original")),
        (read_complete == Some(false)).then(|| message!("collected.memory_clerks.limit.read")),
        partial.then(|| message!("collected.memory_clerks.limit.partial")),
        entries_limited.then(|| message!("collected.memory_clerks.limit.presentation")),
    ];
    let summary = if unavailable {
        message!("collected.memory_clerks.summary.unavailable")
    } else if partial {
        message!("collected.memory_clerks.summary.partial")
    } else if samples.is_empty() {
        message!("collected.memory_clerks.summary.empty")
    } else {
        message!("collected.memory_clerks.summary.observed", count = MessageValue::Digits(samples.len().to_string()))
    };
    let body = SectionBody {
        summary: Some(summary.into()),
        values: original
            .map(|(rows, _)| {
                SectionValue::new("source_rows", message!("ui.replication.native_rows"), Counter::new(rows.into()))
            })
            .into_iter()
            .collect(),
        entries,
        ..Default::default()
    };
    Ok(SECTION.section(
        origin,
        outcome,
        Some(samples.len() as u32),
        limitations.into_iter().flatten().map(Into::into).collect(),
        body,
    ))
}

struct Field {
    key: &'static str,
    native_name: &'static str,
    unit: CounterUnit,
    label: fn() -> Message,
}
const FIELDS: &[Field] = &[
    Field {
        key: "clerk_count",
        native_name: "COUNT_BIG(*)",
        unit: CounterUnit::Count,
        label: || message!("collected.memory_clerks.field.clerk_count"),
    },
    Field {
        key: "pages_kb",
        native_name: "pages_kb",
        unit: CounterUnit::Kibibytes,
        label: || message!("collected.memory_clerks.field.pages_kb"),
    },
    Field {
        key: "virtual_memory_reserved_kb",
        native_name: "virtual_memory_reserved_kb",
        unit: CounterUnit::Kibibytes,
        label: || message!("collected.memory_clerks.field.virtual_memory_reserved_kb"),
    },
    Field {
        key: "virtual_memory_committed_kb",
        native_name: "virtual_memory_committed_kb",
        unit: CounterUnit::Kibibytes,
        label: || message!("collected.memory_clerks.field.virtual_memory_committed_kb"),
    },
    Field {
        key: "awe_allocated_kb",
        native_name: "awe_allocated_kb",
        unit: CounterUnit::Kibibytes,
        label: || message!("collected.memory_clerks.field.awe_allocated_kb"),
    },
    Field {
        key: "shared_memory_reserved_kb",
        native_name: "shared_memory_reserved_kb",
        unit: CounterUnit::Kibibytes,
        label: || message!("collected.memory_clerks.field.shared_memory_reserved_kb"),
    },
    Field {
        key: "shared_memory_committed_kb",
        native_name: "shared_memory_committed_kb",
        unit: CounterUnit::Kibibytes,
        label: || message!("collected.memory_clerks.field.shared_memory_committed_kb"),
    },
    Field {
        key: "minimum_page_size_in_bytes",
        native_name: "page_size_in_bytes",
        unit: CounterUnit::Bytes,
        label: || message!("collected.memory_clerks.field.minimum_page_size_in_bytes"),
    },
    Field {
        key: "maximum_page_size_in_bytes",
        native_name: "page_size_in_bytes",
        unit: CounterUnit::Bytes,
        label: || message!("collected.memory_clerks.field.maximum_page_size_in_bytes"),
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

fn entry(group: &Group<'_>) -> SectionEntry {
    let measured = |field: &Field| {
        let counter = group.sample.counters.iter().find(|counter| counter.key == field.key)?;
        counter.value.integer().map(Counter::new)
    };
    SectionEntry {
        title: message!("collected.memory_clerks.entry.title", native = group.clerk_type).into(),
        explanation: message!("collected.memory_clerks.entry.explanation").into(),
        values: [
            SectionValue::new("name", message!("collected.memory_clerks.native.name"), SectionCell::name(group.name)),
            SectionValue::new(
                "memory_node_id",
                message!("collected.memory_clerks.native.node"),
                SectionCell::name(group.node),
            ),
        ]
        .into_iter()
        .chain(FIELDS.iter().map(|field| SectionValue::new(field.key, (field.label)(), measured(field))))
        .collect(),
        investigation: Vec::new(),
        verification: Vec::new(),
    }
}

fn source_reason(source: &StateSourceCoverage) -> Option<culprit_model::i18n::Message> {
    source
        .failure_message(|_| message!("collected.memory_clerks.source.unavailable"))
        .or_else(|| (source.state == SourceState::Partial).then(|| message!("collected.memory_clerks.limit.partial")))
}

pub fn invalid() -> Error {
    Error::invalid(t!("collected.memory_clerks.invalid"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_model::{
        DatabaseIdentity, ErrorCode, NativeIdentity, SectionStatus, SourceId,
        native_counters::{MeasurementValue, NativeCounterSample},
    };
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

    fn point(samples: &[NativeCounterSet]) -> Result<GenericSection> {
        let refs = samples.iter().collect::<Vec<_>>();
        let origin = context().section_origin().unwrap();
        explain_snapshot_samples(&refs, Some(&source(SourceState::Collected)), origin)
    }

    fn rows_of(section: &GenericSection) -> (Option<String>, Option<u32>, usize) {
        (section.value("source_rows").map(SectionCell::shown), section.header.observed_rows, section.body.entries.len())
    }

    fn summary(section: &GenericSection) -> Option<&LocalizedText> {
        section.body.summary.as_ref()
    }

    #[test]
    fn exact_dimensions_stay_separate_and_nullable_without_a_total_or_database_owner() {
        let rows = [sample(0), sample(1)];
        let references = rows.iter().collect::<Vec<_>>();
        let context = context();
        let coverage = StateSourceCoverage::collected(crate::read_sources::resources::MEMORY_CLERKS.id.into(), 2);
        let report = explain_captured_samples(&context, &coverage, &references, true).unwrap();
        assert_eq!(report.value("observed_from").unwrap().shown(), context.observed_from);
        assert_eq!(report.value("observed_until").unwrap().shown(), context.observed_until);
        assert_eq!(rows_of(&report), (Some("2".into()), Some(2), 2));
        let entry = &report.body.entries[0];
        assert_eq!(entry.values.len(), 11);
        for (key, value) in [
            ("pages_kb", "9007199254740993"),
            ("virtual_memory_reserved_kb", "1024"),
            ("virtual_memory_committed_kb", "512"),
            ("awe_allocated_kb", "0"),
        ] {
            assert_eq!(entry.value(key).unwrap().shown(), value);
        }
        assert_eq!(entry.value("shared_memory_reserved_kb"), Some(&SectionCell::Missing));
        assert_ne!(entry.value("memory_node_id"), report.body.entries[1].value("memory_node_id"));
        for name in ["name", "memory_node_id"] {
            assert!(matches!(entry.value(name), Some(SectionCell::Name { .. })), "{name}");
        }
        assert!(report.header.limitations.contains(&message!("collected.memory_clerks.limit.scope").into()));
        assert!(report.header.limitations.contains(&message!("collected.memory_clerks.limit.owner").into()));
    }

    #[test]
    fn rows_whose_read_left_no_outcome_are_shown_as_part_of_what_there_was() {
        let row = sample(0);
        let report = explain_snapshot_samples(&[&row], None, context().section_origin().unwrap()).unwrap();
        assert_eq!(report.header.status, SectionStatus::Partial);
        assert_eq!(rows_of(&report), (None, Some(1), 1));
    }

    #[test]
    fn a_report_without_its_original_read_says_so() {
        let missing = LocalizedText::from(message!("collected.memory_clerks.limit.original"));
        assert!(point(&[sample(0)]).unwrap().header.limitations.contains(&missing));
        let coverage = StateSourceCoverage::collected(crate::read_sources::resources::MEMORY_CLERKS.id.into(), 1);
        let original = explain_captured_samples(&context(), &coverage, &[&sample(0)], true).unwrap();
        assert!(!original.header.limitations.contains(&missing));
    }

    #[test]
    fn rows_that_contradict_what_their_read_said_are_refused() {
        let explained = |outcome: SourceOutcome| {
            explain_snapshot_samples(&[&sample(0)], Some(&outcome), context().section_origin().unwrap())
        };
        assert!(explained(source(SourceState::Partial)).is_ok());
        assert!(explained(source(SourceState::Unavailable)).is_err(), "rows of a source that could not be read");
        let other = SourceId::parse(crate::read_sources::resources::SCHEDULERS.id).unwrap();
        assert!(explained(SourceOutcome { source: other, ..source(SourceState::Collected) }).is_err());
    }

    #[test]
    fn native_visibility_and_warehouse_body_gaps_remain_independent() {
        let context = context();
        let source_name = crate::read_sources::resources::MEMORY_CLERKS.id;
        let original = StateSourceCoverage::collected(source_name.into(), 2);
        let report = explain_captured_samples(&context, &original, &[], false).unwrap();
        assert_eq!(report.header.status, SectionStatus::Partial);
        assert_eq!(rows_of(&report), (Some("2".into()), Some(0), 0));
        assert!(explain_captured_samples(&context, &original, &[], true).is_err());
        for (coverage, status) in [
            (
                StateSourceCoverage::unavailable(source_name.into(), ErrorCode::PermissionDenied, None),
                SectionStatus::Unavailable,
            ),
            (StateSourceCoverage::not_applicable(source_name.into()), SectionStatus::NotApplicable),
        ] {
            let report = explain_captured_samples(&context, &coverage, &[], false).unwrap();
            assert_eq!(report.header.status, status);
            assert_eq!(summary(&report), Some(&message!("collected.memory_clerks.summary.unavailable").into()));
        }
        let empty = StateSourceCoverage::collected(source_name.into(), 0);
        let report = explain_captured_samples(&context, &empty, &[], true).unwrap();
        assert_eq!(summary(&report), Some(&message!("collected.memory_clerks.summary.empty").into()));
        assert!(report.body.entries.is_empty());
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
                "zero_count" => value.counters[0].value = MeasurementValue::count(0),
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
                "page_bounds" => value.counters.last_mut().unwrap().value = MeasurementValue::count(4096),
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
        assert_eq!(rows_of(&report), (Some("257".into()), Some(257), 256));
        assert!(report.header.limitations.contains(&message!("collected.memory_clerks.limit.presentation").into()));
        let mut bad = rows;
        bad.last_mut().unwrap().counters[1].unit = CounterUnit::Bytes;
        let refs = bad.iter().collect::<Vec<_>>();
        assert!(explain_captured_samples(&context(), &coverage, &refs, true).is_err());
    }
}
