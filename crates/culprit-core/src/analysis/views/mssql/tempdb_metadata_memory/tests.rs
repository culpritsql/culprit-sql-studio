use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::test_support::recorded_labels;
use culprit_model::{Counter, ErrorCode, GenericSection, MeasurementScope, SectionCell, SectionStatus, message};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    time::SourceContinuity,
};
use culprit_mssql::own_reports::MssqlReportKind;
use culprit_mssql::resources::tempdb_metadata_memory::{
    MSSQL_TEMPDB_METADATA_CONSUMER_KIND, MSSQL_TEMPDB_METADATA_CONSUMERS, MSSQL_TEMPDB_METADATA_FEATURE_KIND,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use std::collections::BTreeMap;

struct Saved<'a> {
    context: &'a NativeReadContext,
    coverage: &'a StateSourceCoverage,
    observations: &'a [&'a crate::Observation],
    read_complete: bool,
}

fn explain(saved: Saved<'_>) -> culprit_model::Result<GenericSection> {
    let header = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: saved.context.observed_from.clone(),
        observed_until: saved.context.observed_until.clone(),
        records: saved.coverage.records,
        sources: vec![saved.coverage.clone()],
    };
    let source = CollectionDescription {
        target: saved.context.target.clone(),
        partition: saved.context.partition.clone(),
        source: "operational-reader-of-a-test".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(header),
    };
    recorded_labels(
        MssqlReportKind::TempdbMetadataMemory,
        &source,
        saved.observations.iter().copied(),
        saved.read_complete,
    )
}

fn context() -> NativeReadContext {
    let owner = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-instance"),
    };
    NativeReadContext {
        target: CollectionTarget::Shared(owner.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(owner), epoch: Some("native-process-epoch".into()) },
        observed_from: "2020-01-01T06:02:00Z".into(),
        observed_until: "2020-01-01T06:02:01Z".into(),
        database_writable: None,
    }
}

fn identity(id: &str, kind: &str, object: &str) -> NativeIdentity {
    NativeIdentity::new(id)
        .qualified("kind", kind)
        .qualified("native_object", object)
        .qualified("database_id", "2")
        .qualified("database_created", "2020-01-01T08:00:00.003")
}

fn feature(enabled: Option<bool>) -> NativeCounterSet {
    let mut properties = BTreeMap::from([
        ("native_major".into(), "16".into()),
        ("native_edition".into(), "3".into()),
        ("observed_at".into(), "2020-01-01T06:02:00Z".into()),
    ]);
    if let Some(enabled) = enabled {
        properties.insert("metadata_enabled".into(), i32::from(enabled).to_string());
    } else {
        properties.insert("metadata_enabled_state".into(), "native-null".into());
    }
    NativeCounterSet {
        identity: identity("feature", MSSQL_TEMPDB_METADATA_FEATURE_KIND, "SERVERPROPERTY")
            .qualified("native_property", "IsTempDbMetadataMemoryOptimized"),
        scope: MeasurementScope::Server,
        counters: vec![],
        ratios: vec![],
        ratio_gaps: vec![],
        properties,
    }
}

fn consumer(allocated: Option<u64>, used: Option<u64>) -> NativeCounterSet {
    let mut properties = BTreeMap::from([
        ("native_major".into(), "16".into()),
        ("native_edition".into(), "3".into()),
        ("observed_at".into(), "2020-01-01T06:02:00.5Z".into()),
        ("metadata_enabled".into(), "1".into()),
        ("memory_consumer_type".into(), "2".into()),
        ("memory_consumer_type_desc".into(), "VARHEAP".into()),
        ("memory_consumer_desc".into(), "Transaction".into()),
    ]);
    properties.insert("used_bytes_state".into(), if used.is_some() { "measured" } else { "native-null" }.into());
    let counters = [("allocated_bytes", allocated), ("used_bytes", used)]
        .into_iter()
        .filter_map(|(field, value)| {
            value.map(|value| {
                NativeCounterSample::gauge(
                    field,
                    value,
                    CounterUnit::Bytes,
                    MeasurementScope::Server,
                    MSSQL_TEMPDB_METADATA_CONSUMERS,
                    field,
                )
            })
        })
        .collect();
    NativeCounterSet {
        identity: identity("42", MSSQL_TEMPDB_METADATA_CONSUMER_KIND, MSSQL_TEMPDB_METADATA_CONSUMERS),
        scope: MeasurementScope::Server,
        counters,
        ratios: vec![],
        ratio_gaps: vec![],
        properties,
    }
}

fn rows(samples: Vec<NativeCounterSet>) -> Vec<crate::Observation> {
    samples
        .into_iter()
        .map(|sample| {
            crate::Observation::from_counters(culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id, sample)
                .unwrap()
        })
        .collect()
}

fn coverage(records: u32, complete: bool) -> StateSourceCoverage {
    StateSourceCoverage::observed(
        culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(),
        records,
        complete,
    )
}

fn report(rows: &[crate::Observation], complete: bool) -> GenericSection {
    explain(Saved {
        context: &context(),
        coverage: &coverage(rows.len() as u32, complete),
        observations: &rows.iter().collect::<Vec<_>>(),
        read_complete: true,
    })
    .unwrap()
}

#[test]
fn actual_feature_and_consumer_points_distinguish_reservation_usage_and_zero_without_a_pressure_or_owner_verdict() {
    for (allocated, used, key) in [
        (8192, 4096, "view.tempdb_metadata_memory.usage.reservation"),
        (8192, 8192, "view.tempdb_metadata_memory.usage.used"),
        (0, 0, "view.tempdb_metadata_memory.usage.zero"),
        (1, 2, "view.tempdb_metadata_memory.usage.inconsistent"),
        (9007199254740993, 9007199254740992, "view.tempdb_metadata_memory.usage.reservation"),
    ] {
        let rows = rows(vec![feature(Some(true)), consumer(Some(allocated), Some(used))]);
        let original = serde_json::to_value(&rows).unwrap();
        let report = report(&rows, true);
        assert_eq!(report.value("metadata_enabled").unwrap().shown(), "1");
        assert_eq!(report.value("feature_observed_at").unwrap().shown(), "2020-01-01T06:02:00Z");
        let entry = &report.body.entries[0];
        assert_eq!(entry.value("observed_at").unwrap().shown(), "2020-01-01T06:02:00.5Z");
        assert_eq!(entry.value("allocated_bytes"), Some(&Counter::new(allocated).into()));
        assert_eq!(entry.value("used_bytes"), Some(&Counter::new(used).into()));
        assert_eq!(entry.explanation.text(), culprit_model::i18n::t(key, &[]));
        assert_eq!(serde_json::to_value(&rows).unwrap(), original);
        for absent in ["free_bytes", "reclaimable_bytes", "rate"] {
            assert!(report.value(absent).is_none() && entry.value(absent).is_none());
        }
    }
}

#[test]
fn native_feature_off_null_and_missing_consumer_data_remain_distinct_without_a_healthy_zero() {
    let off = report(&rows(vec![feature(Some(false))]), true);
    assert_eq!(off.value("metadata_enabled").unwrap().shown(), "0");
    assert!(off.body.entries.is_empty());
    assert_eq!(off.body.summary, Some(message!("view.tempdb_metadata_memory.summary.disabled").into()));
    let unknown = report(&rows(vec![feature(None)]), false);
    assert_eq!(unknown.value("metadata_enabled"), Some(&SectionCell::Missing));
    assert_eq!(unknown.header.status, SectionStatus::Partial);
    assert_eq!(unknown.body.summary, Some(message!("view.tempdb_metadata_memory.summary.unavailable").into()));
    let no_consumers = report(&rows(vec![feature(Some(true))]), true);
    assert_eq!(no_consumers.value("metadata_enabled").unwrap().shown(), "1");
    assert_eq!(no_consumers.body.summary, Some(message!("view.tempdb_metadata_memory.summary.unavailable").into()));
    assert!(no_consumers.body.entries.is_empty());
    let empty = report(&[], true);
    assert!(empty.body.entries.is_empty());
    assert_eq!(empty.value("metadata_enabled"), Some(&SectionCell::Missing));
    assert_eq!(empty.body.summary, Some(message!("view.tempdb_metadata_memory.summary.unavailable").into()));
}

#[test]
fn native_null_and_unsupported_usage_semantics_preserve_known_reservation_without_inventing_used_bytes() {
    for (allocated, used) in [(None, Some(4096)), (Some(8192), None)] {
        let report = report(&rows(vec![feature(Some(true)), consumer(allocated, used)]), true);
        assert_eq!(report.body.entries[0].value("allocated_bytes"), Some(&allocated.map(Counter::new).into()));
        assert_eq!(report.body.entries[0].value("used_bytes"), Some(&used.map(Counter::new).into()));
        assert_eq!(report.body.entries[0].explanation, message!("view.tempdb_metadata_memory.usage.unknown").into());
    }
    for (code, name) in [(4, "PGPOOL"), (9, "FUTURE")] {
        let mut sample = consumer(Some(8192), None);
        sample.properties.insert("memory_consumer_type".into(), code.to_string());
        sample.properties.insert("memory_consumer_type_desc".into(), name.into());
        sample.properties.insert("used_bytes_state".into(), "not-applicable".into());
        sample.properties.insert("native_used_bytes".into(), "4096".into());
        let rows = rows(vec![feature(Some(true)), sample]);
        let report = report(&rows, true);
        assert_eq!(
            report.body.entries[0].title,
            message!("view.tempdb_metadata_memory.entry.title", native = name).into()
        );
        assert_eq!(report.body.entries[0].value("allocated_bytes").unwrap().shown(), "8192");
        assert_eq!(report.body.entries[0].value("used_bytes"), Some(&SectionCell::Missing));
        assert_eq!(
            report.body.entries[0].explanation,
            message!("view.tempdb_metadata_memory.usage.not_applicable").into()
        );
        assert!(serde_json::to_string(&rows).unwrap().contains("native_used_bytes"));
    }
}

#[test]
fn partial_source_or_archive_visibility_retains_positive_consumers_and_independent_counts() {
    let rows = rows(vec![feature(Some(true)), consumer(Some(8192), Some(4096))]);
    let partial = report(&rows, false);
    assert_eq!(partial.header.status, SectionStatus::Partial);
    assert_eq!(partial.body.entries.len(), 1);
    assert!(partial.header.limitations.contains(&message!("view.tempdb_metadata_memory.limit.partial").into()));
    let source = coverage(2, true);
    let captured =
        explain(Saved { context: &context(), coverage: &source, observations: &[&rows[1]], read_complete: false })
            .unwrap();
    assert_eq!(
        captured.value("metadata_enabled").unwrap().shown(),
        "1",
        "the actual consumer also reports native feature state"
    );
    assert_eq!(captured.value("feature_observed_at"), Some(&SectionCell::Missing));
    assert_eq!(captured.value("source_rows").unwrap().shown(), "2");
    assert_eq!((captured.header.observed_rows, captured.body.entries.len()), (Some(1), 1));
    assert_eq!(captured.header.status, SectionStatus::Partial);
    assert!(
        explain(Saved {
            context: &context(),
            coverage: &coverage(1, true),
            observations: &[&rows[1]],
            read_complete: true
        })
        .is_err(),
        "a claimed full body cannot omit its native profile"
    );
}

/// Its rows contradict its receipt. No server stopped a read, so nobody may read that one did.
#[test]
fn a_capture_with_a_missing_row_or_without_the_profile_is_damaged_and_the_error_names_the_broken_rule() {
    let rows = rows(vec![consumer(Some(8192), Some(4096))]);
    let [coverage_mismatch, missing_profile] = [2, 1].map(|count| {
        explain(Saved {
            context: &context(),
            coverage: &coverage(count, true),
            observations: &[&rows[0]],
            read_complete: true,
        })
        .unwrap_err()
    });
    for error in [&coverage_mismatch, &missing_profile] {
        assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
    }
    let [coverage_rule, profile_rule] =
        [&coverage_mismatch, &missing_profile].map(|error| error.diagnostic().unwrap().locator_in_test().unwrap());
    assert!(coverage_rule.starts_with("culprit_protocol::saved_report::read:"), "{coverage_rule}");
    assert!(profile_rule.starts_with("culprit_mssql::resources::tempdb_metadata_memory::report:"), "{profile_rule}");
}

#[test]
fn source_failures_explain_missing_consumers_without_erasing_an_independent_native_feature_point() {
    let native = rows(vec![feature(Some(true))]);
    for (error, expected) in [
        (ErrorCode::PermissionDenied, message!("view.tempdb_metadata_memory.source.denied")),
        (ErrorCode::Unsupported, message!("view.tempdb_metadata_memory.source.unsupported")),
        (ErrorCode::QueryFailed, message!("view.tempdb_metadata_memory.source.failed")),
    ] {
        for retained_feature in [false, true] {
            let mut source = if retained_feature {
                coverage(1, false)
            } else {
                StateSourceCoverage::unavailable(
                    culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(),
                    error,
                    None,
                )
            };
            source.error_code = Some(error);
            let rows = if retained_feature { native.iter().collect::<Vec<_>>() } else { vec![] };
            let report =
                explain(Saved { context: &context(), coverage: &source, observations: &rows, read_complete: true })
                    .unwrap();
            let reasons = report.header.unavailable_reasons.iter().map(|reason| &reason.message);
            assert!(reasons.chain(&report.header.limitations).any(|text| *text == expected.clone().into()));
            assert_eq!(report.header.sources[0].state, Some(source.state));
            assert_eq!(report.value("metadata_enabled").is_some(), retained_feature);
            assert!(report.body.entries.is_empty(), "failed visibility cannot become measured zero consumer usage");
        }
    }
}

#[test]
fn a_recorded_stop_keeps_its_specific_lifecycle_reason_instead_of_a_generic_read_error() {
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let error = stop.error();
        let source = StateSourceCoverage::unavailable(
            culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(),
            error.code,
            Some(stop),
        );
        let report =
            explain(Saved { context: &context(), coverage: &source, observations: &[], read_complete: true }).unwrap();
        assert_eq!(report.header.unavailable_reasons[0].message, stop.message().into());
        assert_eq!(report.value("metadata_enabled"), None);
        assert!(report.body.entries.is_empty());
    }
}

#[test]
fn database_routes_foreign_members_and_unknown_epochs_cannot_acquire_shared_tempdb_authority() {
    let rows = rows(vec![feature(Some(true)), consumer(Some(8192), Some(4096))]);
    for missing in ["target", "member", "epoch", "foreign-member", "engine"] {
        let mut context = context();
        match missing {
            "target" => {
                context.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "tempdb",
                    "native.invalid",
                    1433,
                    None,
                )
                .into()
            }
            "member" => {
                context.partition =
                    SourcePartition::InstanceLocal { member: None, epoch: Some("native-process-epoch".into()) }
            }
            "epoch" => context.partition = SourcePartition::InstanceLocal { member: None, epoch: None },
            "foreign-member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else {
                    panic!()
                };
                member.native.id = "other-instance".into();
            }
            "engine" => {
                let CollectionTarget::Shared(owner) = &mut context.target else { panic!() };
                owner.engine = culprit_portable_roster::engine_ids::MYSQL;
            }
            _ => unreachable!(),
        }
        assert!(
            explain(Saved {
                context: &context,
                coverage: &coverage(2, true),
                observations: &rows.iter().collect::<Vec<_>>(),
                read_complete: true
            })
            .is_err(),
            "{missing}"
        );
    }
}

#[test]
fn native_source_clock_feature_and_tempdb_generation_contradictions_are_not_repaired_by_later_consumers() {
    for changed in [
        "clock-before",
        "clock-after",
        "clock-local",
        "creation",
        "database",
        "major",
        "edition",
        "aggregate",
        "feature",
        "unit",
        "nature",
    ] {
        let mut sample = consumer(Some(8192), Some(4096));
        match changed {
            "clock-before" => {
                sample.properties.insert("observed_at".into(), "2020-01-01T06:01:59Z".into());
            }
            "clock-after" => {
                sample.properties.insert("observed_at".into(), "2020-01-01T06:02:02Z".into());
            }
            "clock-local" => {
                sample.properties.insert("observed_at".into(), "2020-01-01T06:02:00.5".into());
            }
            "creation" => {
                sample.identity.qualifiers.insert("database_created".into(), "2020-01-02T08:00:00.003".into());
            }
            "database" => {
                sample.identity.qualifiers.insert("database_id".into(), "7".into());
            }
            "major" => {
                sample.properties.insert("native_major".into(), "15".into());
            }
            "edition" => {
                sample.properties.insert("native_edition".into(), "8".into());
            }
            "aggregate" => {
                sample.properties.insert("memory_consumer_type".into(), "0".into());
            }
            "feature" => {
                sample.properties.insert("metadata_enabled".into(), "0".into());
            }
            "unit" => sample.counters[0].unit = CounterUnit::Kibibytes,
            "nature" => sample.counters[0].nature = CounterNature::Cumulative,
            _ => unreachable!(),
        }
        let rows = rows(vec![feature(Some(true)), sample]);
        assert!(
            explain(Saved {
                context: &context(),
                coverage: &coverage(2, true),
                observations: &rows.iter().collect::<Vec<_>>(),
                read_complete: true
            })
            .is_err(),
            "{changed}"
        );
    }
    for state in [Some(false), None] {
        let rows = rows(vec![feature(state), consumer(Some(8192), Some(4096))]);
        assert!(
            explain(Saved {
                context: &context(),
                coverage: &coverage(2, true),
                observations: &rows.iter().collect::<Vec<_>>(),
                read_complete: true
            })
            .is_err()
        );
    }
}

#[test]
fn duplicate_ids_mixed_native_points_and_wrong_source_families_withdraw_the_interpretation_without_rewriting_raw_rows()
{
    for changed in ["duplicate", "point", "source"] {
        let mut other = consumer(Some(8192), Some(4096));
        if changed != "duplicate" {
            other.identity.id = "43".into();
        }
        if changed == "point" {
            other.properties.insert("observed_at".into(), "2020-01-01T06:02:00.6Z".into());
        }
        let mut rows = rows(vec![feature(Some(true)), consumer(Some(8192), Some(4096)), other]);
        let mut source = coverage(3, true);
        if changed == "source" {
            source.source = culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into();
            for row in &mut rows {
                row.source = source.source.clone().into();
            }
        }
        let original = serde_json::to_value(&rows).unwrap();
        assert!(
            explain(Saved {
                context: &context(),
                coverage: &source,
                observations: &rows.iter().collect::<Vec<_>>(),
                read_complete: true
            })
            .is_err(),
            "{changed}"
        );
        assert_eq!(serde_json::to_value(&rows).unwrap(), original);
    }
}
