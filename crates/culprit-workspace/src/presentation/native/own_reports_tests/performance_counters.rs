use super::*;
use crate::capture_fixtures::performance_counters::{
    PerformanceCounterCase,
    common::{CommonPerformanceCounterCase, common_performance_counter_evidence},
    database::{DatabasePerformanceCounterCase, database_performance_counter_evidence},
    performance_counter_evidence,
    resource_governor::{ResourceGovernorCounterCase, resource_governor_counter_evidence},
};
use culprit_check_kit::presentation::{statement::preview, text::BRIEF_FINDING_LIMIT};
use culprit_core::retained_synthesis::operational_reports::explain_rows;
use culprit_model::{disclosure::SqlDisclosure, format, native_counters::CounterRatioKind, t};
use culprit_mssql::{
    own_reports::MssqlReport,
    resources::performance::report::{PerformanceCounterReport, unavailable},
};
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;
use serde_json::{Value, json};

/// How many counters an answer has.
const ENTRIES: usize = culprit_check_kit::presentation::entries::ENTRY_LIMIT;

fn words(report: &PerformanceCounterReport) -> String {
    text(own_reports::performance_counters::finished(report.clone()))
}

fn shown(report: &PerformanceCounterReport) -> Value {
    let owner = culprit_portable_roster::builtin_roster();
    let owner = owner.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let report = own_reports::performance_counters::finished(report.clone());
    report.shown(SqlDisclosure::redacted(owner)).only().unwrap()
}

#[test]
fn original_governor_output_keeps_native_ids_local_clock_and_partial_unknown_values_in_the_existing_bound() {
    use ResourceGovernorCounterCase as Case;
    for case in Case::ALL {
        let (source, records) = resource_governor_counter_evidence(case);
        let report = own_reports::performance_counters::explained(&source, &records);
        let original = serde_json::to_value(&report).unwrap();
        let text = words(&report);
        assert_eq!(serde_json::to_value(&report).unwrap(), original);
        for limitation in &report.limitations {
            assert!(text.contains(limitation), "{case:?}");
        }
        assert!(!text.contains("resource_governor_instance_epoch"));
        if matches!(case, Case::Denied | Case::NoRows) {
            assert!(!text.contains("SQLServer:Workload Group Stats"));
            continue;
        }
        assert!(text.contains(&t!("view.performance_counters.native.governor_group_id")));
        assert!(text.contains(&t!("view.performance_counters.native.governor_pool_id")));
        assert!(text.contains(&t!("view.performance_counters.native.governor_statistics_started")));
        assert!(
            !text.contains("SQLServer:Memory Manager"),
            "the five-entry prefix retains requested group and pool context"
        );
        if case == Case::Unmapped {
            assert!(text.contains(&t!("view.performance_counters.unknown")));
        } else {
            assert!(text.contains("2019-12-31T22:00:00.0000000"));
        }
        if case == Case::Zero {
            assert!(
                report
                    .entries
                    .iter()
                    .filter(|entry| entry.resource_governor.is_some())
                    .all(|entry| entry.raw_value == "0")
            );
        }
        assert!(text.len() < 32 * 1024);
    }
}

fn report(case: PerformanceCounterCase) -> PerformanceCounterReport {
    let (source, records) = performance_counter_evidence(case);
    own_reports::performance_counters::explained(&source, &records)
}

fn without_its_rows(case: PerformanceCounterCase) -> PerformanceCounterReport {
    let (source, _) = performance_counter_evidence(case);
    let report = explain_rows(own_reports::performance_counters::KIND, &source, [], false).unwrap();
    own_reports::performance_counters::only(&report).clone()
}

fn database_report(case: DatabasePerformanceCounterCase) -> PerformanceCounterReport {
    let (source, records) = database_performance_counter_evidence(case);
    own_reports::performance_counters::explained(&source, &records)
}

#[test]
fn human_counter_output_keeps_exact_native_units_original_counts_clocks_and_every_qualification() {
    let report = report(PerformanceCounterCase::Exact);
    let text = words(&report);
    assert!(text.contains("9007199254740993 KiB"));
    let byte = report.entries.iter().position(|entry| entry.field == "log_bytes_flushed").unwrap();
    assert!(byte >= BRIEF_FINDING_LIMIT);
    assert!(!text.contains("9007199254740993 B"), "the bounded prefix must not print later native detail");
    assert!(text.contains("2020-01-01T12:00:00.500000000Z"));
    assert!(text.contains("2020-01-01T12:00:00.000000000Z"));
    for entry in report.entries.iter().take(BRIEF_FINDING_LIMIT) {
        assert!(text.contains(&entry.metric.label));
        assert!(text.contains(entry.metric.text.as_deref().unwrap()));
    }
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    assert!(text.contains(&t!(
        "view.performance_counters.cli.printed",
        printed = format::digits(BRIEF_FINDING_LIMIT.to_string())
    )));
    assert_eq!(report.native_counter_rows, Some(11));
}

#[test]
fn missing_counter_body_and_denied_source_do_not_render_zero_or_native_field_names() {
    for report in [without_its_rows(PerformanceCounterCase::Exact), report(PerformanceCounterCase::Denied)] {
        let text = words(&report);
        assert!(text.contains(&report.summary));
        assert!(!text.contains("9007199254740993"));
        assert!(report.entries.is_empty());
        assert!(!text.contains("Granted Workspace Memory (KB)"));
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
    }
}

#[test]
fn counter_json_keeps_raw_exactness_unknown_type_and_partial_native_visibility() {
    let unknown = report(PerformanceCounterCase::UnknownNativeType);
    let json = serde_json::to_value(&unknown).unwrap();
    assert_eq!(json["entries"][0]["raw_value"], "9007199254740993");
    assert_eq!(json["entries"][0]["availability"], "unknown-native-type");
    assert!(words(&unknown).contains(&t!("view.performance_counters.limit.native_type")));
    let partial = report(PerformanceCounterCase::NativePartial);
    assert!(words(&partial).contains(&t!("evidence.cli.source_partial")));
}

#[test]
fn a_byte_counter_in_the_printed_prefix_keeps_exact_units_without_changing_source_or_printed_counts() {
    let mut report = report(PerformanceCounterCase::Exact);
    let byte = report.entries.iter().position(|entry| entry.field == "log_bytes_flushed").unwrap();
    // Presentation order grants no new evidence: the same interpreted entry can occur in any native row order.
    report.entries.swap(0, byte);
    let text = words(&report);
    assert!(text.contains("9007199254740993 B"));
    assert!(!text.contains("9007199254740992 B"));
    assert_eq!(report.native_counter_rows, Some(11));
    assert_eq!(report.observed_counter_rows, 11);
    assert_eq!(report.presented_counter_rows, 11);
    assert!(text.contains(&t!(
        "view.performance_counters.cli.printed",
        printed = format::digits(BRIEF_FINDING_LIMIT.to_string())
    )));
    let first_omitted = &report.entries[BRIEF_FINDING_LIMIT];
    assert!(!text.contains(&first_omitted.native_name));
}

#[test]
fn selected_database_counter_text_preserves_original_database_fields_exact_values_and_all_qualifications() {
    use DatabasePerformanceCounterCase as Case;
    for case in Case::ALL {
        let report = database_report(case);
        let text = words(&report);
        assert!(text.contains(&t!("view.performance_counters.database", database = "shop", id = "7")));
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
        assert!(report.ratios.is_none());
        assert_eq!(report.native_database_id.as_deref(), Some("7"));
        if case == Case::Exact {
            assert!(text.contains("9007199254740993 B"));
            assert_eq!(report.entries.len(), 3);
        } else if case == Case::Denied {
            assert!(report.entries.is_empty());
            assert_eq!(report.native_counter_rows, None);
        }
        for private in [
            "private-database-guid-canary",
            "private-fork-guid-canary",
            "private-file-guid-canary",
            "private-process-canary",
        ] {
            assert!(!text.contains(private));
        }
    }
}
#[test]
fn database_and_native_entry_labels_use_bounded_escaped_previews_without_mutating_the_raw_report() {
    let mut report = database_report(DatabasePerformanceCounterCase::Exact);
    let name = format!("native\n\u{1b}数据库{}", "界".repeat(500));
    report.database = Some(name.clone());
    for entry in &mut report.entries {
        entry.native_instance = Some(name.clone());
    }
    let object = "SQLServer\n\u{1b}:Databases";
    let counter = "Log\n\u{1b}Bytes Flushed/sec";
    report.entries[0].native_object = object.into();
    report.entries[0].native_name = counter.into();
    let original = serde_json::to_value(&report).unwrap();
    let text = words(&report);
    for label in [&name, object, counter] {
        assert!(text.contains(&preview(label)));
    }
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains("native\n"));
    assert!(!text.contains("SQLServer\n"));
    assert!(!text.contains("Log\n"));
    assert!(!text.contains(&"界".repeat(101)));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
}

/// A scan says what the whole server counted, and beside it what one database did.
#[test]
fn both_populations_of_a_scan_keep_their_own_scope_counts_and_detail_limit() {
    let shared = report(PerformanceCounterCase::Exact);
    let selected = database_report(DatabasePerformanceCounterCase::Partial);
    let expected = [words(&shared), words(&selected)];
    let both = EngineReport::Mssql(MssqlReport::PerformanceCounters(vec![shared, selected]));
    let text = both.text().all();
    assert_eq!(text, expected);
    assert!(text[0].contains("9007199254740993 KiB"));
    assert!(text[1].contains("9007199254740993 B"));
    assert!(text[1].contains(&t!("view.performance_counters.database", database = "shop", id = "7")));
    assert!(text[1].contains(&t!("evidence.cli.source_partial")));
}

#[test]
fn withdrawn_selected_population_has_explicit_scope_and_unknown_original_counts() {
    let reason = culprit_model::message!("view.performance_counters.invalid");
    let selected = unavailable(PerformanceCounterPopulation::SelectedDatabase, &reason);
    let text = words(&selected);
    assert!(text.contains(&t!("view.performance_counters.selected_scope")));
    assert!(text.contains(&reason.render()));
    assert!(text.contains(&t!("view.performance_counters.limit.historical")));
    assert!(!text.contains(&t!("view.performance_counters.scope")));
    assert!(!text.contains("SQLServer:Databases"));
    assert!(!text.contains("9007199254740993"));
}

fn common_report(case: CommonPerformanceCounterCase) -> PerformanceCounterReport {
    let (source, records) = common_performance_counter_evidence(case);
    own_reports::performance_counters::explained(&source, &records)
}

#[test]
fn common_counter_text_uses_the_canonical_fraction_and_keeps_partial_missing_and_unknown_inputs() {
    use CommonPerformanceCounterCase as Case;
    for case in Case::ALL {
        let report = common_report(case);
        let original = serde_json::to_value(&report).unwrap();
        let text = words(&report);
        assert_eq!(serde_json::to_value(&report).unwrap(), original);
        assert!(text.contains(&report.summary));
        for entry in report.entries.iter().take(BRIEF_FINDING_LIMIT) {
            assert!(text.contains(&entry.metric.label));
            assert!(text.contains(entry.metric.text.as_deref().unwrap()));
        }
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
        if case == Case::Denied {
            assert!(!text.contains("75.00"));
            continue;
        }
        assert!(text.contains(&t!("view.performance_counters.buffer_cache_ratio.title")));
        let has_fraction = !matches!(case, Case::MeasuredZero | Case::MissingBase | Case::MissingCommon);
        assert_eq!(text.contains("75.00"), has_fraction, "{case:?}");
        assert!(!text.contains("resource_governor_instance_epoch"));
        assert!(text.len() < 32 * 1024);
    }
}

#[test]
fn common_fraction_native_labels_use_the_existing_bounded_terminal_escape_without_changing_json() {
    use CommonPerformanceCounterCase as Case;
    let mut report = common_report(Case::Observed);
    let fraction = report
        .ratios
        .as_mut()
        .unwrap()
        .entries
        .iter_mut()
        .find(|entry| entry.kind == CounterRatioKind::BufferCacheHit)
        .unwrap();
    fraction.native_object = Some("SQLServer:Buffer Manager\n\u{1b}[31m表🦀".into());
    let original = serde_json::to_value(&report).unwrap();
    let text = words(&report);
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains("Buffer Manager\n"));
    assert!(text.contains("表🦀"));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
}

#[test]
fn unavailable_pool_output_retains_scope_and_unknowns_without_fabricating_a_database() {
    let reason = culprit_model::message!("view.pool_operational.limit.epoch");
    let report = unavailable(PerformanceCounterPopulation::SharedPool, &reason);
    let before = serde_json::to_value(&report).unwrap();
    let text = words(&report);
    assert!(text.contains(&t!("view.performance_counters.pool_scope")));
    assert!(text.contains(&reason.render()));
    assert!(report.database.is_none() && report.native_database_id.is_none());
    assert!(report.native_counter_rows.is_none());
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

#[test]
fn compact_common_counters_include_the_canonical_fraction_without_raw_native_labels_or_receipts() {
    use CommonPerformanceCounterCase as Case;
    for case in Case::ALL {
        let report = common_report(case);
        let original = serde_json::to_value(&report).unwrap();
        let result = shown(&report);
        assert_eq!(result["source_state"], json!(report.source_state));
        assert_eq!(result["population"], "shared-server");
        assert_eq!(result["returned_counter_rows"], report.entries.len().min(ENTRIES));
        assert!(result["entries"].as_array().unwrap().len() <= ENTRIES);
        assert!(result["database"].is_null() && result["native_database_id"].is_null());
        if case == Case::Denied {
            assert!(result["ratios"].is_null());
            assert!(result["entries"].as_array().unwrap().is_empty());
        } else {
            let fraction = result["ratios"]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["kind"] == "buffer-cache-hit")
                .unwrap();
            assert_eq!(fraction["scope"], "server");
            let metrics = fraction["metrics"].as_array().unwrap();
            let percent = metrics.iter().find(|metric| metric["key"] == "view.counter_ratios.metric.percent");
            assert_eq!(
                percent.is_some(),
                !matches!(case, Case::MeasuredZero | Case::MissingBase | Case::MissingCommon)
            );
            assert_eq!(fraction["observed_at"], "2020-01-01T12:00:00.500000000Z");
        }
        let text = serde_json::to_string(&result).unwrap();
        for private in
            ["SQLServer:", "native_type", "native_object", "resource_governor_instance_epoch", "native-instance-a"]
        {
            assert!(!text.contains(private), "{case:?}: {private}");
        }
        assert_eq!(serde_json::to_value(&report).unwrap(), original);
    }
}
