//! What holds for every section of labels and values, whichever one it is.
use super::*;
use crate::capture_fixtures::own_reports;
use crate::capture_fixtures::{
    hyperscale_log_components::hyperscale_log_component_evidence_cases,
    memory_clerks::{MemoryClerkCase, memory_clerk_evidence},
    mssql_configured_log_rates::configured_log_rate_evidence_cases,
    pool_settings::{PoolSettingsCase, pool_settings_evidence},
    suspect_pages::{SuspectPageHistoryCase, suspect_page_history_evidence},
    tempdb_metadata_memory::{TempdbMetadataMemoryCase, tempdb_metadata_memory_evidence},
};
use culprit_mssql::{facts::scan::saved_section, own_reports::MssqlReport};
use culprit_mssql_portable::capture::LabelledSection;
use std::collections::BTreeSet;

/// The names under which the rows of a section hold a text: names, IDs, states, clocks and counts, all of the server's own.
/// A shared copy of the scan shows these rows as they were read. So before a name is added here, somebody has to be sure
/// that its text can't come from a table or a statement.
fn texts(section: &str) -> (&'static [&'static str], Vec<TelemetryRecord>) {
    match section {
        "suspect_pages" => (
            &["active_rows", "database", "engine", "key", "kind", "observed_at", "retained_rows", "scope", "source"],
            suspect_page_history_evidence(SuspectPageHistoryCase::RepairedOnly).1,
        ),
        "configured_log_rates" => (
            &[
                "database_id",
                "database_incarnation",
                "engine",
                "instance_bytes_per_second",
                "key",
                "kind",
                "observed_at",
                "resource_pool_bytes_per_second",
                "scope",
                "source",
                "workload_group_bytes_per_second",
                "workload_group_id",
            ],
            configured_log_rate_evidence_cases().remove(0).1,
        ),
        "hyperscale_log_components" => (
            &[
                "catchup_distance_bytes",
                "catchup_rate_bps",
                "component_id",
                "configured_max_log_rate_bps",
                "current_max_log_rate_bps",
                "database_id",
                "database_incarnation",
                "engine",
                "file_id",
                "key",
                "kind",
                "last_reported_time_without_offset",
                "replica_id",
                "role_desc",
                "scope",
                "source",
            ],
            hyperscale_log_component_evidence_cases().remove(0).1,
        ),
        "memory_clerks" => (
            &[
                "aggregation",
                "id",
                "key",
                "kind",
                "memory_node_id",
                "name",
                "name_sha256",
                "native_name",
                "native_object",
                "nature",
                "scope",
                "source",
                "type",
                "value",
            ],
            memory_clerk_evidence(MemoryClerkCase::SharedInstance).1,
        ),
        "tempdb_metadata_memory" => (
            &[
                "database_created",
                "database_id",
                "id",
                "key",
                "kind",
                "memory_consumer_desc",
                "memory_consumer_type",
                "memory_consumer_type_desc",
                "metadata_enabled",
                "native_edition",
                "native_major",
                "native_name",
                "native_object",
                "native_property",
                "nature",
                "observed_at",
                "scope",
                "source",
                "used_bytes_state",
                "value",
            ],
            tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved).1,
        ),
        "pool_settings" => (
            &["default_source", "name", "namespace", "native_source", "nature", "scope", "source", "unit", "value"],
            pool_settings_evidence(PoolSettingsCase::Exact).1,
        ),
        other => panic!("say which texts the rows of {other} hold, and why everybody may see them"),
    }
}

fn collect_texts(value: &serde_json::Value, name: &str, found: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(fields) => {
            fields.iter().for_each(|(name, value)| collect_texts(value, name, found));
        }
        serde_json::Value::Array(items) => items.iter().for_each(|item| collect_texts(item, name, found)),
        serde_json::Value::String(_) => {
            found.insert(name.to_owned());
        }
        _ => {}
    }
}

#[test]
fn a_new_text_in_the_rows_of_a_section_needs_a_decision_before_it_is_shared() {
    let mut allowed = Vec::new();
    let mut found = Vec::new();
    for section in MssqlReport::LABELS {
        let (names, records) = texts(section.id);
        let rows = records.iter().map(|record| serde_json::to_value(record).unwrap()["data"].take());
        let rows = rows.filter(|row| row["source"].as_str().unwrap() == section.source);
        let mut texts = BTreeSet::new();
        rows.for_each(|row| collect_texts(&row, "", &mut texts));
        assert!(!texts.is_empty(), "{}: a row names at least its source", section.id);
        allowed.push((section.id, names.iter().map(|name| (*name).to_owned()).collect()));
        found.push((section.id, texts));
    }
    assert_eq!(found, allowed);
}

/// Clerks and tempdb metadata come from captures of the same kind, so only the section tells them apart.
#[tokio::test]
async fn two_sections_stay_apart_in_one_scan_and_in_its_saved_report() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let clerks = Captured::from_source("shop", source, rows).await;
    let (source, rows) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved);
    let tempdb = clerks.next(source, rows).await;
    let (_home, workspace, _) = clerks.workspace(snapshots(), SourceShutdown::Quiescent);
    let (first, second, cancellation) = (clerks.outbox.delivery(), tempdb.outbox.delivery(), CancellationToken::new());
    let inputs = [
        (&clerks, &first, own_reports::memory_clerks::ANALYSIS),
        (&tempdb, &second, own_reports::tempdb_metadata_memory::ANALYSIS),
    ]
    .map(|(captured, delivery, analysis)| CompletedCaptureScanInput {
        analysis: CompletedCaptureAnalysis::new(analysis),
        ..captured.input(delivery, &cancellation)
    });
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_captures(
                "shop",
                &options(),
                Vec::from(inputs),
                CompletedCaptureBudget::default(),
                operation,
            )
            .await
    })
    .await
    .unwrap();
    let reopened = workspace.reports().at("shop", &report.snapshot.id).unwrap();
    for (section, id, captured) in [
        (LabelledSection::MemoryClerks, "memory_clerks", &clerks),
        (LabelledSection::TempdbMetadataMemory, "tempdb_metadata_memory", &tempdb),
    ] {
        for report in [&*report, &reopened] {
            let read = saved_section(&report.snapshot, section).unwrap();
            assert_eq!(&read.description, captured.source(), "{section:?}");
            let shown = report.sections.section(id).unwrap();
            assert_eq!(shown.header.status, culprit_model::SectionStatus::Collected, "{section:?}");
        }
    }
}
