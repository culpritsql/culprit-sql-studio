use super::*;
use std::collections::BTreeSet;

fn report() -> Report {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"))
        .expect("fixture");
    serde_json::from_str(&text).expect("report")
}

// Inspect the two human renderers' observation calls even for sections that a demo database cannot produce.
// Compact JSON exposes those section keys directly, including when their values are null or empty.
fn human_scan_section_keys(signature: &str, end: &str) -> BTreeSet<&'static str> {
    let (_, renderer) = include_str!("mod.rs").split_once(signature).expect("scan renderer");
    let (body, _) = renderer.split_once(end).expect("end of renderer");
    body.lines()
        .map(|line| line.split("//").next().unwrap())
        .flat_map(|line| line.split("observations::").skip(1))
        .map(|call| {
            let (formatter, _) = call.split_once('(').expect("observation formatter call");
            match formatter {
                "instance_resources" => "numa_nodes",
                "cdc" => "change_capture.cdc",
                "change_feed" => "change_capture.change_feed",
                "historical_source_overhead" => "source_acquisitions",
                "provider_acquisition_brief" => "provider_acquisition",
                "performance_counter_populations" => "performance_counters",
                key => key,
            }
        })
        .collect()
}

fn assert_section_keys(renderer: &str, expected: &BTreeSet<&str>, actual: BTreeSet<&str>) {
    assert!(
        *expected == actual,
        "{renderer} missing {:?}, extra {:?}",
        expected.difference(&actual).collect::<Vec<_>>(),
        actual.difference(expected).collect::<Vec<_>>(),
    );
}

#[test]
fn all_scan_renderers_cover_the_same_observation_sections() {
    let expected = BTreeSet::from([
        "change_capture.cdc",
        "change_capture.change_feed",
        "galera",
        "group_replication",
        "index_configuration",
        "indexed_views",
        "managed_instance_resources",
        "numa_nodes",
        "performance_counters",
        "pool_settings",
        "provider_acquisition",
        "query_wait_fragments",
        "runtime_fragments",
        "source_acquisitions",
        "suspect_pages",
        "table_memory",
    ]);
    let report = report();
    let engine = culprit_portable_roster::builtin_roster().require(&report.snapshot.server.engine).unwrap();
    let compact = compact_report_in(&report, Path::new("scan.json"), engine.spec());
    let mut keys = compact.as_object().unwrap().keys().cloned().collect::<BTreeSet<_>>();
    for metadata in [
        "connection",
        "report_id",
        "report_path",
        "taken_at",
        "duration_ms",
        "server",
        "workload",
        "summary",
        "findings",
        "locked",
        "assessments",
        "engine_limitations",
        "notes",
        "next",
    ] {
        keys.remove(metadata);
    }
    keys.remove("change_capture");
    keys.extend(compact["change_capture"].as_object().unwrap().keys().map(|key| format!("change_capture.{key}")));
    assert_section_keys("compact JSON", &expected, keys.iter().map(String::as_str).collect());
    assert_section_keys("text", &expected, human_scan_section_keys("pub fn scan(", "\n    }"));
    assert_section_keys("Markdown", &expected, human_scan_section_keys("fn markdown_report(", "\n}"));
}

pub(super) fn assert_markdown_scan_section(text: String, fence: &str, populate: impl FnOnce(&mut Report)) {
    let mut scan = report();
    scan.operational = Default::default();
    let without_sections = markdown_report(&scan);
    populate(&mut scan);
    let markdown = markdown_report(&scan);
    let added = markdown.strip_prefix(&without_sections).expect("existing Markdown preserved");
    assert_eq!(added, format!("{fence}text\n{text}\n{fence}\n"));
}

#[test]
fn stopped_findings_get_their_own_section_and_text_stays_text() {
    let mut r = report();
    let context = r.findings.iter().filter(|f| !f.is_actionable()).count();
    r.findings[0].inactive = true;
    r.findings[1].title = "orders <img src=x onerror=alert(1)> | split".into();
    let md = markdown_report(&r);
    assert!(md.contains(&format!("## Information and history ({})", context + 1)), "{md}");
    assert!(md.contains("&lt;img") && !md.contains("<img"));
    assert!(md.contains("\\| split"));
}

#[test]
fn compact_saved_scan_json_preserves_both_counter_populations_without_private_originals() {
    let mut report = report();
    let (source, records) = culprit_evidence::analytical::test_support::performance_counter_evidence(
        culprit_evidence::analytical::test_support::PerformanceCounterCase::Exact,
    );
    let coverage = source
        .observation
        .snapshot()
        .unwrap()
        .sources
        .iter()
        .find(|coverage| coverage.source == culprit_core::source_id::PERFORMANCE_COUNTERS)
        .unwrap();
    let observations = records
        .iter()
        .filter_map(|record| {
            let culprit_core::telemetry::TelemetryRecord::Operational(row) = record else { panic!() };
            (row.source == coverage.source).then_some(row)
        })
        .collect::<Vec<_>>();
    let shared = culprit_checks::performance_counters::explain_source_in(
        &source,
        coverage,
        &observations,
        true,
        culprit_core::EngineAccess::admitted(
            culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap(),
        ),
    )
    .unwrap();
    let selected = culprit_checks::performance_counters::unavailable(
        culprit_core::PerformanceCounterPopulation::SelectedDatabase,
        &culprit_core::message!("view.performance_counters.sharing_withheld"),
    );
    report.performance_counters = vec![shared, selected];
    let engine = culprit_portable_roster::builtin_roster().require(&report.snapshot.server.engine).unwrap();
    let value = compact_report_in(&report, Path::new("saved-report.json"), engine.spec());
    assert_eq!(value["performance_counters"], serde_json::to_value(&report.performance_counters).unwrap());
    assert_eq!(value["performance_counters"][0]["population"], "shared-server");
    assert_eq!(value["performance_counters"][1]["population"], "selected-database");
    assert_eq!(value["performance_counters"][1]["source_state"], "unavailable");
    assert!(value["performance_counters"][1]["native_counter_rows"].is_null());
    assert!(value.get("operations").is_none(), "compact scan output does not include private original receipts");
}

fn suspect_history(
    case: culprit_evidence::analytical::test_support::SuspectPageHistoryCase,
) -> culprit_core::SuspectPageHistoryReport {
    use culprit_core::telemetry::*;
    let (source, records) = culprit_evidence::analytical::test_support::suspect_page_history_evidence(case);
    let rows = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    culprit_checks::suspect_pages::explain(&SuspectPageHistoryRead::from_source(&source, &rows, true).unwrap()).unwrap()
}

#[test]
fn compact_scan_history_stays_visible_without_an_event_finding_or_private_original_proof() {
    use culprit_evidence::analytical::test_support::SuspectPageHistoryCase;
    for case in SuspectPageHistoryCase::ALL {
        let mut scan = report();
        scan.findings.clear();
        let history = suspect_history(case);
        let original = serde_json::to_value(&history).unwrap();
        scan.suspect_pages = Some(Box::new(history.clone()));
        let engine = culprit_portable_roster::builtin_roster().require(&scan.snapshot.server.engine).unwrap();
        let output = compact_report_in(&scan, Path::new("saved-report.json"), engine.spec());
        let shown = &output["suspect_pages"];
        assert!(output["findings"].as_array().unwrap().is_empty());
        assert_eq!(shown["active_rows"], serde_json::to_value(&history.active_rows).unwrap());
        assert_eq!(shown["retained_rows"], serde_json::to_value(&history.retained_rows).unwrap());
        assert_eq!(shown["native_database_id"], serde_json::to_value(&history.native_database_id).unwrap());
        assert_eq!(shown["observed_at"], serde_json::to_value(&history.observed_at).unwrap());
        assert_eq!(
            shown["last_reported_time_without_offset"],
            serde_json::to_value(&history.last_reported_time_without_offset).unwrap()
        );
        assert_eq!(shown["source_state"], serde_json::to_value(history.source_state).unwrap());
        assert_eq!(shown["limitations"], serde_json::to_value(&history.limitations).unwrap());
        if let Some(context) = &history.context {
            let (from, until) = context.bounds();
            assert_eq!(shown["read_bounds"]["observed_from"], from);
            assert_eq!(shown["read_bounds"]["observed_until"], until);
        }
        let keys = shown.as_object().unwrap().keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys,
            std::collections::BTreeSet::from([
                "title",
                "summary",
                "source_state",
                "source_reason",
                "read_complete",
                "database",
                "native_database_id",
                "observed_at",
                "active_rows",
                "retained_rows",
                "last_reported_time_without_offset",
                "read_bounds",
                "metrics",
                "limitations",
            ])
        );
        for private in [
            "private-member",
            "private-process",
            "private-database-guid",
            "manifest_sha256",
            "qualifiers",
            "native_source",
        ] {
            assert!(!shown.to_string().contains(private));
        }
        if matches!(case, SuspectPageHistoryCase::Denied | SuspectPageHistoryCase::Unsupported) {
            assert!(shown["active_rows"].is_null());
            assert!(shown["retained_rows"].is_null());
        }
        assert_eq!(serde_json::to_value(scan.suspect_pages.as_ref().unwrap()).unwrap(), original);
    }
}

#[test]
fn markdown_scan_preserves_historical_counts_and_limits_as_bounded_text_without_an_event_finding() {
    use culprit_evidence::analytical::test_support::SuspectPageHistoryCase;
    for case in SuspectPageHistoryCase::ALL {
        let mut scan = report();
        scan.findings.clear();
        let history = suspect_history(case);
        let expected = observations::suspect_pages(&history);
        scan.suspect_pages = Some(Box::new(history.clone()));
        let output = markdown_report(&scan);
        assert!(output.contains(&expected));
        assert!(output.contains(&history.title));
        assert!(output.contains(&history.summary));
        for limitation in &history.limitations {
            assert!(output.contains(limitation));
        }
    }
    let mut scan = report();
    scan.findings.clear();
    let mut history = suspect_history(SuspectPageHistoryCase::Active);
    history.database = Some("shop\n```\n<img src=x> [link](javascript:test)\u{1b}[31m".into());
    let original = serde_json::to_value(&history).unwrap();
    scan.suspect_pages = Some(Box::new(history));
    let output = markdown_report(&scan);
    let opening = output.lines().find(|line| line.starts_with("````") && line.ends_with("text")).unwrap();
    let fence = opening.strip_suffix("text").unwrap();
    assert_eq!(output.lines().last(), Some(fence));
    assert!(output.contains("<img src=x>"), "native labels are literal content inside the enclosing text fence");
    assert!(!output.contains('\u{1b}'));
    assert_eq!(serde_json::to_value(scan.suspect_pages.as_ref().unwrap()).unwrap(), original);
}

#[test]
fn cli_error_documents_add_only_the_rule_to_a_located_error() {
    use culprit_core::telemetry::DeliveryProblem;

    let plain = DeliveryProblem::Transport.error();
    let located = culprit_core::locate_error!(plain.clone(), "delivery.operation.deadline");
    for format in [Format::Json, Format::Text] {
        let out = Out { format, color: false };
        let render = |error| {
            let mut bytes = vec![];
            out.write_error(&mut bytes, error, false);
            String::from_utf8(bytes).unwrap()
        };
        let without = render(&plain);
        let with = render(&located);
        if format == Format::Json {
            assert_eq!(with.replace("    \"locator\": \"delivery.operation.deadline\",\n", ""), without);
            let document: Value = serde_json::from_str(&with).unwrap();
            assert_eq!(document["error"]["locator"], "delivery.operation.deadline");
        } else {
            assert_eq!(with, format!("{without}Rule: delivery.operation.deadline\n"));
        }
    }
}

#[test]
fn service_text_and_json_show_the_storage_code_without_private_detail() {
    let path = std::env::current_exe().unwrap().join("private-service-directory-canary");
    let error = culprit_collector::outbox::Outbox::create(
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        &path,
        Default::default(),
    )
    .err()
    .unwrap();
    let code = std::fs::create_dir(&path).unwrap_err().raw_os_error().unwrap();
    for (format, expected) in [(Format::Text, format!("OS error {code}")), (Format::Json, format!("\"os\": {code}"))] {
        let out = Out { format, color: false };
        let mut bytes = Vec::new();
        out.write_error(&mut bytes, &error, false);
        let output = String::from_utf8(bytes).unwrap();
        assert!(output.contains(&expected), "{output}");
        assert!(!output.contains("private-service-directory-canary"));
        assert!(!output.contains("System detail"));
    }
}

#[test]
fn native_detail_is_only_in_immediate_text_error_output() {
    use culprit_core::error::{DatabaseCode, DatabaseFailure};
    let error = Error::database(
        culprit_core::ErrorCode::QueryFailed,
        DatabaseFailure::Syntax,
        DatabaseCode::sql_state("42601"),
    )
    .attach_native_detail("private-driver-canary \u{1b}[3m".into());
    for (format, immediate_operation, expected_detail) in [
        (Format::Json, false, false),
        (Format::Json, true, false),
        (Format::Text, false, false),
        (Format::Text, true, true),
    ] {
        let out = Out { format, color: false };
        let mut bytes = vec![];
        out.write_error(&mut bytes, &error, immediate_operation);
        let output = String::from_utf8(bytes).unwrap();
        assert_eq!(output.contains("private-driver-canary"), expected_detail);
        assert!(!output.contains('\u{1b}'));
    }
}

#[test]
fn cli_error_diagnostics_render_a_typed_retry_delay() {
    let error = Error::internal("unchanged")
        .with_class(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(23) }));
    assert_eq!(
        error_fields(json!(error), &error)["class"],
        json!({"http":{"kind":"throttled","retry_after_seconds":23}})
    );
    let lines: Vec<_> = diagnostic_lines(error.diagnostic()).collect();
    assert_eq!(lines, ["Failure class: http.throttled", "Retry after 23.0 s."]);
}

#[test]
fn report_json_has_one_version_and_shape_with_or_without_a_saved_path() {
    let report: Report = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let scanned = serde_json::to_value(report_json(&report, Some(Path::new("fixture.json")))).unwrap();
    let mut analyzed = serde_json::to_value(report_json(&report, None)).unwrap();
    assert_eq!(analyzed["schema_version"], 1);
    assert!(analyzed["snapshot"].is_object());
    assert!(analyzed["findings"].is_array());
    analyzed["report_path"] = json!("fixture.json");
    assert_eq!(analyzed, scanned);
}
