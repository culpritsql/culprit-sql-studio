use super::*;
use culprit_model::presentation::section::Section;
use std::collections::BTreeSet;

fn report() -> Report {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"))
        .expect("fixture");
    serde_json::from_str(&text).expect("report")
}

// The shared human formatter includes native families that the demo cannot populate all at once.
fn human_scan_section_keys() -> BTreeSet<&'static str> {
    let source = include_str!("mod.rs");
    let (_, renderer) = source.split_once("fn native_scan_sections(").expect("scan renderer");
    let (body, _) = renderer.split_once("\n}").expect("end of renderer");
    for signature in ["fn scan_text(", "fn markdown_report("] {
        let (_, renderer) = source.split_once(signature).unwrap();
        let body = renderer.split("fn ").next().unwrap();
        assert!(body.contains("native_scan_sections("));
        assert!(body.contains("ReportSections::prepared("));
    }
    let mut keys: BTreeSet<_> = body
        .lines()
        .flat_map(|line| line.split("observations::").skip(1))
        .map(|call| {
            let formatter = call.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap();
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
        .collect();
    assert!(keys.remove("query_history_fragment"));
    keys.extend(["sections", "job_section", "runtime_fragments", "query_wait_fragments"]);
    keys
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
        "sections",
        "job_section",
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
    assert_section_keys("shared human scan", &expected, human_scan_section_keys());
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
    let (source, records) = culprit_core::evidence::test_support::performance_counter_evidence(
        culprit_core::evidence::test_support::PerformanceCounterCase::Exact,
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
    let shared = culprit_core::analysis::performance_counters::explain_source_in(
        &source,
        coverage,
        &observations,
        true,
        culprit_core::EngineAccess::admitted(
            culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap(),
        ),
    )
    .unwrap();
    let selected = culprit_core::analysis::performance_counters::unavailable(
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

use culprit_core::evidence::test_support::suspect_page_history_section as suspect_history;

#[test]
fn public_section_headers_withhold_the_original_database_address_and_preserve_the_admitted_source() {
    let scan: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/report-sections/mssql-agent-and-suspect-pages.report.json"
    )))
    .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&scan, &roster).unwrap();
    let published = disclosure::report(&admitted).unwrap();
    let output = serde_json::to_value(report_json(&published, None)).unwrap();
    let golden: Value = serde_json::from_str(include_str!("../../tests/said/sections.json")).unwrap();
    assert_eq!(json!({ "sections": output["sections"], "job_section": output["job_section"] }), golden);
    let original = serde_json::to_value(&scan).unwrap();
    for path in ["/sections/0", "/job_section"] {
        let mut expected = original.pointer(path).unwrap().clone();
        let database = &mut expected["header"]["provenance"]["database"];
        assert_eq!(database["location"]["host"], "agent.example");
        *database = serde_json::Value::Null;
        assert_eq!(output.pointer(path), Some(&expected));
    }
}

#[test]
fn compact_scan_history_stays_visible_without_an_event_finding_or_private_original_proof() {
    use culprit_core::evidence::test_support::SuspectPageHistoryCase;
    for case in SuspectPageHistoryCase::ALL {
        let mut scan = report();
        scan.findings.clear();
        let mut history = suspect_history(case);
        history.header.provenance = culprit_model::SectionProvenance {
            engine: scan.snapshot.server.engine.clone(),
            scan_id: Some(scan.snapshot.id.clone()),
            database: scan.snapshot.identity.clone(),
            taken_at: culprit_core::UtcInstant::parse(&scan.snapshot.taken_at).unwrap(),
        };
        assert!(history.header.provenance.database.is_some());
        let original = serde_json::to_value(&history).unwrap();
        scan.sections = Some(vec![history.clone()]);
        let roster = culprit_portable_roster::builtin_roster();
        let admitted = culprit_workspace::resolve_report(&scan, &roster).unwrap();
        let published = disclosure::report(&admitted).unwrap();
        let output = serde_json::to_value(report_json(&published, Some(Path::new("saved-report.json")))).unwrap();
        assert_eq!(output["report_path"], "saved-report.json");
        let shown = &output["sections"][0];
        assert!(output["findings"].as_array().unwrap().is_empty());
        case.assert_public_section(shown, true);
        let text = |id| {
            shown["body"]["values"].as_array().unwrap().iter().find(|value| value["key"] == id).unwrap()["cell"]["text"]
                ["text"]
                .clone()
        };
        for key in ["observed_from", "observed_until"] {
            assert_eq!(text(key), history.text(key).unwrap().to_string());
        }
        assert!(shown["header"]["provenance"]["database"].is_null());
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
        assert_eq!(serde_json::to_value(&scan.sections.as_ref().unwrap()[0]).unwrap(), original);
    }
}

#[test]
fn markdown_scan_preserves_historical_counts_and_limits_as_bounded_text_without_an_event_finding() {
    use culprit_core::evidence::test_support::SuspectPageHistoryCase;
    for case in SuspectPageHistoryCase::ALL {
        let mut scan = report();
        scan.findings.clear();
        let history = suspect_history(case);
        let expected = Section::Generic(&history).text();
        scan.sections = Some(vec![history.clone()]);
        let output = markdown_report(&scan);
        assert!(output.contains(&expected));
        assert!(output.contains(&history.header.title.to_string()));
        assert!(output.contains(&history.body.summary.as_ref().unwrap().to_string()));
        for limitation in &history.header.limitations {
            assert!(output.contains(&limitation.to_string()));
        }
    }
    let mut scan = report();
    scan.findings.clear();
    let mut history = suspect_history(SuspectPageHistoryCase::Active);
    history.body.values.iter_mut().find(|value| value.key == "database").unwrap().cell =
        culprit_core::SectionCell::Text { text: "shop\n```\n<img src=x> [link](javascript:test)\u{1b}[31m".into() };
    let original = serde_json::to_value(&history).unwrap();
    scan.sections = Some(vec![history]);
    let output = markdown_report(&scan);
    let opening = output.lines().find(|line| line.starts_with("````") && line.ends_with("text")).unwrap();
    let fence = opening.strip_suffix("text").unwrap();
    assert_eq!(output.lines().last(), Some(fence));
    assert!(output.contains("<img src=x>"), "native labels are literal content inside the enclosing text fence");
    assert!(!output.contains('\u{1b}'));
    assert_eq!(serde_json::to_value(&scan.sections.as_ref().unwrap()[0]).unwrap(), original);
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
    let error = culprit_collector_host::outbox::Outbox::create(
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
