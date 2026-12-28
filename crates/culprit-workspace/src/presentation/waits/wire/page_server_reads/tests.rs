use super::*;
use crate::capture_fixtures::MssqlFact;
use crate::reports::fixtures::{ReportFixture, set_section};
use culprit_check_kit::own_waits::{OwnWaits as _, WaitReportContext};
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{
    CaptureIdentity,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::{PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_mssql::{own_reports::page_server_reads::capture_shown, presentation::QueryStoreStatementExplanation};
use culprit_mssql_portable::reports::compilation::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
};
use culprit_mssql_portable::reports::page_reads::{
    PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary,
};
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedStreamRows};

const ENTRY_LIMIT: usize = 5;

fn data(count: usize) -> Box<Report> {
    let mut data: Box<Report> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    set_section!(data, Mssql::PageServerReads, None);
    let workload = data.snapshot.workload.as_mut().unwrap();
    workload.source = "private-source-password-canary".into();
    workload.queries.truncate(1);
    let query = &mut workload.queries[0];
    query.id = "private-query-display-canary".into();
    query.text = "SELECT 'private-sql-password-canary'".into();
    let native_query = NativeQueryIdentity {
        query_id: "42".into(),
        qualifiers: [("private".into(), "private-query-qualifier-canary".into())].into(),
    };
    query.native_identity = Some(native_query.clone());
    let prototype = query.plans[0].clone();
    query.plans = (0..count)
        .map(|index| {
            let mut plan = prototype.clone();
            plan.id = (index + 4).to_string();
            plan.native_identity = Some(NativePlanIdentity {
                plan_id: plan.id.clone(),
                query: native_query.clone(),
                qualifiers: [("private".into(), "private-plan-qualifier-canary".into())].into(),
            });
            plan.page_server_reads = Some(Box::new(PageServerReadSummary::NativeFragment {
                native: Some(
                    NativeIdentity::new(format!("private-row-canary-{index}"))
                        .qualified("plan_id", &plan.id)
                        .qualified("private", "private-native-scope-canary"),
                ),
                executions: "9007199254740993".into(),
                statistics: Box::new(PageServerReadStatistics {
                    availability: PageServerReadAvailability::Available,
                    average_pages: Some(12.5),
                    last_pages: Some("9007199254740993".into()),
                    minimum_pages: Some("0".into()),
                    maximum_pages: None,
                    standard_deviation_pages: None,
                }),
            }));
            plan
        })
        .collect();
    data.snapshot.sources = vec![SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::query_store::QUERY_STORE.id)
            .expect("a valid source identifier"),
        state: SourceState::Partial,
        reason: Some(culprit_model::LocalizedText::engine("private-native-error-canary")),
    }];
    data
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}

fn compact(data: &Report) -> Value {
    let sections: Vec<_> = data.sections.engine_reports().cloned().collect();
    let context = WaitReportContext { scan_id: &data.snapshot.id, policy: redacted_policy(), sections: &sections };
    let mut response = json!({});
    for (key, value) in MssqlFact::beside_reports(&data.snapshot, &context).unwrap() {
        if key.starts_with("page_server_reads") {
            response[key] = value;
        }
    }
    response
}

#[test]
fn compact_output_reanalyzes_raw_facts_bounds_entries_and_keeps_exact_text_without_numeric_placeholders() {
    let data = data(8);
    let value = super::render_redacted_fixture_report(&data).unwrap();
    let view = &value["page_server_reads"];
    assert_eq!(view["entries_retained"], 8);
    assert_eq!(view["observed_rows"], 8);
    assert_eq!(view["entries_presented"], ENTRY_LIMIT);
    assert_eq!(view["entries_limited"], true);
    assert_eq!(view["partial"], true);
    assert_eq!(view["read_complete"], false);
    assert!(view["selected_rows"].is_null(), "scan history does not invent a selected archive-row count");
    assert_eq!(view["entries"][0]["executions"], "9007199254740993");
    let metrics = view["entries"][0]["metrics"].as_array().unwrap();
    assert!(metrics.iter().any(|metric| metric["text"] == "9007199254740993"));
    assert!(
        metrics.iter().all(|metric| metric.get("value").is_none()),
        "generic Metric.value placeholders are not native counts"
    );
    assert_ne!(view["entries"][0]["reference"], view["entries"][1]["reference"]);
    let encoded = serde_json::to_string(view).unwrap();
    for private in [
        "private-source",
        "private-query",
        "private-plan",
        "private-row",
        "private-native",
        "private-sql",
        "sql_handle",
        "qualifiers",
        "manifest_sha256",
        "payload_sha256",
    ] {
        assert!(!encoded.contains(private), "{private}");
    }
    assert!(encoded.len() < 20_000);
}

#[test]
fn entry_references_are_historical_and_capture_specific_without_native_proof_disclosure() {
    let mut data = data(1);
    let first = compact(&data);
    assert_eq!(first, compact(&data));
    let reference = first["page_server_reads"]["entries"][0]["reference"].clone();
    assert_eq!(reference.as_str().unwrap().len(), 64);
    data.snapshot.id = "a-different-original-scan".into();
    assert_ne!(reference, compact(&data)["page_server_reads"]["entries"][0]["reference"]);
}

#[test]
fn native_null_zero_and_non_applicability_do_not_change_the_original_read_outcome_or_become_equivalent() {
    let mut data = data(1);
    data.snapshot.sources[0].state = SourceState::Collected;
    for (availability, last, metric_count) in [
        (PageServerReadAvailability::Available, None, 5),
        (PageServerReadAvailability::Available, Some("0"), 5),
        (PageServerReadAvailability::NotApplicable, None, 0),
    ] {
        let PageServerReadSummary::NativeFragment { statistics, .. } =
            data.snapshot.workload.as_mut().unwrap().queries[0].plans[0].page_server_reads.as_mut().unwrap().as_mut()
        else {
            panic!()
        };
        **statistics =
            PageServerReadStatistics { availability, last_pages: last.map(Into::into), ..Default::default() };
        let value = compact(&data);
        let view = &value["page_server_reads"];
        assert_eq!(view["read_complete"], true);
        assert_eq!(view["partial"], false);
        let metrics = view["entries"][0]["metrics"].as_array().unwrap();
        assert_eq!(metrics.len(), metric_count);
        if availability == PageServerReadAvailability::Available {
            let metric = metrics.iter().find(|metric| metric["key"] == "view.page_server_reads.metric.last").unwrap();
            let expected =
                last.map(str::to_owned).unwrap_or_else(|| culprit_model::t!("view.page_server_reads.unknown"));
            assert_eq!(metric["text"], expected);
        }
    }
}

#[test]
fn stale_derived_report_cannot_replace_missing_or_invalid_native_facts() {
    let mut data = data(1);
    let mut stale = culprit_mssql::own_reports::page_server_reads::explain(&data.snapshot, &data.snapshot.sources)
        .unwrap()
        .unwrap();
    stale.summary = "STALE-PRIVATE-DERIVED-CANARY".into();
    data.put_engine_fixture(culprit_mssql::own_reports::MssqlReport::PageServerReads(Box::new(stale)));
    let PageServerReadSummary::NativeFragment { statistics, .. } =
        data.snapshot.workload.as_mut().unwrap().queries[0].plans[0].page_server_reads.as_mut().unwrap().as_mut()
    else {
        panic!()
    };
    statistics.last_pages = Some("-1".into());
    let value = compact(&data);
    assert!(value.get("page_server_reads").is_none());
    assert_eq!(value["page_server_reads_unavailable"]["raw_evidence_present"], true);
    assert!(!serde_json::to_string(&value).unwrap().contains("STALE-PRIVATE"));
    data.snapshot.workload.as_mut().unwrap().queries[0].plans[0].page_server_reads = None;
    let value = compact(&data);
    assert_eq!(value["page_server_reads_unavailable"]["raw_evidence_present"], false);
    assert!(value.get("page_server_reads").is_none());
}

#[test]
fn sharing_then_reanalysis_preserves_exact_facts_and_an_invalid_body_marker_without_leaking_native_metadata() {
    let mut data = data(1);
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::resolve_snapshot(&data.snapshot, &roster).unwrap();
    data.snapshot = culprit_core::redact::redact_snapshot_in(&admitted).unwrap();
    let value = compact(&data);
    assert_eq!(value["page_server_reads"]["entries"][0]["executions"], "9007199254740993");
    assert!(!serde_json::to_string(&value).unwrap().contains("private-"));
    let PageServerReadSummary::NativeFragment { statistics, .. } =
        data.snapshot.workload.as_mut().unwrap().queries[0].plans[0].page_server_reads.as_mut().unwrap().as_mut()
    else {
        panic!()
    };
    statistics.last_pages = Some("-1".into());
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::resolve_snapshot(&data.snapshot, &roster).unwrap();
    data.snapshot = culprit_core::redact::redact_snapshot_in(&admitted).unwrap();
    set_section!(data, Mssql::PageServerReads, None);
    let value = compact(&data);
    assert!(value.get("page_server_reads").is_none());
    assert_eq!(value["page_server_reads_unavailable"]["raw_evidence_present"], false);
    assert_eq!(value["page_server_reads_unavailable"]["read_complete"], false);
}

#[test]
fn unrelated_query_store_gaps_do_not_create_a_page_server_measurement_or_unavailable_claim() {
    let mut data = data(1);
    data.snapshot.workload.as_mut().unwrap().queries[0].plans[0].page_server_reads = None;
    assert_eq!(compact(&data), json!({}));
}

#[test]
fn an_absent_original_definition_carrier_is_a_gap_and_never_stale_derived_sql_authority() {
    let mut data = data(1);
    let mut stale = culprit_mssql::own_reports::page_server_reads::explain(&data.snapshot, &data.snapshot.sources)
        .unwrap()
        .unwrap();
    stale.definition_read = Some(Box::new(QueryStoreDefinitionRead {
        namespace: QueryStoreDefinitionNamespace::Matched,
        selected_rows: 1,
        observed_rows: 1,
        read_complete: true,
    }));
    stale.entries[0].statement = Some(Box::new(QueryStoreStatementExplanation {
        binding: QueryStoreStatementBinding::Matched,
        definition: None,
        origin: StatementOrigin::CulpritMonitoring,
        monitoring_template_id: Some(digest(b"private-stale-template-canary")),
        preview: Some("SELECT 'private-stale-statement-canary'".into()),
        preview_truncated: false,
        unavailable: None,
        unavailable_explanation: None,
        explanation: culprit_model::i18n::ReportText::display_only("private-stale-binding-canary"),
    }));
    data.put_engine_fixture(culprit_mssql::own_reports::MssqlReport::PageServerReads(Box::new(stale)));
    let value = compact(&data);
    let view = &value["page_server_reads"];
    assert_eq!(view["definition_evidence_unavailable"], true);
    assert!(view["definition_read"].is_null());
    assert!(view["entries"][0]["statement_binding"].is_null());
    assert_eq!(view["entries"][0]["executions"], "9007199254740993");
    let encoded = serde_json::to_string(&value).unwrap();
    for secret in [
        "private-stale-statement",
        "private-stale-template",
        "private-stale-binding",
        "monitoring_template_id",
        "preview",
    ] {
        assert!(!encoded.contains(secret), "{secret}");
    }
}

#[test]
fn captured_transport_keeps_the_binders_typed_statement_and_bounded_preview_without_reinterpreting_namespace() {
    let data = data(1);
    let mut report = culprit_mssql::own_reports::page_server_reads::explain(&data.snapshot, &data.snapshot.sources)
        .unwrap()
        .unwrap();
    let read = CapturedReadRef {
        capture: CaptureIdentity { observation_id: "original-bounded-capture".into(), revision: None },
        manifest_sha256: digest(b"original-manifest").into(),
        source_sha256: digest(b"original-source").into(),
        streams: vec![CapturedStreamRows { stream: TelemetryStream::QueryRuntime, rows: 1 }],
    };
    report.definition_read = Some(Box::new(QueryStoreDefinitionRead {
        namespace: QueryStoreDefinitionNamespace::Unverified,
        selected_rows: 1,
        observed_rows: 1,
        read_complete: true,
    }));
    let preview = format!("SELECT [{}", "界".repeat(504));
    assert_eq!(preview.chars().count(), 512);
    report.entries[0].statement = Some(Box::new(QueryStoreStatementExplanation {
        binding: QueryStoreStatementBinding::Captured,
        definition: None,
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        preview: Some(preview.clone()),
        preview_truncated: true,
        unavailable: None,
        unavailable_explanation: None,
        explanation: culprit_model::i18n::ReportText::display_only(""),
    }));
    let value = capture_shown(&report, &read, None).unwrap();
    assert_eq!(value["definition_read"]["namespace"], "unverified");
    assert_eq!(value["entries"][0]["statement_binding"], "captured");
    assert_eq!(value["entries"][0]["sql_preview"], preview);
    assert_eq!(value["entries"][0]["sql_preview_truncated"], true);
    assert_eq!(value["entries"][0]["executions"], "9007199254740993");
    assert!(!serde_json::to_string(&value).unwrap().contains("manifest_sha256"));
    let redacted = capture_shown(&report, &read, Some(redacted_policy())).unwrap();
    assert!(redacted["definition_read"].is_null());
    assert!(redacted["entries"][0]["sql_preview"].is_null());
    assert_eq!(redacted["entries"][0]["executions"], "9007199254740993");
    let statement = report.entries[0].statement.as_mut().unwrap();
    statement.binding = QueryStoreStatementBinding::IdentityUnavailable;
    statement.preview = None;
    statement.preview_truncated = false;
    statement.unavailable = Some(PayloadUnavailable::NotCollected);
    let value = capture_shown(&report, &read, None).unwrap();
    assert_eq!(value["entries"][0]["statement_binding"], "identity-unavailable");
    assert!(value["entries"][0]["sql_preview"].is_null());
    assert_eq!(value["entries"][0]["sql_preview_truncated"], false);
}
