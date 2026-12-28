use super::*;
use crate::capture_fixtures::Recovery;
use crate::capture_fixtures::compilation_definitions::compilation_definition_evidence_cases;
use culprit_core::telemetry::*;
use culprit_model::i18n::ReportText;
use culprit_model::{coverage::SourceOutcome, plan::digest, t};
use culprit_mssql::{
    own_reports::query_compilation::text as compilation, presentation::CompilationReport,
    query_store::compilation::report::evidence::BoundCompilation,
};
use culprit_protocol::captured_snapshot::history::definitions::{QueryDefinitionEvidence, ReferencedQueryDefinition};
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedStreamRows};
use culprit_protocol::{DiagnosticEvidenceRef, TelemetryStream};

fn report_for(name: &str, missing_definition: bool) -> CompilationReport {
    let case = compilation_definition_evidence_cases().into_iter().find(|case| case.name == name).unwrap();
    let context = case.current.0.snapshot_read_context().unwrap();
    let SourceObservation::Snapshot { snapshot, .. } = &case.current.0.observation else { panic!() };
    let coverage = &snapshot.sources[0];
    let outcome = SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    };
    let observations = case
        .current
        .1
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    let (source, records) = case.definitions.unwrap();
    let recovery =
        Recovery::capture("unit:compiler-renderer", &digest(b"schema"), source.clone(), records.clone(), 970_000);
    let definitions = if missing_definition {
        vec![]
    } else {
        records
            .iter()
            .enumerate()
            .map(|(index, record)| {
                let TelemetryRecord::QueryDefinition(definition) = record else { panic!() };
                let row = ExportedRecord::new(&source, &recovery.manifest.capture, record.clone()).unwrap();
                ReferencedQueryDefinition {
                    reference: DiagnosticEvidenceRef::from_export(
                        &source,
                        &recovery.manifest.capture_manifest_sha256,
                        &row,
                        index as u32,
                    )
                    .unwrap(),
                    definition,
                }
            })
            .collect()
    };
    let read = CapturedReadRef::new(
        &source,
        recovery.manifest.capture.clone(),
        recovery.manifest.capture_manifest_sha256.clone(),
        vec![CapturedStreamRows { stream: TelemetryStream::QueryDefinitions, rows: records.len() as u32 }],
    )
    .unwrap();
    BoundCompilation::bind(
        Some(&context),
        observations.into_iter(),
        Some(&outcome),
        Some(QueryDefinitionEvidence {
            source: &source,
            read: &read,
            rows: &definitions,
            selected_rows: records.len() as u32,
            read_complete: !missing_definition,
        }),
    )
    .unwrap()
    .qualify(culprit_model::engine_access::EngineAccess::admitted(
        culprit_portable_roster::builtin_roster().require(&source.target.engine()).unwrap(),
    ))
    .unwrap()
    .explain(None)
    .unwrap()
}

#[test]
fn compiler_text_and_json_keep_measured_footprints_qualified_statement_and_exact_counts() {
    let report = report_for("matched", false);
    let text = compilation(&report);
    assert!(text.contains("original_compile_input"));
    assert!(!text.contains("81724"));
    assert!(text.contains(&t!("common.metric.compile_memory_last")));
    for metric in &report.entries[0].metrics {
        if let Some(value) = &metric.text {
            assert!(text.contains(&format!("{}: {value}", metric.label)), "missing metric {}", metric.key);
        }
    }
    for qualification in &report.limitations {
        assert!(text.contains(qualification.as_str()), "missing {qualification}: {text}");
    }
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["entries"][0]["statement"]["binding"], "matched");
    assert_eq!(json["entries"][0]["statement"]["origin"], "application");
    assert!(json["entries"][0].get("current_compiler").is_none());
    let large = report_for("native_large_count", false);
    assert!(compilation(&large).contains("9007199254740993"));
    assert!(large.entries[0].metrics.iter().any(|metric| metric.text.as_deref() == Some("9007199254740993")));
}

#[test]
fn a_long_native_field_does_not_hide_later_facts_or_expand_the_observation_limit() {
    let mut report = report_for("matched", false);
    let original = report.entries[0].clone();
    report.entries = (0..crate::presentation::text::BRIEF_FINDING_LIMIT + 1)
        .map(|index| {
            let mut entry = original.clone();
            entry.title = format!("bounded-native-observation-{index}");
            entry.explanation = ReportText::display_only("界".repeat(OBSERVATION_DETAIL_CHARS + 1));
            entry
        })
        .collect();
    let text = compilation(&report);
    assert!(text.contains(&format!("{}…", "界".repeat(OBSERVATION_DETAIL_CHARS))));
    assert!(!text.contains(&"界".repeat(OBSERVATION_DETAIL_CHARS + 1)));
    assert!(text.contains(&t!("common.metric.compile_memory_last")));
    assert!(text.contains(original.verify.as_str()));
    assert!(text.contains("bounded-native-observation-2"));
    assert!(!text.contains("bounded-native-observation-3"));
}

#[test]
fn missing_definition_authority_and_archive_rows_never_hide_their_qualifications_or_show_borrowed_sql() {
    for (case, missing) in [("missing_namespace", false), ("matched", true)] {
        let report = report_for(case, missing);
        let text = compilation(&report);
        assert!(!text.contains("original_compile_input"));
        assert!(report.entries[0].statement.as_ref().unwrap().preview.is_none());
        for qualification in &report.limitations {
            assert!(text.contains(qualification.as_str()), "{case}: missing {qualification}: {text}");
        }
        assert!(text.contains(&t!(
            "evidence.cli.compilation.definition_counts",
            selected = "1",
            observed = if missing { "0" } else { "1" }
        )));
        if missing {
            assert!(!report.definition_read.as_ref().unwrap().read_complete);
            assert!(text.contains(&t!("view.compilation.statement.limit.partial")));
        }
    }
}
