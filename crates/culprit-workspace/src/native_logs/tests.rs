use super::*;
use culprit_core::facts::{EngineFact, PostgresFact};
use culprit_model::plan::DefinitionPayload;
use culprit_model::{
    coverage::SourceState,
    plan::{NativeLogLimits, NativeLogProblem, digest},
    t,
};
use culprit_postgres_knowledge::native_failures::log::PostgresLogFailuresSnapshot;
use culprit_postgres_portable::failure_kind::PostgresFailureKind;
use serde_json::{Value, json};
use std::io::Write;

fn pg(analysis: &NativeLogAnalysis) -> &PostgresLogFailuresSnapshot {
    let EngineFact::Postgres(PostgresFact::LogFailures(ev)) = &analysis.evidence else { panic!("PG format") };
    ev
}

fn record(code: &str) -> Value {
    json!({
        "timestamp":"2020-01-01 01:02:03.123 UTC", "state_code":code, "error_severity":"ERROR",
        "dbname":"foreign-db", "pid":539, "session_id":"5e0be100.21b", "session_start":"2020-01-01 00:00:00 UTC", "line_num":7,
        "query_id":-9007199254740993_i64,"message":"private-error-token","detail":"private-detail-token",
        "context":"private-context-token","user":"private-user-token","remote_host":"private-host-token",
        "application_name":"private-app-token","statement":"SELECT 'private-sql-token' FROM items WHERE id=42"
    })
}
fn input(records: &[Value]) -> Vec<u8> {
    records.iter().map(Value::to_string).collect::<Vec<_>>().join("\n").into_bytes()
}
fn analyze(input: &[u8]) -> NativeLogAnalysis {
    analyze_bytes(input, NativeLogFormat::PostgresJson, NativeLogLimits::default()).unwrap()
}

#[test]
fn supplied_native_records_use_the_same_pure_view_and_omit_private_values_without_database_ownership() {
    let bytes = input(&[record("53200"), record("57014")]);
    let analysis = analyze(&bytes);
    assert!(analysis.is_read_complete());
    assert!(pg(&analysis).resource.is_none());
    assert_eq!(analysis.input.sha256, digest(&bytes));
    assert_eq!(analysis.input.bytes, bytes.len() as u64);
    assert_eq!(pg(&analysis).observations.len(), 2);
    assert_eq!(
        analysis.report,
        culprit_core::analysis::native_failures::explain(&analysis.evidence, Some(&analysis.source)).unwrap()
    );
    let row = &pg(&analysis).observations[0];
    assert_eq!(row.database.as_deref(), Some("foreign-db"));
    assert_eq!(row.query_id.as_deref(), Some("-9007199254740993"));
    assert_eq!(row.timestamp_utc.as_deref(), Some("2020-01-01T01:02:03.123000000Z"));
    assert_ne!(
        row.timestamp_utc.as_deref(),
        Some(pg(&analysis).observed_from.as_str()),
        "capture and event clocks are independent"
    );
    assert!(matches!(row.statement, DefinitionPayload::Available { .. }));
    assert_eq!(analysis.report.entries[1].title, t!("view.native_failures.postgres.canceled.title"));
    let serialized = serde_json::to_string(&analysis).unwrap();
    for private in [
        "private-error",
        "private-detail",
        "private-context",
        "private-user",
        "private-host",
        "private-app",
        "private-sql",
    ] {
        assert!(!serialized.contains(private), "{private}");
    }
}

#[test]
fn log_publication_keeps_native_edges_and_numeric_context_but_never_native_diagnostics_or_database_labels() {
    use culprit_model::AdviceDisclosure;
    let mut row = record("40P01");
    row["timestamp"] = json!("private-timestamp");
    row["session_start"] = json!("private-start");
    row["error_severity"] = json!("private-severity");
    row["backend_type"] = json!("private-engine");
    row["detail"] = json!(
        "Process 539 waits for ShareLock on private-resource; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 2; blocked by process 539."
    );
    row["context"] = json!(r#"while updating tuple (0,1) in relation "private_database.public.orders""#);
    let analysis = analyze(&input(&[row]));
    let roster = culprit_portable_roster::builtin_roster();
    let (original, _) = prepare_presentation(analysis.clone(), &roster, AdviceDisclosure::Granted).unwrap();
    assert_eq!(original, analysis);
    let native = &pg(&original).observations[0];
    assert_eq!(native.database.as_deref(), Some("foreign-db"));
    let raw = &native.deadlock.as_ref().unwrap().resources[0];
    assert_eq!(raw.native_id, "private-resource");
    assert_eq!(raw.relation.as_deref(), Some("private_database.public.orders"));

    let (shared, _) = prepare_presentation(analysis, &roster, AdviceDisclosure::Redacted).unwrap();
    assert_eq!(shared.input, original.input);
    assert_eq!(shared.report, original.report);
    assert!(shared.evidence.is_valid_native_failures_read());
    let row = &pg(&shared).observations[0];
    assert_eq!(row.query_id, native.query_id);
    assert_eq!(row.timestamp_utc, None);
    assert_eq!(row.database, None);
    let edges = &row.deadlock.as_ref().unwrap().resources;
    assert_eq!(edges.len(), 2);
    assert_eq!((&edges[0].waiter, &edges[0].holder), (&raw.waiter, &raw.holder));
    assert_eq!(edges[0].relation.as_deref(), Some("private_database.public.orders"));
    assert_eq!(edges[1].kind, "transaction");
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("private-") && !wire.contains("foreign-db"), "{wire}");
    let (replay, _) = prepare_presentation(shared.clone(), &roster, AdviceDisclosure::Redacted).unwrap();
    assert_eq!(replay, shared);
}

#[test]
fn malformed_records_keep_prior_and_later_conditions_with_explicit_source_partial() {
    let first = record("53200").to_string();
    let mut recycled = record("57014");
    recycled["session_id"] = json!("5e0bf100.21b");
    recycled["session_start"] = json!("2020-01-01 02:00:00 UTC");
    recycled["message"] = json!("canceling statement due to statement timeout");
    let bytes = format!("{first}\n{{broken\n{recycled}").into_bytes();
    let analysis = analyze(&bytes);
    assert!(!analysis.is_read_complete());
    assert_eq!(analysis.source.state, SourceState::Partial);
    assert_eq!(analysis.records_examined, 3);
    assert_eq!(pg(&analysis).observations.iter().map(|r| r.position).collect::<Vec<_>>(), [0, 2]);
    assert_eq!(analysis.issues[0].position, 1);
    assert_eq!(analysis.issues[0].problem, NativeLogProblem::MalformedRecord);
    let second = &pg(&analysis).observations[1];
    assert_eq!(second.kind(), PostgresFailureKind::QueryCanceled);
    assert_eq!(second.process_id.as_deref(), Some("539"));
    assert_eq!(second.session_id.as_deref(), Some("5e0bf100.21b"));
    assert!(pg(&analysis).resource.is_none(), "reused PIDs and native database names do not establish a feed/resource");
}

#[test]
fn equal_rows_and_unqualified_clocks_preserve_native_context_without_incident_deduplication() {
    let mut native = record("53200");
    native["timestamp"] = json!("2020-01-01 01:02:03 EET");
    let analysis = analyze(&input(&[native.clone(), native]));
    assert_eq!(pg(&analysis).observations.len(), 2);
    assert_eq!(analysis.report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [0, 1]);
    assert!(
        analysis.report.limitations.iter().any(|text| text.as_str() == t!("view.native_failures.postgres.limit.clock"))
    );
    for row in &pg(&analysis).observations {
        assert!(row.timestamp_utc.is_none());
        assert_eq!(row.timestamp, "2020-01-01 01:02:03 EET");
    }
}

#[test]
fn native_deadlock_graph_is_explained_without_derived_ids_prose_or_another_participants_statement() {
    let mut row = record("40P01");
    row["detail"] = json!(
        "Process 539 waits for ShareLock on transaction 1; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 2; blocked by process 539.\nProcess 545: SELECT 'private-other-query'"
    );
    let analysis = analyze(&input(&[row]));
    let row = &pg(&analysis).observations[0];
    let graph = row.deadlock.as_ref().unwrap();
    assert_eq!(graph.processes.len(), 2);
    assert!(graph.processes.iter().find(|process| process.process_id == "545").unwrap().statement.is_none());
    assert_eq!(
        analysis.report.entries[0].explanation,
        t!("view.native_failures.postgres.deadlock.graph", pattern = graph.pattern.label())
    );
    assert!(!serde_json::to_string(&analysis).unwrap().contains("private-other-query"));
}

#[test]
fn byte_prefix_and_record_stops_keep_independent_provenance_and_positive_rows() {
    let line = record("53200").to_string();
    let bytes = format!("{line}\n{line}\n").into_bytes();
    let limits =
        NativeLogLimits { input_bytes: line.len() + 2, record_bytes: line.len() + 1, field_bytes: 128, records: 1 };
    let analysis = analyze_bytes(&bytes, NativeLogFormat::PostgresJson, limits).unwrap();
    assert_eq!(pg(&analysis).observations.len(), 1);
    assert!(!analysis.input.complete);
    assert_eq!(analysis.input.limitation, Some(NativeLogProblem::InputLimit));
    assert_eq!(analysis.stopped, Some(NativeLogProblem::RecordLimit));
    assert_eq!(analysis.input.sha256, digest(&bytes[..limits.input_bytes]));
    assert_ne!(analysis.input.sha256, digest(&bytes), "a prefix digest cannot identify the whole artifact");
    assert!(!analysis.is_read_complete());
    assert_eq!(analysis.source.state, SourceState::Partial);
}

#[test]
fn clipped_csv_does_not_publish_a_shortened_native_query_id() {
    let mut fields = [""; 26];
    fields[0] = "2026-11-29 12:00:00 UTC";
    fields[11] = "ERROR";
    fields[12] = "53200";
    fields[25] = "12345";
    let line = fields.join(",");
    let input = format!("{line}\n{line}\n");
    let limits =
        NativeLogLimits { input_bytes: input.len() - 3, record_bytes: line.len() + 1, field_bytes: 32, records: 4 };
    let analysis = analyze_bytes(input.as_bytes(), NativeLogFormat::PostgresCsv, limits).unwrap();
    assert_eq!(analysis.source.state, SourceState::Partial);
    assert!(analysis.issues.is_empty());
    let [row] = pg(&analysis).observations.as_slice() else {
        panic!("only the complete row can identify a query");
    };
    assert_eq!(row.query_id.as_deref(), Some("12345"));
}

#[test]
fn invalid_bytes_and_native_shape_are_partial_instead_of_empty_healthy_evidence() {
    let bad = analyze(&[0xff]);
    assert_eq!(bad.source.state, SourceState::Partial);
    assert_eq!(bad.stopped, Some(NativeLogProblem::InvalidUtf8));
    assert!(!bad.is_read_complete());
    assert!(pg(&bad).observations.is_empty());
    let mut bad_clock = record("53200");
    bad_clock["timestamp"] = json!("x".repeat(65));
    let partial = analyze(&input(&[bad_clock, record("53200")]));
    assert_eq!(partial.issues[0].problem, NativeLogProblem::NativeShape);
    assert_eq!(pg(&partial).observations[0].position, 1);
    assert_eq!(partial.source.state, SourceState::Partial);
    assert!(
        analyze_bytes(&[], NativeLogFormat::PostgresJson, NativeLogLimits { records: 0, ..Default::default() })
            .is_err()
    );
    let empty = analyze(&[]);
    assert_eq!(empty.source.state, SourceState::Empty);
    assert!(empty.is_read_complete());
    assert!(
        empty.report.limitations.iter().any(|text| text.as_str() == t!("view.native_failures.limit.coverage")),
        "complete local empty file proves no native absence"
    );
}

#[test]
fn selected_regular_file_and_supplied_bytes_follow_the_same_safe_parser_and_report() {
    let bytes = input(&[record("53200"), record("25P04")]);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&bytes).unwrap();
    file.flush().unwrap();
    let local = analyze_file(file.path(), NativeLogFormat::PostgresJson, NativeLogLimits::default()).unwrap();
    let supplied = analyze(&bytes);
    assert_eq!(local.input, supplied.input);
    assert_eq!(pg(&local).observations, pg(&supplied).observations);
    assert_eq!(local.report, supplied.report);
    assert!(local.is_read_complete());
    assert!(
        analyze_file(file.path().parent().unwrap(), NativeLogFormat::PostgresJson, NativeLogLimits::default()).is_err()
    );
    #[cfg(unix)]
    assert!(analyze_file(Path::new("/dev/null"), NativeLogFormat::PostgresJson, NativeLogLimits::default()).is_err());
    assert!(!serde_json::to_string(&local).unwrap().contains(&file.path().display().to_string()));
}

#[test]
fn selected_large_file_retains_a_bounded_prefix_without_claiming_native_feed_completeness() {
    let row = record("53200").to_string();
    let mut file = tempfile::NamedTempFile::new().unwrap();
    write!(file, "{row}\n{row}\n").unwrap();
    let limits =
        NativeLogLimits { input_bytes: row.len() + 1, record_bytes: row.len() + 1, field_bytes: 128, records: 1024 };
    let analysis = analyze_file(file.path(), NativeLogFormat::PostgresJson, limits).unwrap();
    assert_eq!(analysis.input.bytes, limits.input_bytes as u64);
    assert_eq!(pg(&analysis).observations.len(), 1);
    assert_eq!(analysis.input.limitation, Some(NativeLogProblem::InputLimit));
    assert_eq!(analysis.source.state, SourceState::Partial);
    assert!(!analysis.is_read_complete());
}

#[test]
fn declared_csv_native_versions_follow_the_public_analysis_route_without_inferred_layout() {
    let mut columns = vec![String::new(); 26];
    for (column, value) in [
        (0, "2020-01-01 01:02:03 UTC"),
        (2, "foreign-db"),
        (3, "539"),
        (5, "5e0be100.21b"),
        (6, "7"),
        (8, "2020-01-01 00:00:00 UTC"),
        (11, "ERROR"),
        (12, "53200"),
        (13, "private-error-token"),
        (19, "SELECT 42"),
        (23, "client backend"),
        (24, "0"),
        (25, "-9007199254740993"),
    ] {
        columns[column] = value.into();
    }
    for (format, length) in [(NativeLogFormat::PostgresCsv13, 24), (NativeLogFormat::PostgresCsv, 26)] {
        let encoded = columns[..length].join(",");
        let analysis = analyze_bytes(encoded.as_bytes(), format, NativeLogLimits::default()).unwrap();
        assert!(analysis.is_read_complete());
        assert_eq!(pg(&analysis).observations.len(), 1);
        let row = &pg(&analysis).observations[0];
        assert_eq!(row.kind(), PostgresFailureKind::AllocationFailure);
        assert_eq!(row.query_id.as_deref(), if length == 26 { Some("-9007199254740993") } else { None });
    }
    let truncated = columns[..24].join(",");
    let analysis =
        analyze_bytes(truncated.as_bytes(), NativeLogFormat::PostgresCsv, NativeLogLimits::default()).unwrap();
    assert_eq!(analysis.source.state, SourceState::Partial);
    assert!(pg(&analysis).observations.is_empty());
    assert_eq!(analysis.issues[0].problem, NativeLogProblem::CsvColumnCount);
}

#[test]
fn supplied_rows_require_ordered_utc_capture_bounds_for_each_owner() {
    use super::ImportedLogRows;
    let start = "2026-01-10T01:00:00Z";
    let end = "2026-01-10T01:00:01Z";
    for (from, until, allowed) in [(start, end, true), (end, start, false), (start, "2026-01-10T02:00:01+01:00", false)]
    {
        for rows in [ImportedLogRows::Mssql(vec![]), ImportedLogRows::Postgres(vec![])] {
            assert!(rows.is_empty());
            assert_eq!(rows.into_evidence("supplied".into(), from.into(), until.into()).is_some(), allowed);
        }
    }
}
