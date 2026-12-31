use super::words::{incident_weight, recorded_failure};
use super::*;
use culprit_model::{
    EngineId, GrammarProfile,
    i18n::Message,
    native_failures::{NativeFailureBatch, NativeFailureEvent},
    plan::{
        ActivityClient, DefinitionPayload, MAX_NATIVE_FAILURE_OBSERVATIONS, PayloadUnavailable, REDACTION_VERSION,
        deadlock::Deadlock,
    },
};
use culprit_yugabyte_portable::{ID, PRIMARY_PRODUCT, PROFILE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// An engine whose log says nothing about a deadlock beside its code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = EngineId, fixed = ID)]
struct NoDeadlock {}

impl OwnDeadlock for NoDeadlock {
    fn product() -> &'static str {
        PRIMARY_PRODUCT.label
    }
    fn grammar() -> &'static GrammarProfile {
        PROFILE.grammar()
    }
    fn read(_: &LogRecord) -> Option<Self> {
        None
    }
    fn fits(&self, _: &LogFailure<Self>) -> bool {
        false
    }
    fn redact(&mut self) {}
    fn redact_for_sharing(&mut self) {}
    fn graph(&self, _: &LogFailure<Self>) -> Deadlock {
        unreachable!("no failure has one")
    }
    fn explanation(&self) -> Message {
        unreachable!("no failure has one")
    }
}

type Failure = LogFailure<NoDeadlock>;

fn native(code: &str) -> Value {
    json!({
        "timestamp": "2026-11-13 12:00:01.123 UTC",
        "user": "app-user", "dbname": "app", "pid": 539,
        "session_id": "6915c000.21b", "session_start": "2026-11-13 11:30:00 UTC", "line_num": 7,
        "vxid": "4/42", "txid": 838, "query_id": -9007199254740993_i64,
        "leader_pid": 0, "backend_type": "client backend", "remote_host": "client.invalid", "remote_port": "54320",
        "error_severity": "ERROR", "state_code": code, "message": "Localized or arbitrary native message",
        "application_name": "shop", "statement": "SELECT value FROM items WHERE id = 42",
    })
}

fn json_batch(records: &[Value]) -> ParsedLogBatch {
    parse(
        &records.iter().map(Value::to_string).collect::<Vec<_>>().join("\n").into_bytes(),
        StructuredFormat::Json,
        NativeLogLimits::default(),
    )
    .expect("bounded JSON payload")
}

fn csv_record(value: &Value) -> String {
    csv_record_for(value, StructuredFormat::Csv)
}

fn csv_record_for(value: &Value, format: StructuredFormat) -> String {
    format
        .columns()
        .iter()
        .map(|field| {
            let text = match value.get(field) {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(text)) => text.clone(),
                Some(value) => value.to_string(),
            };
            if text.contains([',', '"', '\n', '\r']) { format!("\"{}\"", text.replace('"', "\"\"")) } else { text }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn native_codes_drive_condition_meaning_in_both_formats_without_reading_english_prose() {
    for (code, kind) in [
        ("2200H", FailureKind::SequenceLimit),
        ("40001", FailureKind::SerializationFailure),
        ("XX001", FailureKind::DataCorrupted),
        ("XX002", FailureKind::IndexCorrupted),
        ("53200", FailureKind::AllocationFailure),
        ("40P01", FailureKind::Deadlock),
        ("57014", FailureKind::QueryCanceled),
        ("53000", FailureKind::InsufficientResources),
        ("53100", FailureKind::DiskFull),
        ("53300", FailureKind::TooManyConnections),
        ("53400", FailureKind::ConfigurationLimit),
        ("54000", FailureKind::ProgramLimit),
        ("55P03", FailureKind::LockNotAvailable),
        ("57P01", FailureKind::AdminShutdown),
        ("57P02", FailureKind::CrashShutdown),
        ("57P03", FailureKind::CannotConnectNow),
        ("57P04", FailureKind::DatabaseDropped),
        ("57P05", FailureKind::IdleSessionTimeout),
        ("25P03", FailureKind::IdleTransactionTimeout),
        ("25P04", FailureKind::TransactionTimeout),
        ("P0001", FailureKind::Unclassified),
    ] {
        let value = native(code);
        let json = json_batch(std::slice::from_ref(&value));
        let csv = parse(csv_record(&value).as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
        for parsed in [&json, &csv] {
            assert!(parsed.input_complete(), "{code}: {:?}", parsed.issues);
            assert_eq!(parsed.records.len(), 1);
            assert_eq!(parsed.records[0].sql_state, code);
            assert_eq!(parsed.records[0].kind, kind);
            assert_eq!(parsed.records[0].query_id.as_deref(), Some("-9007199254740993"));
        }
    }
}

#[test]
fn cancellation_has_no_invented_timeout_client_cause_or_resource_owner() {
    for message in [
        "canceling statement due to statement timeout",
        "canceling statement due to user request",
        "consulta cancelada",
        "SIGKILL / out of memory",
    ] {
        let mut value = native("57014");
        value["message"] = json!(message);
        let parsed = json_batch(&[value]);
        assert_eq!(parsed.records[0].kind, FailureKind::QueryCanceled);
    }
    let mut unknown = native("P0001");
    unknown["message"] = json!("out of memory, deadlock detected, query timed out");
    assert_eq!(json_batch(&[unknown]).records[0].kind, FailureKind::Unclassified);
}

#[test]
fn wrong_or_missing_database_context_cannot_be_assigned_to_the_selected_database() {
    let app = native("53200");
    let mut other = app.clone();
    other["dbname"] = json!("other");
    let mut missing = app.clone();
    missing.as_object_mut().unwrap().remove("dbname");
    let batch = json_batch(&[app, other, missing]);
    assert_eq!(batch.records.len(), 3, "shared/native observations are not erased");
    assert_eq!(batch.database_context("app").count(), 1);
    assert_eq!(batch.database_context("other").count(), 1);
    assert_eq!(batch.database_context("APP").count(), 0, "database names are exact native identifiers");
    assert_eq!(batch.records[2].database, None);
}

#[test]
fn native_duplicates_remain_distinct_input_observations_until_feed_namespace_is_qualified() {
    let value = native("53200");
    let batch = json_batch(&[value.clone(), value]);
    assert_eq!(batch.records.len(), 2);
    assert_eq!(batch.records.iter().map(|record| record.position).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(batch.records[0].timestamp, batch.records[1].timestamp);
}

#[test]
fn explicitly_zoned_clock_keeps_fractional_precision_and_unknown_local_clock_stays_unqualified() {
    for (time, utc) in [
        ("2026-11-13 12:00:01.123 UTC", Some("2026-11-13T12:00:01.123000000Z")),
        ("2026-11-13 12:00:01.123 GMT", Some("2026-11-13T12:00:01.123000000Z")),
        ("2026-11-13T14:00:01.123456+02:00", Some("2026-11-13T12:00:01.123456000Z")),
        ("2026-11-13 12:00:01.123 EET", None),
        ("2026-11-13 12:00:01.123", None),
        ("2026-11-13T12:00:01.0000000001Z", None),
    ] {
        let mut value = native("53200");
        value["timestamp"] = json!(time);
        let batch = json_batch(&[value]);
        assert!(batch.input_complete());
        assert_eq!(batch.records[0].timestamp, time);
        assert_eq!(batch.records[0].timestamp_utc.as_deref(), utc);
    }
}

#[test]
fn json_omitted_null_and_unknown_future_fields_do_not_change_native_failure_meaning() {
    let mut value = native("53200");
    value["detail"] = Value::Null;
    value["future_native_field"] = json!({"nested": [1,2,3], "sql": "not an owner"});
    let batch = json_batch(&[value]);
    assert!(batch.input_complete());
    assert_eq!(batch.records[0].detail, None);
    assert_eq!(batch.records[0].kind, FailureKind::AllocationFailure);
}

#[test]
fn json_omits_successful_completion_on_informational_messages() {
    for level in ["DEBUG", "LOG", "INFO", "NOTICE"] {
        let startup =
            json!({"timestamp":"2026-11-29 17:00:01 UTC", "backend_type":"postmaster", "error_severity":level});
        let batch = json_batch(&[startup, native("53200")]);
        assert!(batch.input_complete());
        assert_eq!(batch.non_failure_records, 1);
        assert_eq!(batch.records[0].position, 1);
    }
    for level in ["WARNING", "ERROR", "FATAL", "PANIC", "unknown"] {
        let batch = json_batch(&[json!({"error_severity":level})]);
        assert_eq!(batch.issues[0].problem, NativeLogProblem::InvalidField("state_code".into()));
    }
    let batch = json_batch(&[json!({"error_severity":"LOG", "state_code":null})]);
    assert_eq!(batch.issues[0].problem, NativeLogProblem::InvalidField("state_code".into()));
    let mut coded = native("53200");
    coded["error_severity"] = json!("LOG");
    assert_eq!(json_batch(&[coded]).records[0].kind, FailureKind::AllocationFailure);
}

#[test]
fn malformed_duplicate_and_out_of_range_fields_are_explicit_issues_not_healthy_zeros() {
    let original = native("53200").to_string();
    let duplicate = original.replacen('{', "{\"state_code\":\"00000\",", 1);
    let batch = parse(duplicate.as_bytes(), StructuredFormat::Json, NativeLogLimits::default()).unwrap();
    assert!(batch.records.is_empty());
    assert_eq!(batch.issues[0].problem, NativeLogProblem::DuplicateField);
    for (field, value) in [
        ("pid", json!(2147483648_u64)),
        ("query_id", json!(9223372036854775808_u64)),
        ("query_id", json!(1.5)),
        ("line_num", json!(0)),
        ("txid", json!(4294967296_u64)),
        ("remote_port", json!(65536)),
        ("state_code", json!("memory")),
        ("state_code", json!("40p01")),
        ("statement", json!({"sql": "not native text"})),
    ] {
        let mut native = native("53200");
        native[field] = value;
        let batch = json_batch(&[native]);
        assert!(batch.records.is_empty(), "{field}");
        assert!(!batch.input_complete(), "{field}");
        assert!(matches!(batch.issues[0].problem, NativeLogProblem::InvalidField(_)));
    }
}

#[test]
fn json_rejection_keeps_earlier_and_later_valid_observations_without_resolving_bad_native_identity() {
    let one = native("53200").to_string();
    let input = format!("{one}\n{{broken\n{one}");
    let batch = parse(input.as_bytes(), StructuredFormat::Json, NativeLogLimits::default()).unwrap();
    assert_eq!(batch.records.iter().map(|record| record.position).collect::<Vec<_>>(), [0, 2]);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.issues[0].position, 1);
    assert!(!batch.input_complete());
}

#[test]
fn csv_quoted_multiline_and_quotes_are_framed_as_one_native_record() {
    let mut value = native("53200");
    value["statement"] = json!("SELECT 'comma, quote\" and\nnewline' FROM items");
    value["detail"] = json!("native detail\r\nsecond line");
    value["connection_from"] = json!("2001:db8::1:54320");
    let input = format!("{}\r\n{}\n", csv_record(&value), csv_record(&value));
    let batch = parse(input.as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
    assert!(batch.input_complete());
    assert_eq!(batch.records.len(), 2);
    assert_eq!(batch.records[0].statement.as_deref(), value["statement"].as_str());
    assert_eq!(batch.records[0].detail.as_deref(), Some("native detail\r\nsecond line"));
    assert_eq!(batch.records[0].client.host.as_deref(), Some("2001:db8::1"));
}

#[test]
fn both_formats_name_the_host_without_its_port() {
    for (host, port) in [("app-7.shop.test", ":54320"), ("192.0.2.7", ":1"), ("2001:db8::1", ":54320"), ("[local]", "")]
    {
        let mut value = native("53200");
        value["remote_host"] = json!(host);
        value["connection_from"] = json!(format!("{host}{port}"));
        let csv = parse(csv_record(&value).as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
        for record in [&json_batch(&[value]).records[0], &csv.records[0]] {
            assert_eq!(record.client.host.as_deref(), Some(host));
        }
    }
}

#[test]
fn malformed_csv_stops_without_guessing_a_newline_boundary_inside_quoted_sql() {
    let valid = csv_record(&native("53200"));
    let input = format!("{valid}\n\"unterminated\n{valid}");
    let batch = parse(input.as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
    assert_eq!(batch.records.len(), 1);
    assert!(!batch.input_complete());
    assert_eq!(batch.issues[0].problem, NativeLogProblem::MalformedRecord);
    let wrong_layout = valid.split(',').take(24).collect::<Vec<_>>().join(",");
    let batch = parse(wrong_layout.as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
    assert_eq!(batch.issues[0].problem, NativeLogProblem::CsvColumnCount);
}

#[test]
fn input_record_field_and_record_count_budgets_fail_without_truncating_native_evidence() {
    let native = native("53200");
    let input = native.to_string();
    assert_eq!(
        parse(
            input.as_bytes(),
            StructuredFormat::Json,
            NativeLogLimits { input_bytes: 1, ..NativeLogLimits::default() }
        ),
        Err(NativeLogProblem::InvalidLimits)
    );
    assert_eq!(parse(&[0xff], StructuredFormat::Json, NativeLogLimits::default()), Err(NativeLogProblem::InvalidUtf8));
    let oversized = vec![b'x'; NativeLogLimits::default().input_bytes + 1];
    assert_eq!(
        parse(&oversized, StructuredFormat::Json, NativeLogLimits::default()),
        Err(NativeLogProblem::InputLimit)
    );
    for format in [StructuredFormat::Json, StructuredFormat::Csv] {
        let encoded = if format == StructuredFormat::Json { input.clone() } else { csv_record(&native) };
        let two = format!("{encoded}\n{encoded}\n");
        let batch =
            parse(two.as_bytes(), format, NativeLogLimits { records: 1, ..NativeLogLimits::default() }).unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.stopped, Some(NativeLogProblem::RecordLimit));
        let batch = parse(
            encoded.as_bytes(),
            format,
            NativeLogLimits { record_bytes: 64, field_bytes: 32, ..NativeLogLimits::default() },
        )
        .unwrap();
        assert!(batch.records.is_empty());
        assert!(batch.stopped.is_some() || !batch.issues.is_empty());
        let batch = parse(encoded.as_bytes(), format, NativeLogLimits { field_bytes: 8, ..NativeLogLimits::default() })
            .unwrap();
        assert!(batch.records.is_empty());
        assert!(!batch.input_complete());
    }
}

#[test]
fn success_and_warning_records_remain_non_failure_context_without_an_absence_claim() {
    let batch = json_batch(&[native("00000"), native("01000"), native("02000")]);
    assert!(batch.records.is_empty());
    assert_eq!(batch.non_failure_records, 3);
    assert!(batch.input_complete(), "only supplied bytes were fully parsed; no history or zero-failure proof");
}

/// Only the server knows which parts of a statement are values. If it didn't, a value can look like a name.
#[test]
fn a_statement_that_the_server_did_not_understand_is_left_out_and_the_failure_says_why() {
    let failures = [
        ("42601", "syntax error at or near \"Brien\"", "SELECT * FROM people WHERE name = 'O'Brien'", None),
        ("42703", "column \"mary\" does not exist", "SELECT * FROM people WHERE name = Mary", None),
        ("42704", "type \"o\" does not exist", "SELECT * FROM people WHERE name = O'Brien'", None),
        ("42X99", "a code of the same class that nobody knows does not exist", "SELECT Mary", None),
        ("25P02", "current transaction is aborted", "SELECT * FROM people WHERE name = Mary", None),
        ("3F000", "schema \"mary\" does not exist", "SELECT mary.jones(5)", None),
        ("42P01", "missing FROM-clause entry for table \"mary\"", "SELECT mary.jones@example.com", None),
        ("42P01", "either of them in another language", "SELECT 7 FROM people", None),
        ("0A000", "cross-database references are not implemented: a.b.c.d", "SELECT a.b.c.d", None),
        ("0A000", "cached plan must not change result type", "SELECT 7 FROM people", Some("SELECT ? FROM people")),
        ("42P01", "relation \"people\" does not exist", "SELECT 7 FROM people", Some("SELECT ? FROM people")),
        ("42501", "permission denied for table people", "SELECT 7 FROM people", Some("SELECT ? FROM people")),
        ("42883", "function find(text) does not exist", "SELECT find('Mary')", Some("SELECT find('?')")),
        ("23505", "duplicate key value", "INSERT INTO people VALUES ('Mary')", Some("INSERT INTO people VALUES ('?')")),
    ];
    for (code, message, statement, shown) in failures {
        let mut value = native(code);
        (value["message"], value["statement"]) = (json!(message), json!(statement));
        let files = [(StructuredFormat::Json, value.to_string()), (StructuredFormat::Csv, csv_record(&value))];
        for (format, file) in files {
            let (bytes, limits) = (file.as_bytes(), NativeLogLimits::default());
            let log = SuppliedLog { bytes, limits, complete: true, artifact: "file" };
            let rows = decode_supplied::<NoDeadlock, ()>(&log, format).rows;
            let [row] = rows.as_slice() else { panic!("one failure") };
            let expected = match shown {
                Some(text) => DefinitionPayload::sql_with_grammar(text, PROFILE.grammar()),
                None => DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotUnderstood },
            };
            assert_eq!(row.statement, expected, "{format:?}: {code}, {message}");
            assert_eq!((row.client.user.as_deref(), row.database.as_deref()), (Some("app-user"), Some("app")));
        }
    }
}

#[test]
fn native_csv_layout_is_declared_and_never_inferred_from_a_truncated_newer_record() {
    let value = native("53200");
    let old_layout = csv_record_for(&value, StructuredFormat::Csv13);
    let old = parse(old_layout.as_bytes(), StructuredFormat::Csv13, NativeLogLimits::default()).unwrap();
    assert!(old.input_complete());
    let record = &old.records[0];
    assert_eq!(record.sql_state, "53200");
    assert_eq!(record.transaction_id.as_deref(), Some("838"));
    assert_eq!(record.query_id, None, "the native PG13 layout does not keep this column");
    assert_eq!(record.leader_process_id, None);
    assert!(record.clone().into_failure::<NoDeadlock>().unwrap().is_valid());
    let truncated_newer = parse(old_layout.as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
    assert_eq!(truncated_newer.issues[0].problem, NativeLogProblem::CsvColumnCount);
    assert!(truncated_newer.records.is_empty());
    let undeclared_newer =
        parse(csv_record(&value).as_bytes(), StructuredFormat::Csv13, NativeLogLimits::default()).unwrap();
    assert!(!undeclared_newer.input_complete());
    assert!(undeclared_newer.records.is_empty());
}

#[test]
fn growing_file_pages_resume_at_native_record_boundaries_for_every_byte_split() {
    let mut row = native("53200");
    row["detail"] = json!("worker naïve\r\nreported \"memory\" pressure");
    for format in [StructuredFormat::Json, StructuredFormat::Csv, StructuredFormat::Csv13] {
        let encoded = match format {
            StructuredFormat::Json => row.to_string(),
            _ => csv_record_for(&row, format),
        };
        let first = format!("{encoded}\r\n");
        let stream = format!("{first}{first}");
        for split in 0..=stream.len() {
            let page = parse_prefix(&stream.as_bytes()[..split], format, NativeLogLimits::default()).unwrap();
            let count = split / first.len();
            assert_eq!(page.consumed_bytes, count * first.len(), "{format:?} at {split}");
            assert_eq!(page.batch.records.len(), count);
            assert!(page.batch.input_complete());
            let next =
                parse_prefix(&stream.as_bytes()[page.consumed_bytes..], format, NativeLogLimits::default()).unwrap();
            assert_eq!(next.batch.records.len(), 2 - count);
            assert_eq!(page.consumed_bytes + next.consumed_bytes, stream.len());
        }
    }
}

#[test]
fn byte_cursor_preserves_a_complete_earlier_record_at_invalid_encoding_and_record_budget() {
    let line = format!("{}\n", native("40001"));
    let limits = NativeLogLimits { records: 1, ..NativeLogLimits::default() };
    let lines = [line.as_bytes(), line.as_bytes()].concat();
    let page = parse_prefix(&lines, StructuredFormat::Json, limits).unwrap();
    assert_eq!(page.consumed_bytes, line.len());
    assert_eq!(page.batch.stopped, Some(NativeLogProblem::RecordLimit));
    let damaged = [line.as_bytes(), &[0xff]].concat();
    let page = parse_prefix(&damaged, StructuredFormat::Json, limits).unwrap();
    assert_eq!(page.consumed_bytes, line.len());
    assert_eq!(page.batch.records.len(), 1);
    assert_eq!(page.batch.stopped, Some(NativeLogProblem::InvalidUtf8));
}

fn observation() -> Failure {
    Failure {
        position: 0,
        timestamp: "2026-11-13 12:00:01.123 UTC".into(),
        timestamp_utc: Some("2026-11-13T12:00:01.123000000Z".into()),
        sql_state: "53200".into(),
        severity: Some("ERROR".into()),
        database: Some("app".into()),
        process_id: Some("539".into()),
        session_id: Some("6915c000.21b".into()),
        session_start: Some("2026-11-13 11:30:00 UTC".into()),
        session_line_number: Some("7".into()),
        virtual_transaction_id: Some("4/42".into()),
        transaction_id: Some("838".into()),
        query_id: Some("-9007199254740993".into()),
        leader_process_id: Some("0".into()),
        backend_type: Some("client backend".into()),
        client: ActivityClient { application: Some("billing".into()), user: Some("reader".into()), host: None },
        statement: DefinitionPayload::sql_with_grammar(
            "SELECT 'private-token' FROM items WHERE id = 42",
            PROFILE.grammar(),
        ),
        deadlock: None,
    }
}

/// `None`: it opens nothing. `Some(true)`: one is enough. `Some(false)`: only again and again.
#[test]
fn an_error_of_the_application_opens_nothing_and_damage_a_crash_or_a_deadlock_counts_once() {
    use culprit_check_kit::incident_limit::FailureWeight;
    for (sql_state, expected) in [
        ("23505", None),
        ("42601", None),
        ("57014", None),
        ("55P03", None),
        ("40001", None),
        ("57P01", None),
        ("53300", Some(false)),
        ("53200", Some(true)),
        ("53100", Some(true)),
        ("40P01", Some(true)),
        ("2200H", Some(true)),
        ("57P02", Some(true)),
        ("XX001", Some(true)),
        ("XX002", Some(true)),
    ] {
        let row = Failure { sql_state: sql_state.into(), ..observation() };
        let weight = incident_weight(&row);
        let once = weight.map(|weight| matches!(weight, FailureWeight::Once(_)));
        assert_eq!(once, expected, "{sql_state}");
    }
    let again = |sql_state: &str| {
        [1, 2].map(|second| {
            let timestamp_utc = Some(format!("2026-11-13T12:00:0{second}.000000000Z"));
            let row = Failure { sql_state: sql_state.into(), timestamp_utc, ..observation() };
            incident_weight(&row)
        })
    };
    let ([full, full_again], [deadlock, next_deadlock]) = (again("53100"), again("40P01"));
    assert_eq!(full, full_again, "the disk is full again");
    assert_ne!(deadlock, next_deadlock, "others take part in the next one");
}

#[test]
fn a_failure_says_whether_the_statement_did_not_get_a_lock_and_where_it_ran() {
    use culprit_check_kit::sections::failures::LockFailure;
    let lock = |sql_state: &str| {
        let row = Failure { sql_state: sql_state.into(), ..observation() };
        recorded_failure(&row).lock
    };
    assert_eq!(["55P03", "40P01"].map(lock), [Some(LockFailure::NotInTime), Some(LockFailure::Deadlock)]);
    assert_eq!(["40001", "57014", "53200"].map(lock), [None; 3]);
    let row = observation();
    let failed = recorded_failure(&row);
    let expected = (Some("2026-11-13T12:00:01.123000000Z"), Some("app"), Some("539"));
    assert_eq!((failed.at, failed.database, failed.session), expected);
}

#[test]
fn retained_slice_keeps_the_native_position_and_refuses_duplicate_positions() {
    let row = observation();
    assert_eq!(row.key().unwrap(), "7704c39c644739c6748c527a9b8f201047c644a186c2cffb2b9d00e1a5ed9634");
    let slice = NativeFailureBatch::<Failure> {
        source: "native-failures".into(),
        observed_from: "2026-11-13T12:00:00Z".into(),
        observed_until: "2026-11-13T12:00:02Z".into(),
        resource: None,
        observations: vec![row.clone()],
    };
    let persisted = serde_json::to_vec(&slice).unwrap();
    let mut replayed: NativeFailureBatch<Failure> = serde_json::from_slice(&persisted).unwrap();
    assert_eq!(replayed, slice);
    assert!(replayed.is_valid());
    replayed.observations.push(row);
    assert!(!replayed.is_valid());
}

#[test]
fn only_explicit_native_clock_offsets_qualify_and_the_qualification_must_match_raw_time() {
    for (native, expected) in [
        ("2026-11-13 12:00:01.123 UTC", Some("2026-11-13T12:00:01.123000000Z")),
        ("2026-11-13 12:00:01.123 GMT", Some("2026-11-13T12:00:01.123000000Z")),
        ("2026-11-13T14:00:01.123456+02:00", Some("2026-11-13T12:00:01.123456000Z")),
        ("2026-11-13 12:00:01 EET", None),
        ("2026-11-13 12:00:01", None),
        ("2026-11-13T12:00:01.0000000001Z", None),
        ("2016-12-31 23:59:60 UTC", None),
    ] {
        let mut row = observation();
        row.timestamp = native.into();
        row.timestamp_utc = failure::qualified_timestamp(native);
        assert_eq!(row.timestamp_utc.as_deref(), expected);
        assert!(row.is_valid(), "{native}");
        row.timestamp_utc = Some("2026-11-13T12:00:02.000000000Z".into());
        assert!(!row.is_valid(), "no invented or substituted native clock");
    }
    assert!(failure::qualified_timestamp(&"1".repeat(65)).is_none());
}

#[test]
fn malformed_native_id_widths_codes_and_missing_generations_do_not_turn_into_healthy_zeros() {
    for (field, value) in [
        ("sql_state", "40p01"),
        ("sql_state", "00000"),
        ("sql_state", "532000"),
        ("process_id", "2147483648"),
        ("process_id", "+539"),
        ("process_id", "00539"),
        ("session_id", "unknown"),
        ("session_line_number", "0"),
        ("session_line_number", "9223372036854775808"),
        ("virtual_transaction_id", "4/not-native"),
        ("transaction_id", "4294967296"),
        ("query_id", "9223372036854775808"),
    ] {
        let mut value_object = serde_json::to_value(observation()).unwrap();
        value_object[field] = serde_json::Value::String(value.into());
        let row: Failure = serde_json::from_value(value_object).unwrap();
        assert!(!row.is_valid(), "{field} = {value}");
    }
    let mut missing = observation();
    missing.session_id = None;
    missing.session_start = None;
    missing.session_line_number = None;
    missing.database = None;
    missing.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert!(missing.is_valid(), "missing native context is allowed; there is no fallback identity");
    assert_eq!(missing.kind(), FailureKind::AllocationFailure);
}

#[test]
fn input_positions_preserve_duplicates_without_a_pid_timestamp_or_content_identity() {
    let one = observation();
    let mut two = one.clone();
    two.position = 1;
    assert_ne!(one.key().unwrap(), two.key().unwrap());
    two.position = one.position;
    two.process_id = None;
    assert_eq!(one.key().unwrap(), two.key().unwrap(), "key is capture-local position only");
    two.position = MAX_NATIVE_FAILURE_OBSERVATIONS as u32;
    assert!(two.key().is_err());
    assert!(!two.is_valid());
}

#[test]
fn a_shared_failure_names_its_client_and_leaves_out_the_values_and_the_free_text() {
    let mut row = observation();
    let raw = "SELECT 'private-token' FROM items WHERE id = 42";
    row.statement = DefinitionPayload::Available {
        text: raw.into(),
        sha256: culprit_model::Digest::sha256(raw.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    row.redact_event_for_sharing();
    assert!(row.is_valid());
    let json = serde_json::to_value(&row).unwrap();
    assert!(!json.to_string().contains("private-token"));
    assert_eq!((&json["client"]["application"], &json["client"]["user"]), (&"billing".into(), &"reader".into()));
    for absent in ["message", "detail", "context", "connection_from", "remote_port"] {
        assert!(json.get(absent).is_none(), "{absent} is not an export field");
    }
}
