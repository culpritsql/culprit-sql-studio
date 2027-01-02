use super::words::{incident_weight, recorded_failure};
use super::*;
use culprit_model::{
    EngineId, GrammarProfile, MeasurementScope, Result, SharedResourceKind,
    coverage::UnreadFiles,
    error_detail::CollectionStop,
    i18n::Message,
    native_failures::{NativeFailureBatch, NativeFailureEvent},
    plan::{
        ActivityClient, DefinitionPayload, MAX_NATIVE_FAILURE_OBSERVATIONS, PayloadUnavailable, REDACTION_VERSION,
        deadlock::Deadlock,
    },
};
use culprit_protocol::own_logs::{LogPage, PageRows};
use culprit_yugabyte_portable::{ID, PRIMARY_PRODUCT, PROFILE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// An engine whose nodes write a log each, which says nothing about a deadlock beside its code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = EngineId, fixed = ID)]
pub(super) struct NoDeadlock {}

impl OwnDeadlock for NoDeadlock {
    const LOGGED_BY: SharedResourceKind = SharedResourceKind::Node;

    fn product() -> &'static str {
        PRIMARY_PRODUCT.label
    }
    fn grammar() -> &'static GrammarProfile {
        PROFILE.grammar()
    }
    fn read(_: &LogRecord) -> Option<Self> {
        None
    }
    fn fits(&self, failure: &LogFailure<Self>) -> bool {
        failure.process_id.is_some()
    }
    fn redact(&mut self) {}
    fn redact_for_sharing(&mut self) {}
    fn graph(&self, _: &LogFailure<Self>) -> Deadlock {
        unreachable!("no failure has one")
    }
    fn explanation(&self) -> Message {
        unreachable!("no failure has one")
    }
    fn limit() -> Option<Message> {
        Some(culprit_model::message!("view.native_failures.postgres.deadlock.title"))
    }
}

type Failure = LogFailure<NoDeadlock>;

pub(super) fn native(code: &str) -> Value {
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

fn kind_of(record: &LogRecord) -> FailureKind {
    FailureKind::from_sql_state(&record.sql_state)
}

pub(super) fn csv_record(value: &Value) -> String {
    csv_record_for(value, StructuredFormat::Csv)
}

/// The server puts each text in quotes, and nothing else.
fn csv_record_for(value: &Value, format: StructuredFormat) -> String {
    const NO_TEXTS: [&str; 6] = ["timestamp", "session_id", "session_start", "vxid", "error_severity", "state_code"];
    format
        .columns()
        .iter()
        .map(|field| {
            let text = match value.get(field) {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(text)) => text.clone(),
                Some(value) => value.to_string(),
            };
            let is_text = value.get(field).is_some_and(Value::is_string) && !NO_TEXTS.contains(field);
            if is_text { format!("\"{}\"", text.replace('"', "\"\"")) } else { text }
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
            assert_eq!(kind_of(&parsed.records[0]), kind);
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
        assert_eq!(kind_of(&parsed.records[0]), FailureKind::QueryCanceled);
    }
    let mut unknown = native("P0001");
    unknown["message"] = json!("out of memory, deadlock detected, query timed out");
    assert_eq!(kind_of(&json_batch(&[unknown]).records[0]), FailureKind::Unclassified);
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
    assert_eq!(kind_of(&batch.records[0]), FailureKind::AllocationFailure);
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
    assert_eq!(kind_of(&json_batch(&[coded]).records[0]), FailureKind::AllocationFailure);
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
fn an_entry_with_too_many_fields_or_a_long_name_of_one_is_refused() {
    let limits = NativeLogLimits { field_bytes: 40, ..NativeLogLimits::default() };
    let problems = |names: &[String]| {
        let others: String = names.iter().map(|name| format!(",\"{name}\":1")).collect();
        let time = "2026-11-13 12:00:01.123 UTC";
        let entry = format!(r#"{{"timestamp":"{time}","error_severity":"ERROR","state_code":"53200"{others}}}"#);
        let read = parse(entry.as_bytes(), StructuredFormat::Json, limits).unwrap();
        assert_eq!(read.records.len() + read.issues.len(), 1);
        read.issues.into_iter().map(|issue| issue.problem).collect::<Vec<_>>()
    };
    // A later release can add some.
    let names = |count| (0..count).map(|number| format!("new_{number}")).collect::<Vec<_>>();
    assert_eq!(problems(&names(125)), []);
    assert_eq!(problems(&names(126)), [NativeLogProblem::FieldBytes]);
    assert_eq!(problems(&["n".repeat(40)]), []);
    assert_eq!(problems(&["n".repeat(41)]), [NativeLogProblem::FieldBytes]);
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
    // The next quote ends the value, and then the line goes on as no entry does.
    let input = format!("{valid}\n\"unterminated\n{valid}");
    let batch = parse(input.as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap();
    assert_eq!((batch.records.len(), batch.stopped), (1, Some(NativeLogProblem::MalformedRecord)));
    let input = format!("{valid}\n\"unterminated\n{}", valid.replace('"', ""));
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

/// One long statement would otherwise silence its log for good, because the next read begins at the same place.
#[test]
fn a_long_text_takes_neither_its_failure_nor_the_records_behind_it_with_it() {
    let limits = NativeLogLimits::default();
    let long = |field: &str, bytes: usize| {
        let mut value = native("23505");
        let rows = "(1, 'Mary'), ".repeat(bytes / 13);
        value[field] = json!(format!("INSERT INTO people (id, name) VALUES {rows}(1, 'Mary')"));
        value
    };
    // The second one is long without a single long field.
    let mut together = long("message", limits.field_bytes - 100);
    for field in ["detail", "context", "hint"] {
        together[field] = together["message"].clone();
    }
    // The server writes this one for `log_statement` and `log_min_duration_statement`.
    let mut informs = long("message", 200_000);
    (informs["error_severity"], informs["state_code"]) = (json!("LOG"), json!("00000"));
    let deadlock = native("40P01");
    for long in [long("statement", 200_000), long("detail", 200_000), together, informs] {
        let is_failure = long["state_code"] == "23505";
        let has_long_statement = long["statement"].as_str().unwrap().len() > 1000;
        for format in [StructuredFormat::Json, StructuredFormat::Csv] {
            for place in 0..3 {
                let mut values = [&deadlock, &deadlock, &deadlock];
                values[place] = &long;
                let written = |value: &&Value| match format {
                    StructuredFormat::Json => format!("{value}\n"),
                    _ => format!("{}\n", csv_record(value)),
                };
                let file = values.iter().map(written).collect::<String>();
                let page = parse_prefix(file.as_bytes(), format, limits).unwrap();
                assert!(page.batch.input_complete(), "{format:?} at {place}: {:?}", page.batch.issues);
                assert_eq!(page.consumed_bytes, file.len());
                let rows = page.batch.records.into_iter().map(|row| row.into_failure::<NoDeadlock>().unwrap());
                let rows = rows.collect::<Vec<_>>();
                let deadlocks = rows.iter().filter(|row| row.kind() == FailureKind::Deadlock).count();
                assert_eq!((rows.len(), deadlocks), (2 + usize::from(is_failure), 2));
                let Some(row) = rows.iter().find(|row| row.kind() != FailureKind::Deadlock) else { continue };
                assert_eq!((row.client.user.as_deref(), row.database.as_deref()), (Some("app-user"), Some("app")));
                assert_eq!(row.client.application.as_deref(), Some("shop"), "it stands behind the statement");
                let DefinitionPayload::Available { text, is_cut, .. } = &row.statement else { panic!("a statement") };
                assert_eq!(*is_cut, has_long_statement);
                assert!(text.starts_with(if *is_cut {
                    "INSERT INTO people (id, name) VALUES (?, '?')"
                } else {
                    "SELECT"
                }));
                // The part behind the long record is another one, and the server still writes it.
                let unfinished = parse_prefix(&file.as_bytes()[..file.len() - 1], format, limits).unwrap();
                assert!(unfinished.batch.input_complete());
                assert_eq!(unfinished.batch.records_examined, 2);
            }
        }
    }
}

/// Its beginning can end anywhere, also in the middle of a masked text. It is masked again on its way out of the collector.
#[test]
fn the_beginning_of_a_long_statement_stays_the_same_when_it_is_masked_again() {
    for more in 0..14 {
        let mut value = native("23505");
        let rows = "(1, 'Mary'), ".repeat(15_000);
        value["statement"] = json!(format!("INSERT INTO people{} VALUES {rows}(1, 'Mary')", "s".repeat(more)));
        let record = json_batch(&[value]).records.remove(0);
        let read = record.into_failure::<NoDeadlock>().unwrap();
        let mut again = read.clone();
        again.redact();
        assert!(read.statement.is_cut() && again.is_valid(), "{more}");
        let once = again.clone();
        again.redact();
        assert_eq!(again, once, "{more}");
    }
}

/// The host searches for it part by part.
#[test]
fn the_end_of_a_record_is_found_across_the_parts_of_a_file() {
    let mut value = native("53200");
    // An odd number of quotes, because the JSON log doesn't write them twice.
    value["statement"] = json!("SELECT 'one\nand \"two\"\n19\" wide'");
    for format in [StructuredFormat::Json, StructuredFormat::Csv] {
        let record = if format == StructuredFormat::Json { value.to_string() } else { csv_record(&value) } + "\n";
        let file = format!("{record}{record}");
        for at in 0..record.len() {
            let (first, second) = file.as_bytes().split_at(at);
            let mut is_quoted = false;
            assert_eq!(format.end_of_record(first, &mut is_quoted), None, "{format:?} at {at}");
            assert_eq!(format.end_of_record(second, &mut is_quoted), Some(record.len() - at), "{format:?} at {at}");
        }
    }
}

/// The host puts the files of a folder in the order of these times.
#[test]
fn a_file_begins_with_the_time_of_its_first_record() {
    let value = native("53200");
    let time = "2026-11-13 12:00:01.123 UTC";
    // The server writes the time first.
    let json = format!("{{\"timestamp\":\"{time}\",\"pid\":539}}\n");
    let csv = csv_record(&value);
    for (format, file) in
        [(StructuredFormat::Json, &json), (StructuredFormat::Csv, &csv), (StructuredFormat::Csv13, &csv)]
    {
        assert_eq!(format.began(file.as_bytes()), Some(time), "{format:?}");
        assert_eq!(format.began(&file.as_bytes()[1..]), None, "{format:?}");
        let long = file.replacen(time, &format!("{time}{}", "x".repeat(65)), 1);
        assert_eq!(format.began(long.as_bytes()), None, "{format:?}");
    }
    assert_eq!(StructuredFormat::Json.began(csv.as_bytes()), None);
    assert_eq!(StructuredFormat::Csv.began(json.as_bytes()), None);
}

/// Read a page of a server that started at noon.
fn next(text: &str, records: usize, last: bool, is_vouched_for: bool) -> Result<PageRows<Box<Failure>>> {
    let limits = NativeLogLimits { records, ..NativeLogLimits::default() };
    let page = LogPage { bytes: text.as_bytes(), limits, last, epoch: "2026-11-13T12:00:00.900Z", is_vouched_for };
    follow(&page, StructuredFormat::Json, |row| row)
}

fn at(time: &str, code: &str) -> String {
    let mut value = native(code);
    value["timestamp"] = json!(time);
    format!("{value}\n")
}

#[test]
fn a_file_that_somebody_vouches_for_is_read_up_to_its_first_broken_record() {
    let vouched = |text: &str, last| next(text, 100, last, true);
    let stop = |page: Result<PageRows<_>>| CollectionStop::from_error(&page.err().expect("it can't go on"));
    let (one, broken) = (at("2026-11-13 12:00:00 UTC", "53200"), "{broken}\n");
    // The server leaves out the fractions of a second, so this is the second in which it started.
    let page = vouched(&format!("{one}{one}{broken}{one}"), false).unwrap();
    assert_eq!((page.rows.len(), page.bytes), (2, 2 * one.len()));
    assert!(page.left_out.is_empty());
    assert_eq!(stop(vouched(&format!("{broken}{one}"), false)), CollectionStop::InvalidPage);
    let earlier = at("2026-11-13 11:59:59 UTC", "53200");
    assert_eq!(stop(vouched(&format!("{one}{earlier}"), false)), CollectionStop::SourceChanged);
    let without_zone = vouched(&at("2026-11-13 11:00:00", "53200"), false).unwrap();
    assert_eq!(without_zone.rows.len(), 1, "nobody can say that it's from before");
    // The server hasn't written the rest of it yet.
    let page = vouched(&one[..one.len() - 1], false).unwrap();
    assert_eq!((page.rows.len(), page.bytes), (0, 0));
    let no_text = LogPage {
        bytes: b"\xff\xff\n",
        limits: NativeLogLimits::default(),
        last: false,
        epoch: "2026-11-13T12:00:00Z",
        is_vouched_for: true,
    };
    assert_eq!(stop(follow::<NoDeadlock, _>(&no_text, StructuredFormat::Json, |row| row)), CollectionStop::InvalidPage);
}

#[test]
fn a_file_that_the_reader_found_gives_every_failure_that_it_can_place() {
    let found = |text: &str, records, last| next(text, records, last, false).unwrap();
    let one = at("2026-11-13 12:00:00 UTC", "53200");
    let (earlier, without_zone) = (at("2026-11-13 11:59:59 UTC", "53200"), at("2026-11-13 13:00:00", "53200"));
    let page = found(&format!("{earlier}{one}{{broken}}\n{without_zone}{one}"), 100, false);
    let left_out = UnreadFiles { earlier_run: 1, without_zone: 1, unreadable: 1, ..UnreadFiles::default() };
    assert_eq!((page.rows.len(), page.left_out), (2, left_out));
    assert_eq!(page.rows.iter().map(|(_, row)| row.position).collect::<Vec<_>>(), [0, 1]);
    // The limit is for failures. The next read goes on behind the last of them, also in a file that is closed.
    let informs = at("2026-11-13 12:00:00 UTC", "00000");
    let text = format!("{informs}{informs}{informs}{one}{one}{one}");
    for last in [false, true] {
        let page = found(&text, 2, last);
        assert_eq!((page.rows.len(), page.bytes), (2, text.len() - one.len()), "{last}");
        assert!(page.left_out.is_empty());
    }
    // Of a file that nobody writes to any more, nothing is left for a later read.
    let cut = format!("{one}{}", &one[..20]);
    let page = found(&cut, 100, false);
    assert_eq!((page.rows.len(), page.bytes, page.left_out.unreadable), (1, one.len(), 0));
    let page = found(&cut, 100, true);
    assert_eq!((page.rows.len(), page.bytes, page.left_out.unreadable), (1, cut.len(), 1));
    assert_eq!(found(&one, 100, true).left_out.unreadable, 0);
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
        (
            "42P01",
            "relation \"people\" does not exist",
            "SELECT p.age, lower(x) FROM People AS p WHERE name = Mary AND \"Full Name\" = 'Jones' GROUP BY 1",
            Some("SELECT ?.?, ?(?) FROM People AS ? WHERE ? = ? AND ? = '?' GROUP BY ?"),
        ),
        (
            "42P01",
            "relation \"hr.Staff\" does not exist",
            "UPDATE hr.\"Staff\" SET a = Mary",
            Some("UPDATE hr.\"Staff\" SET ? = ?"),
        ),
        ("42501", "permission denied for table people", "SELECT 7 FROM people", Some("SELECT ? FROM people")),
        ("42883", "function canary(integer) does not exist", "SELECT 7 FROM people WHERE name = Canary (2)", None),
        ("42883", "a missing operator in another language", "SELECT 7 FROM people", None),
        ("42883", "operator does not exist: integer = text", "SELECT 7 = 'Mary'", Some("SELECT ? = '?'")),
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
fn a_report_says_what_the_log_leaves_open_only_if_it_does() {
    let said = |rows: &[Failure]| {
        let batch = NativeFailureBatch::<Failure> {
            source: "native-failures".into(),
            observed_from: "2026-11-13T12:00:00Z".into(),
            observed_until: "2026-11-13T12:00:02Z".into(),
            resource: None,
            observations: vec![],
        };
        (words::view(&batch).limitations)(rows).iter().map(|text| text.to_string()).collect::<Vec<_>>()
    };
    let sessions =
        "YugabyteDB session IDs are quasi-unique. These labels do not identify a current backend or application code.";
    let clock = "Some native event times have no qualified UTC offset. Their order against UTC evidence is unresolved.";
    assert!(said(&[]).is_empty());
    assert_eq!(said(&[observation()]), [sessions]);
    let without_zone = Failure { timestamp_utc: None, ..observation() };
    assert_eq!(said(&[observation(), without_zone]), [sessions, clock]);
    let deadlock = Failure { deadlock: Some(NoDeadlock {}), ..observation() };
    assert_eq!(said(&[observation(), deadlock]), [sessions, "Native deadlock report"]);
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
fn one_wrong_field_is_enough_to_refuse_a_failure() {
    let with = |field: &str, value: Value| {
        let mut row = serde_json::to_value(observation()).unwrap();
        row[field] = value;
        serde_json::from_value::<Failure>(row).unwrap()
    };
    let long = |bytes: usize| "x".repeat(bytes);
    for (field, longest) in [("severity", 128), ("database", 1024), ("session_start", 64), ("backend_type", 128)] {
        assert!(with(field, json!(long(longest))).is_valid(), "{field}");
        for wrong in [String::new(), long(longest + 1), "a\0b".into()] {
            assert!(!with(field, json!(wrong)).is_valid(), "{field}: {wrong:?}");
        }
    }
    assert!(with("database", json!("two\nlines")).is_valid(), "a quoted name can have a line break");
    for (field, wrong) in [
        ("severity", "ERROR\n"),
        ("sql_state", "5320"),
        ("process_id", "-1"),
        ("process_id", "539x"),
        ("leader_process_id", "-1"),
        ("session_id", ".21b"),
        ("session_id", "6915c000."),
        ("session_id", "6915c0000.21b"),
        ("session_id", "6915C000.21b"),
        ("session_line_number", "07"),
        ("session_line_number", "-7"),
        ("virtual_transaction_id", "native/42"),
        ("transaction_id", "0838"),
        ("query_id", "+5"),
    ] {
        assert!(!with(field, json!(wrong)).is_valid(), "{field} = {wrong}");
    }
    // Nobody knows the zone of these times, so the failure has none in UTC.
    let at = |timestamp: String| Failure { timestamp, timestamp_utc: None, ..observation() };
    assert!(at(long(64)).is_valid());
    for wrong in [String::new(), long(65), "12:00\n".into()] {
        assert!(!at(wrong.clone()).is_valid(), "{wrong:?}");
    }
}

#[test]
fn a_failure_with_a_wrong_client_statement_or_deadlock_is_refused() {
    let text = |bytes: usize| {
        let text = format!("SELECT {}", "x".repeat(bytes - "SELECT ".len()));
        let sha256 = culprit_model::Digest::sha256(text.as_bytes());
        let redaction_version = REDACTION_VERSION;
        let statement = DefinitionPayload::Available {
            text,
            sha256,
            redaction_version,
            recompile_on_execution: None,
            is_cut: false,
        };
        Failure { statement, ..observation() }
    };
    assert!(text(64 * 1024).is_valid());
    assert!(!text(64 * 1024 + 1).is_valid());
    let mut other = text(100);
    let DefinitionPayload::Available { sha256, .. } = &mut other.statement else { unreachable!() };
    *sha256 = culprit_model::Digest::sha256(b"another text");
    assert!(!other.is_valid());

    let mut client = serde_json::to_value(observation()).unwrap();
    client["client"]["user"] = json!("x".repeat(100_000));
    assert!(!serde_json::from_value::<Failure>(client).unwrap().is_valid());

    let deadlock = |sql_state: &str, process_id: Option<&str>| {
        let (sql_state, process_id) = (sql_state.into(), process_id.map(str::to_owned));
        Failure { sql_state, process_id, deadlock: Some(NoDeadlock {}), ..observation() }
    };
    assert!(deadlock("40P01", Some("539")).is_valid());
    assert!(!deadlock("40P01", None).is_valid(), "it doesn't belong to this failure");
    assert!(!deadlock("53200", Some("539")).is_valid(), "this failure is no deadlock");
}

#[test]
fn a_view_says_that_a_time_has_no_zone_only_if_one_has_none() {
    let said = |times: &[Option<&str>]| {
        let rows = times.iter().map(|at| Failure { timestamp_utc: at.map(str::to_owned), ..observation() }).collect();
        let batch = NativeFailureBatch::<Failure> {
            source: "native-failures".into(),
            observed_from: "2026-11-13T12:00:00Z".into(),
            observed_until: "2026-11-13T12:00:02Z".into(),
            resource: None,
            observations: rows,
        };
        let view = words::view(&batch);
        (view.limitations)(&batch.observations).len()
    };
    let known = Some("2026-11-13T12:00:01.123000000Z");
    assert_eq!([said(&[]), said(&[known]), said(&[known, None])], [0, 1, 2]);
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

/// The table of an engine gets these answers from the row itself.
#[test]
fn a_row_of_a_read_is_about_who_writes_the_log_and_hides_the_values_of_its_statement() {
    use culprit_protocol::{DefinitionFields, declared_reads::AnyRow};
    let mut failure = observation();
    failure.statement = DefinitionPayload::from_redacted_text("SELECT 'private-token' FROM items".into());
    let row: &mut dyn AnyRow = &mut failure;
    assert_eq!(row.scope(), MeasurementScope::Node);
    assert!(row.is_valid_row());
    assert_eq!(row.row_key().unwrap(), observation().key().unwrap());
    let mut fields = DefinitionFields::new("");
    row.record_texts(&mut fields);
    let places: Vec<_> = fields.into_references().into_iter().map(|at| at.pointer.to_string()).collect();
    assert_eq!((places, row.places()), (vec!["/statement".to_owned()], vec!["statement"]));
    row.mask_texts(PROFILE.grammar());
    assert!(!serde_json::to_string(&failure).unwrap().contains("private-token"));
}
