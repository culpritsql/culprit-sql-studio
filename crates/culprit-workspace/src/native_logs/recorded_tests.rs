//! What each log format returns for the same supplied files, whichever package reads them.
use super::*;
use culprit_model::{AdviceDisclosure, limits::OperationGuard};
use serde_json::{Map, Value, json};

const XEL: &[u8] = include_bytes!("../../../engines/mssql/portable/src/plan/test_support/mssql-events.sample.xel");
const RECORDED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/supplied-logs.sample.json");

fn failure(code: &str, more: Value) -> String {
    let mut record = json!({
        "timestamp": "2020-01-01 01:02:03.123 UTC", "state_code": code, "error_severity": "ERROR", "dbname": "shop",
        "pid": 539, "session_id": "5e0be100.21b", "session_start": "2020-01-01 00:00:00 UTC", "line_num": 7,
        "query_id": -9007199254740993_i64, "message": "message", "user": "reader", "remote_host": "app-1",
        "application_name": "billing", "statement": "SELECT 'value' FROM items WHERE id = 42"
    });
    record.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    record.to_string()
}

fn json_lines() -> String {
    let deadlock = "Process 539 waits for ShareLock on transaction 1; blocked by process 545.\n\
                    Process 545 waits for ShareLock on transaction 2; blocked by process 539.";
    [
        failure("53200", json!({})),
        failure("57014", json!({"message": "canceling statement due to statement timeout"})),
        "{broken".into(),
        failure("40P01", json!({"detail": deadlock})),
        failure("53200", json!({"timestamp": "2020-01-01 01:02:03 EET"})),
        failure("00000", json!({"error_severity": "LOG"})),
        failure("25P04", json!({"timestamp": "x".repeat(65)})),
    ]
    .join("\n")
}

fn csv(columns: usize) -> String {
    let mut fields = vec![""; 26];
    for (column, value) in [
        (0, "2020-01-01 01:02:03 UTC"),
        (2, "shop"),
        (3, "539"),
        (5, "5e0be100.21b"),
        (6, "7"),
        (8, "2020-01-01 00:00:00 UTC"),
        (11, "ERROR"),
        (12, "53200"),
        (13, "message"),
        (19, "SELECT 42"),
        (23, "client backend"),
        (24, "0"),
        (25, "-9007199254740993"),
    ] {
        fields[column] = value;
    }
    let line = fields[..columns].join(",");
    format!("{line}\n{line}\n")
}

fn events() -> String {
    let event = |name: &str, at: &str, data: &str| {
        format!(
            "<event name=\"{name}\" package=\"sqlserver\" timestamp=\"{at}\">{data}\
             <action name=\"session_id\" package=\"sqlserver\"><value>59</value></action>\
             <action name=\"client_app_name\" package=\"sqlserver\"><value>billing</value></action>\
             <action name=\"database_name\" package=\"sqlserver\"><value>shop</value></action>\
             <action name=\"sql_text\" package=\"sqlserver\"><value>SELECT 'value'</value></action></event>"
        )
    };
    let error = "<data name=\"error_number\"><value>1205</value></data><data name=\"severity\"><value>13</value></data>\
                 <data name=\"state\"><value>51</value></data>";
    format!(
        "<events>{}{}{}{}</events>",
        event("attention", "2020-01-01T14:00:00+02:00", ""),
        event("attention", "2026-10-25T03:30:00", ""),
        event("error_reported", "2020-01-01T12:00:00Z", error),
        event("sql_batch_completed", "2020-01-01T12:00:00Z", ""),
    )
}

/// Everything a reader of the analysis gets, without the two clocks of this run.
fn answers(input: &[u8], format: NativeLogFormat, limits: NativeLogLimits) -> Value {
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT).unwrap();
    let analysis = analyze_bytes_with(input, format, limits, &guard.handle()).unwrap();
    let complete = analysis.is_read_complete();
    let analysis = without_clocks(&analysis);
    let text = crate::presentation::native::retained(&analysis.report);
    let roster = culprit_portable_roster::builtin_roster();
    let shared = prepare_presentation(analysis.clone(), &roster, AdviceDisclosure::Redacted).unwrap();
    json!({"complete": complete, "read": analysis, "shared": shared.0, "text": text})
}

fn without_clocks(analysis: &NativeLogAnalysis) -> NativeLogAnalysis {
    let mut value = serde_json::to_value(analysis).unwrap();
    let batch = &mut value["evidence"]["fact"]["data"];
    let clock = |value: &Value| culprit_model::parse_utc_instant(value.as_str().unwrap()).unwrap();
    assert!(clock(&batch["observed_from"]) <= clock(&batch["observed_until"]));
    batch["observed_from"] = json!("2026-01-10T01:00:00Z");
    batch["observed_until"] = json!("2026-01-10T01:00:01Z");
    serde_json::from_value(value).unwrap()
}

/// After an intended change, `CULPRIT_UPDATE_GOLDEN=1` rewrites the file.
#[test]
fn every_format_returns_what_it_returned_before() {
    let usual = NativeLogLimits::default();
    let small = |input_bytes| NativeLogLimits { input_bytes, record_bytes: 2048, field_bytes: 1024, records: 2 };
    let (json, xml, csv13, csv) = (json_lines(), events(), csv(24), csv(26));
    let cases: [(&str, &[u8], NativeLogFormat, NativeLogLimits); 16] = [
        ("json", json.as_bytes(), NativeLogFormat::PostgresJson, usual),
        ("json cut off", json.as_bytes(), NativeLogFormat::PostgresJson, small(2048)),
        ("json empty", b"", NativeLogFormat::PostgresJson, usual),
        ("json not utf-8", &[0xff], NativeLogFormat::PostgresJson, usual),
        ("csv13", csv13.as_bytes(), NativeLogFormat::PostgresCsv13, usual),
        ("csv", csv.as_bytes(), NativeLogFormat::PostgresCsv, usual),
        ("csv of version 13", csv13.as_bytes(), NativeLogFormat::PostgresCsv, usual),
        ("csv13 of version 14", csv.as_bytes(), NativeLogFormat::PostgresCsv13, usual),
        ("xml", xml.as_bytes(), NativeLogFormat::MssqlExtendedEventsXml, usual),
        ("xml with few records", xml.as_bytes(), NativeLogFormat::MssqlExtendedEventsXml, small(8192)),
        ("xml without events", b"<events/>", NativeLogFormat::MssqlExtendedEventsXml, usual),
        ("xml not complete", b"<events><event", NativeLogFormat::MssqlExtendedEventsXml, usual),
        ("xel read as xml", XEL, NativeLogFormat::MssqlExtendedEventsXml, usual),
        ("xel", XEL, NativeLogFormat::MssqlExtendedEventsXel, usual),
        ("xel cut off", XEL, NativeLogFormat::MssqlExtendedEventsXel, small(40_000)),
        ("xml read as xel", xml.as_bytes(), NativeLogFormat::MssqlExtendedEventsXel, usual),
    ];
    let mut found: Map<String, Value> = Map::new();
    culprit_model::i18n::scope("en", || {
        for (name, input, format, limits) in cases {
            found.insert(name.into(), answers(input, format, limits));
        }
    });
    let options = formats::INPUTS.iter().map(|input| json!([input.name, input.format, input.engine]));
    found.insert("options".into(), options.collect());
    let extensions = formats::event_extensions().map(|extension| json!([extension, formats::event_format(extension)]));
    found.insert("extensions".into(), extensions.collect());

    let found = Value::Object(found);
    if std::env::var_os("CULPRIT_UPDATE_GOLDEN").is_some() {
        std::fs::write(RECORDED, serde_json::to_string_pretty(&found).unwrap() + "\n").unwrap();
    }
    let recorded: Value = serde_json::from_str(&std::fs::read_to_string(RECORDED).unwrap()).unwrap();
    for (name, answer) in recorded.as_object().unwrap() {
        assert_eq!(&found[name], answer, "{name}");
    }
    assert_eq!(found.as_object().unwrap().len(), recorded.as_object().unwrap().len());
}
