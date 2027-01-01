use super::*;
use crate::{family::server_log::words::recorded_failure, native_failures::PostgresLogFailureObservation};
use culprit_model::Result;
use culprit_model::{
    error_detail::CollectionStop,
    plan::{DefinitionPayload, NativeLogLimits},
};
use culprit_protocol::{
    own_failures::OwnFailures,
    own_logs::{LogPage, LogRecords, PageRows, SuppliedLog},
};

type Own = PostgresFact<(), (), (), (), (), ()>;

fn format(option: &str) -> &'static LogFormat<Own, ()> {
    <Own as OwnLogs<()>>::FORMATS.iter().find(|format| format.names.option == option).unwrap()
}

/// Read a page of a server that started at `epoch`.
fn page(option: &str, text: &str, last: bool, epoch: &str) -> Result<PageRows<Own>> {
    let limits = NativeLogLimits::default();
    let page = LogPage { bytes: text.as_bytes(), limits, last, epoch, is_vouched_for: true };
    (format(option).follow.as_ref().expect("a collector can follow it").next)(&page)
}

fn read(option: &str, text: &str, complete: bool) -> LogRecords<Vec<PostgresLogFailureObservation>, ()> {
    let limits = NativeLogLimits::default();
    (format(option).read)(&SuppliedLog { bytes: text.as_bytes(), limits, complete, artifact: "file" })
}

/// PostgreSQL 13 writes 24 columns, and later versions write 26.
fn csv(columns: usize) -> String {
    let mut fields = [""; 26];
    (fields[0], fields[11], fields[12]) = ("2026-11-29 12:00:00 UTC", "ERROR", "53200");
    fields[..columns].join(",")
}

/// One record in each layout.
fn files() -> [(&'static str, String); 3] {
    [("json", JSON.to_owned()), ("csv13", csv(24)), ("csv", csv(26))]
}

const JSON: &str = r#"{"timestamp":"2026-11-29 12:00:00 UTC","error_severity":"ERROR","state_code":"53200"}"#;

#[test]
fn each_option_reads_the_layout_that_it_names() {
    let files = files();
    for (option, _) in &files {
        for (of, text) in &files {
            let records = read(option, text, true);
            assert_eq!(records.rows.len(), usize::from(option == of), "{option} reads {of}");
            assert!(records.events.is_none(), "a log of PostgreSQL isn't a list of events");
        }
    }
}

#[test]
fn the_last_record_of_a_file_that_was_not_read_whole_is_left_out() {
    let text = format!("{JSON}\n{JSON}");
    assert_eq!(read("json", &text, true).rows.len(), 2);
    assert_eq!(read("json", &text, false).rows.len(), 1);
}

#[test]
fn a_page_of_a_log_ends_behind_its_last_whole_record() {
    for (option, record) in files() {
        let text = format!("{record}\n{record}");
        let growing = page(option, &text, false, "2026-11-29T12:00:00Z").unwrap();
        assert_eq!((growing.rows.len(), growing.bytes), (1, record.len() + 1), "{option}");
        let ended = page(option, &text, true, "2026-11-29T12:00:00Z").unwrap();
        assert_eq!((ended.rows.len(), ended.bytes), (2, text.len()), "{option}");
        for (key, fact) in &ended.rows {
            assert_eq!(*key, fact.event().expect("a row of the log").key().unwrap());
        }
        assert_ne!(ended.rows[0].0, ended.rows[1].0);
    }
}

/// A value can also stand in the message, its detail, its context and its hint. None of these goes on.
#[test]
fn a_followed_log_shows_the_statement_without_its_values_and_who_ran_it() {
    let record = r#"{"timestamp":"2026-11-29 12:00:00 UTC","error_severity":"ERROR","state_code":"23505","user":"batch",
        "dbname":"shop","application_name":"nightly-import","remote_host":"192.0.2.7","message":"m private@example.test",
        "detail":"Key (email)=(private@example.test) already exists.","context":"c private@example.test",
        "hint":"h private@example.test","statement":"INSERT INTO people (email) VALUES ('private@example.test')"}"#;
    let page = page("json", &format!("{}\n", record.replace('\n', "")), false, "2026-11-29T12:00:00Z").unwrap();
    let [(_, fact)] = page.rows.as_slice() else { panic!("one failure") };
    let failed = recorded_failure(fact.event().unwrap());
    let DefinitionPayload::Available { text, .. } = failed.statement.unwrap() else { panic!("its statement") };
    assert_eq!(text, "INSERT INTO people (email) VALUES ('?')");
    let client = failed.client.unwrap();
    let who = [&client.user, &client.application, &client.host].map(|name| name.as_deref().unwrap());
    assert_eq!((who, failed.database), (["batch", "nightly-import", "192.0.2.7"], Some("shop")));
    let saved = serde_json::to_string(fact.event().unwrap()).unwrap();
    assert!(!saved.contains("private"), "{saved}");
}

/// Somebody vouches for one file, and the collector found the other in a folder.
#[test]
fn a_page_with_a_long_record_has_its_failure_and_those_behind_it() {
    let long = "('one row'), ".repeat(20_000);
    for (option, record) in files() {
        let long = match option {
            "json" => record.replacen('{', &format!(r#"{{"statement":"SELECT {long}","#), 1),
            _ => record.replacen("53200,,", &format!("53200,\"{long}\","), 1),
        };
        let text = format!("{long}\n{record}\n");
        for is_vouched_for in [true, false] {
            let (bytes, limits) = (text.as_bytes(), NativeLogLimits::default());
            let page = LogPage { bytes, limits, last: false, epoch: "2026-11-29T12:00:00Z", is_vouched_for };
            let page = (format(option).follow.as_ref().unwrap().next)(&page).unwrap();
            assert_eq!((page.rows.len(), page.bytes), (2, text.len()), "{option}");
            assert!(page.left_out.is_empty(), "{option}");
        }
    }
}

#[test]
fn a_record_from_before_the_servers_start_belongs_to_another_file() {
    for (option, record) in files() {
        let error = page(option, &record, true, "2026-11-29T12:00:01Z").err().expect("another server wrote it");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{option}");
    }
}

#[test]
fn the_file_sharing_path_refuses_a_log_owned_by_a_running_instance() {
    use crate::native_failures::PostgresLogFailuresSnapshot;

    let batch = PostgresLogFailuresSnapshot {
        source: SOURCE.into(),
        observed_from: "2026-11-29T12:00:00Z".into(),
        observed_until: "2026-11-29T12:00:01Z".into(),
        observations: read("json", JSON, true).rows,
        resource: None,
    };
    let share = <Own as OwnLogs<()>>::share_log_file;
    for disclosure in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
        let mut file = Own::LogFailures(Box::new(batch.clone()));
        assert!(share(&mut file, disclosure));
        let instance = crate::instance::endpoint("192.0.2.1", "5432", "42").unwrap();
        let server = PostgresLogFailuresSnapshot { resource: Some(instance), ..batch.clone() };
        let mut bound = Own::LogFailures(Box::new(server));
        assert!(!share(&mut bound, disclosure));
    }
}

/// Two failures can say the same. Only their places in the file tell them apart.
#[test]
fn a_failure_has_the_key_of_its_own_place() {
    use crate::transaction_metadata::test_support::request::Fact;
    use culprit_protocol::SamplePayload;
    let rows = read("json", &format!("{JSON}\n{JSON}"), true).rows;
    let keys: Vec<_> = rows.iter().map(|row| row.key().unwrap()).collect();
    for (place, row) in rows.into_iter().enumerate() {
        let row = Fact::PostgresLog(Box::new(row));
        for (of, key) in keys.iter().enumerate() {
            assert_eq!(row.matches_sample_key(key), of == place, "row {place} with the key of row {of}");
        }
    }
}
