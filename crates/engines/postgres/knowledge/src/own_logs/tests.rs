use super::*;
use culprit_model::{error_detail::CollectionStop, plan::NativeLogLimits};
use culprit_protocol::{
    own_failures::OwnFailures,
    own_logs::{LogRecords, SuppliedLog},
};

type Own = PostgresFact<(), (), (), (), (), ()>;

fn format(option: &str) -> &'static LogFormat<Own, ()> {
    <Own as OwnLogs<()>>::FORMATS.iter().find(|format| format.names.option == option).unwrap()
}

/// Read a page of a server that started at `epoch`.
fn page(option: &str, text: &str, last: bool, epoch: &str) -> Result<PageRows<Own>> {
    let page = LogPage { bytes: text.as_bytes(), limits: NativeLogLimits::default(), last, epoch };
    (format(option).follow.expect("a collector can follow it"))(&page)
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

#[test]
fn a_record_from_before_the_servers_start_belongs_to_another_file() {
    for (option, record) in files() {
        let error = page(option, &record, true, "2026-11-29T12:00:01Z").err().expect("another server wrote it");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{option}");
    }
}

#[test]
fn the_file_sharing_path_refuses_a_log_owned_by_a_running_instance() {
    use crate::native_failures::log::PostgresLogFailuresSnapshot;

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
