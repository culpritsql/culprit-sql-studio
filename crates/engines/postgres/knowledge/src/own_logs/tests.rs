use super::*;
use culprit_model::plan::NativeLogLimits;
use culprit_protocol::own_logs::{LogRecords, SuppliedLog};

type Own = PostgresFact<(), (), (), (), (), ()>;

fn read(option: &str, text: &str, complete: bool) -> LogRecords<Vec<PostgresLogFailureObservation>, ()> {
    let format = <Own as OwnLogs<()>>::FORMATS.iter().find(|format| format.names.option == option).unwrap();
    let limits = NativeLogLimits::default();
    (format.read)(&SuppliedLog { bytes: text.as_bytes(), limits, complete, artifact: "file" })
}

/// PostgreSQL 13 writes 24 columns, and later versions write 26.
fn csv(columns: usize) -> String {
    let mut fields = [""; 26];
    (fields[0], fields[11], fields[12]) = ("2026-11-29 12:00:00 UTC", "ERROR", "53200");
    fields[..columns].join(",")
}

const JSON: &str = r#"{"timestamp":"2026-11-29 12:00:00 UTC","error_severity":"ERROR","state_code":"53200"}"#;

#[test]
fn each_option_reads_the_layout_that_it_names() {
    let files = [("json", JSON.to_owned()), ("csv13", csv(24)), ("csv", csv(26))];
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
