use super::*;
use culprit_model::plan::NativeLogLimits;
use culprit_mssql_portable::plan::MssqlExtendedEventObservation;
use culprit_protocol::own_logs::{LogRecords, SuppliedLog};

type Own = MssqlFact<(), (), ()>;
type Records = LogRecords<Vec<MssqlExtendedEventObservation>, ()>;

const XEL: &[u8] = include_bytes!("../../../portable/src/plan/test_support/mssql-events.sample.xel");
const XML: &[u8] =
    br#"<events><event name="attention" package="sqlserver" timestamp="2020-01-01T14:00:00+02:00"/></events>"#;

fn read(extension: &str, bytes: &[u8]) -> Records {
    let format = <Own as OwnLogs<()>>::FORMATS.iter().find(|format| format.names.extension == Some(extension));
    (format.unwrap().read)(&SuppliedLog { bytes, limits: NativeLogLimits::default(), complete: true, artifact: "file" })
}

#[test]
fn each_extension_reads_its_own_kind_of_file_and_refuses_the_other() {
    for (extension, own, other) in [("xel", XEL, XML), ("xml", XML, XEL)] {
        let records = read(extension, own);
        assert!(!records.rows.is_empty() && records.stopped.is_none(), "{extension}");
        let events = records.events.unwrap();
        assert_eq!(events.locations.len(), records.rows.len(), "{extension}");
        assert_eq!(events.timeline.len() + events.unplaced_positions.len(), records.rows.len(), "{extension}");
        let refused = read(extension, other);
        assert!(refused.rows.is_empty() && refused.stopped.is_some() && refused.events.is_none(), "{extension}");
    }
}

#[test]
fn a_file_without_events_was_still_read_as_a_list_of_events() {
    let records = read("xml", b"<events/>");
    assert!(records.rows.is_empty() && records.stopped.is_none());
    assert!(records.events.unwrap().timeline.is_empty());
}
