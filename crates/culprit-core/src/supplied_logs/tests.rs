use super::{FollowedLog, LogEvidence, LogInput, inputs};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind, plan::NativeLogLimits};
use culprit_portable_roster::engine_ids::{POSTGRES, YUGABYTE};
use culprit_protocol::own_logs::{LogPage, SuppliedLog};
use std::collections::BTreeSet;

fn read(input: &LogInput, from: &str, now: fn() -> String) -> LogEvidence {
    let log = SuppliedLog { bytes: b"", limits: NativeLogLimits::default(), complete: true, artifact: "artifact" };
    input.read(&log, from.into(), now)
}

#[test]
fn a_supplied_log_needs_ordered_utc_bounds_and_belongs_to_the_engine_that_read_it() {
    assert!(!inputs().is_empty());
    for input in inputs() {
        let fact = read(input, "2026-01-10T01:00:00Z", || "2026-01-10T01:00:01Z".into()).rows.unwrap();
        assert_eq!(fact.engine(), input.engine, "{}", input.names.format);
        assert_eq!(fact.native_failures_count(), Some(0));
        for (from, now) in [
            ("2026-01-10T01:00:02Z", (|| "2026-01-10T01:00:01Z".into()) as fn() -> String),
            ("2026-01-10T01:00:00Z", || "2026-01-10T02:00:01+01:00".into()),
        ] {
            assert!(read(input, from, now).rows.is_none(), "{} from {from}", input.names.format);
        }
    }
}

/// A person chooses a format by its option, and a saved analysis by its name. An extension may stand for one only.
#[test]
fn no_two_formats_share_a_name_an_option_or_an_extension() {
    let count = inputs().len();
    let names: BTreeSet<_> = inputs().iter().map(|input| input.names.format).collect();
    let options: BTreeSet<_> = inputs().iter().map(|input| input.names.option).collect();
    assert_eq!((names.len(), options.len()), (count, count));
    let extensions = || inputs().iter().filter_map(|input| input.names.extension);
    assert_eq!(extensions().collect::<BTreeSet<_>>().len(), extensions().count());
    for input in inputs() {
        assert!(culprit_model::SourceId::parse(input.names.source).is_ok(), "{}", input.names.source);
    }
}

#[test]
fn every_log_that_can_be_followed_reads_a_page_without_a_record() {
    assert!(FollowedLog::all().next().is_some());
    for (log, is_vouched_for) in FollowedLog::all().flat_map(|log| [(log, false), (log, true)]) {
        let (limits, epoch) = (NativeLogLimits::default(), "2026-01-10T01:00:00Z");
        let page = LogPage { bytes: b"", limits, last: false, epoch, is_vouched_for };
        let read = log.read(&page, "native-failures").unwrap();
        assert_eq!((read.records.len(), read.bytes), (0, 0), "{} {}", log.engine(), log.option());
        assert!(read.left_out.is_empty() && log.began(b"").is_none());
    }
}

#[test]
fn a_log_belongs_to_a_server_of_the_engine_and_of_the_kind_that_writes_it() {
    let writers =
        [("json", POSTGRES, SharedResourceKind::Instance), ("yugabyte-json", YUGABYTE, SharedResourceKind::Node)];
    for (option, engine, kind) in writers {
        let log = FollowedLog::all().find(|log| log.option() == option).unwrap();
        for asked in [POSTGRES, YUGABYTE] {
            for other in [SharedResourceKind::Instance, SharedResourceKind::Node, SharedResourceKind::Cluster] {
                let (namespace, native) = (NativeIdentity::new("fixture-server"), NativeIdentity::new("fixture"));
                let server = SharedResourceIdentity { engine: asked.clone(), kind: other, namespace, native };
                assert_eq!(log.is_written_by(&server), asked == engine && other == kind, "{option} {server:?}");
            }
        }
    }
}
