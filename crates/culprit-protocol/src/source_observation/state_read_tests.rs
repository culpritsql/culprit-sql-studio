//! What a read recorded about itself decides which rules it can stand under.
use super::*;
use culprit_model::DatabaseIdentity;

type Capture = SourceObservation<&'static str, (), (), (), (), &'static str>;

const FROM: &str = "2020-01-01T00:00:00Z";
const UNTIL: &str = "2020-01-01T00:00:01Z";

fn asked() -> SourceReadHeader {
    let target = DatabaseIdentity::server(culprit_model::EngineId::from_static("one"), "shop", "host", 1, None);
    let execution = NativeReadContext {
        target: target.into(),
        partition: crate::SourcePartition::Target,
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
        database_writable: Some(true),
    };
    SourceReadHeader { focus_key: "question".into(), execution: Box::new(execution) }
}

fn finished(header: Option<SnapshotCaptureHeader<(), ()>>, scope: Option<&'static str>) -> Capture {
    let snapshot = StateSnapshotDescription {
        dataset: "statements",
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
        records: 0,
        sources: vec![],
    };
    Capture::Snapshot { snapshot, header, scope }
}

fn in_pages(header: Option<PagedCaptureHeader<()>>, scope: Option<&'static str>) -> Capture {
    let snapshot = PagedSnapshotDescription { dataset: "statements", observed_from: FROM.into(), sources: vec![] };
    Capture::PagedSnapshot { snapshot, header, scope }
}

#[test]
fn an_opening_operational_window_requires_both_the_dataset_and_a_valid_page() {
    type Read = SourceObservation<DatasetFields<()>, (), (), (), (), &'static str>;
    let page = |dataset, observed_from: &str, header, scope| {
        let snapshot =
            PagedSnapshotDescription { dataset, observed_from: observed_from.into(), sources: vec!["gauges".into()] };
        Read::PagedSnapshot { snapshot, header, scope }
    };
    let opening = |read: Read| read.opening_operational_window().map(str::to_owned);
    let operational = DatasetFields::Operational;
    let scoped = || Some(PagedCaptureHeader::SourceRead(asked()));
    assert_eq!(opening(page(operational, FROM, None, None)).as_deref(), Some(FROM));
    assert_eq!(opening(page(operational, FROM, scoped(), Some("scope"))).as_deref(), Some(FROM));
    assert_eq!(opening(page(operational, "invalid", None, None)), None);
    assert_eq!(opening(page(DatasetFields::Settings, FROM, None, None)), None);
    assert_eq!(opening(page(operational, FROM, scoped(), None)), None);
}

#[test]
fn a_state_says_what_was_read_and_whether_its_end_is_known() {
    for (capture, until) in [(finished(None, None), Some(UNTIL)), (in_pages(None, None), None)] {
        let read = capture.state_read().unwrap();
        assert_eq!((*read.dataset, read.observed_from, read.observed_until), ("statements", FROM, until));
    }
    let attempt = CollectorConnectionDescription {
        attempt: culprit_model::CaptureIdentity { observation_id: "attempt".into(), revision: None },
        snapshot_sha256: String::new(),
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
    };
    assert_eq!(Capture::CollectorConnection(attempt).state_read(), None);
}

#[test]
fn only_a_read_that_says_no_more_than_the_role_of_its_database_is_plain() {
    let header = asked();
    let question = ReadSays::Question(&header.execution);
    let role = || Some(SnapshotCaptureHeader::LocalResource { database_writable: true, shared_with: None });
    let answer = || Some(SnapshotCaptureHeader::SourceRead(header.clone()));
    let page = || Some(PagedCaptureHeader::SourceRead(header.clone()));
    for (capture, says, plain) in [
        (finished(None, None), ReadSays::Nothing, true),
        (in_pages(None, None), ReadSays::Nothing, true),
        (finished(role(), None), ReadSays::DatabaseRole, true),
        (finished(answer(), Some("scope")), question, false),
        (in_pages(page(), Some("scope")), question, false),
        // An answer whose question nobody recorded, and a scope that belongs to no question.
        (finished(answer(), None), ReadSays::More, false),
        (in_pages(page(), None), ReadSays::More, false),
        (finished(None, Some("scope")), ReadSays::More, false),
        (in_pages(None, Some("scope")), ReadSays::More, false),
        (finished(role(), Some("scope")), ReadSays::More, false),
    ] {
        assert_eq!(capture.state_read().map(|read| read.says), Some(says));
        assert_eq!(capture.is_plain_state(), plain, "{says:?}");
    }
}
