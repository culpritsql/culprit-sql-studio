use super::{CleanupCapture, CleanupHorizon, CleanupRow, read};
use crate::retention::{RetentionCoverage, RetentionObservation, RetentionSnapshot};
use culprit_model::Counter;
use culprit_model::{StateSourceCoverage, resources::CLEANUP_SLOT_ATTENTION_XIDS};
use culprit_protocol::{StateSnapshotDescription, text_query::Row};

const AT: &str = "2026-11-13T08:00:00Z";

fn slot(name: &str, distance: Option<u64>) -> RetentionObservation {
    let values = serde_json::json!({
        "native_id": name, "name": name, "native_scope": "server", "observed_at": AT,
        "active": false, "data_xmin": "1234", "data_xmin_age": distance.map(|age| age.to_string()),
    });
    read::decode(&Row::from_fields([
        ("native_source".into(), Some(read::Kind::Slot.source().into())),
        ("native_values".into(), Some(values.to_string())),
    ]))
    .unwrap()
}

fn snapshot() -> StateSnapshotDescription<()> {
    let sources = read::sources()
        .into_iter()
        .map(|source| {
            let count =
                if source == read::Kind::Slot.source() { 2 } else { u32::from(source == RetentionCoverage::SOURCE) };
            StateSourceCoverage::collected(source, count)
        })
        .collect();
    StateSnapshotDescription { dataset: (), observed_from: AT.into(), observed_until: AT.into(), records: 3, sources }
}

#[test]
fn authenticated_native_rows_preserve_ties_and_unknown_distances_veto_the_horizon() {
    let header = snapshot();
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let first = slot("first", Some(CLEANUP_SLOT_ATTENTION_XIDS));
    let first_key = first.key().unwrap();
    let first_row = || CleanupRow::Holder { source: &first.source, key: &first_key, holder: &first };
    for age in [Some(CLEANUP_SLOT_ATTENTION_XIDS), None] {
        let second = slot("second", age);
        let second_key = second.key().unwrap();
        let second_row = || CleanupRow::Holder { source: &second.source, key: &second_key, holder: &second };
        let rows = [
            Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage }),
            Some(first_row()),
            Some(second_row()),
        ];
        let capture = || CleanupCapture::from_snapshot("shop", &header).unwrap();
        let roster = capture().qualify(rows.into_iter()).unwrap();
        if age.is_none() {
            assert!(roster.pin(first_row()).is_none());
            assert!(roster.pin(second_row()).is_none());
            continue;
        }
        let pin = roster.pin(first_row()).unwrap();
        assert_eq!(pin.horizon, CleanupHorizon::Data);
        assert_eq!(pin.native_xid, "1234");
        assert_eq!(roster.pin(second_row()).unwrap().name, "second");
        assert!(capture().matches_pin(first_row(), &pin));
        assert!(!capture().matches_pin(second_row(), &pin));
    }
}

#[test]
fn saved_holders_need_the_one_row_that_says_what_the_reads_cover() {
    let header = snapshot();
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let (first, second) = (slot("first", Some(5)), slot("second", None));
    let keys = [first.key().unwrap(), second.key().unwrap()];
    let covered =
        || Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage });
    let held = || {
        [(&first, &keys[0]), (&second, &keys[1])]
            .map(|(holder, key)| Some(CleanupRow::Holder { source: &holder.source, key, holder }))
    };
    let read = |rows: Vec<Option<CleanupRow<'_>>>| RetentionSnapshot::from_rows(&header.sources, rows, true);

    let saved = read([covered()].into_iter().chain(held()).collect()).unwrap().unwrap();
    assert_eq!(saved.holders, [first.clone(), second.clone()]);
    assert_eq!(saved.sources.len(), coverage.native_sources.len());
    assert!(read(held().into()).unwrap().is_none(), "the holders alone don't say which one is the oldest");
    assert!(read(vec![covered(), covered()]).is_err());
    assert!(read(vec![covered(), None]).is_err(), "a row of another kind");
    assert!(RetentionSnapshot::from_rows(&[], [covered()], true).is_err(), "a covered source without its outcome");
}

#[test]
fn native_xid_age_and_embedded_counter_precision_use_their_declared_ranges() {
    use crate::retention::every_distance_known;

    let measured = |holder: &RetentionObservation| every_distance_known([holder], CleanupHorizon::Data);
    assert!(measured(&slot("maximum", Some(i32::MAX as u64))));
    let mut row = slot("outside", Some(i32::MAX as u64 + 1));
    assert!(!measured(&row));
    row.source = "embedded.retainer-source".to_owned();
    row.horizons[0].transactions_behind = Some(Counter::new(u64::MAX));
    assert!(measured(&row));
    assert_eq!(row.transactions_behind(CleanupHorizon::Data), Some(u64::MAX));
    row.horizons[0].transactions_behind = None;
    assert!(!measured(&row));
}

#[test]
fn unrecognized_duplicate_and_incomplete_capture_rows_cannot_nominate_a_holder() {
    let mut header = snapshot();
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let holder = slot("slot", Some(CLEANUP_SLOT_ATTENTION_XIDS));
    let key = holder.key().unwrap();
    let row = || CleanupRow::Holder { source: &holder.source, key: &key, holder: &holder };
    for extra in [None, Some(row())] {
        let rows = [
            Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage }),
            Some(row()),
            extra,
        ];
        assert!(CleanupCapture::from_snapshot("shop", &header).unwrap().qualify(rows.into_iter()).is_none());
    }
    header.sources[0].complete_scope = false;
    assert!(CleanupCapture::from_snapshot("shop", &header).is_none());
}
