use super::{CollectionBudget, CollectionReadFields, CollectionStop, FrozenStream, SnapshotBuffer, SnapshotRecord};

#[test]
fn typed_frozen_and_paged_records_use_the_same_encoded_row_charge() {
    let budget = CollectionBudget { page_rows: 1, page_bytes: 1040, ..Default::default() };
    let mut frozen = FrozenStream::new(vec![1_u32, 2]);
    let mut paged = SnapshotBuffer::new(vec![record(1_u32), record(2)], &budget).unwrap();
    for (cursor, expected) in [(None, 1_u32), (Some("1"), 2)] {
        let CollectionReadFields::Page { records, next_cursor } = frozen.page(cursor, &budget).unwrap() else {
            panic!("expected a page")
        };
        let batch = paged.next_batch().unwrap();
        assert_eq!(records, [expected]);
        assert_eq!(batch.rows[0].record, expected);
        assert_eq!(batch.complete, next_cursor.is_none());
    }
    assert!(frozen.is_drained());

    let budget = CollectionBudget { page_bytes: 1024, ..budget };
    let mut frozen = FrozenStream::new(vec![1_u32]);
    assert!(matches!(frozen.page(None, &budget).unwrap(), CollectionReadFields::Stopped(CollectionStop::ByteLimit)));
    assert!(!frozen.is_drained());
    let mut paged = SnapshotBuffer::new(vec![record(1)], &budget).unwrap();
    assert!(matches!(paged.next_batch(), Err(err) if CollectionStop::from_error(&err) == CollectionStop::ByteLimit));
}
use std::cell::Cell;

struct Observed<'a> {
    visits: &'a Cell<usize>,
    invalid: &'a Cell<bool>,
    value: &'static str,
}

impl serde::Serialize for Observed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.visits.set(self.visits.get() + 1);
        if self.invalid.get() {
            return Err(serde::ser::Error::custom("private native row"));
        }
        serializer.serialize_str(self.value)
    }
}

fn record<T>(value: T) -> SnapshotRecord<T> {
    SnapshotRecord { source: "fixture".into(), record: value, complete_scope: true }
}

#[test]
fn each_native_payload_is_measured_once_even_when_the_page_breaks_before_it() {
    let count = Cell::new(0);
    let valid = Cell::new(false);
    let values = || ["é", "\n"].map(|value| Observed { visits: &count, invalid: &valid, value });
    let budget = CollectionBudget { page_bytes: 1028, ..Default::default() };
    let mut frozen = FrozenStream::new(values().into());
    let mut snapshot = SnapshotBuffer::new(values().map(record).into(), &budget).unwrap();
    assert_eq!(snapshot.payload_bytes(), 8);
    assert_eq!(count.get(), 2);
    for (cursor, expected) in [(None, "é"), (Some("1"), "\n")] {
        let CollectionReadFields::Page { records, next_cursor } = frozen.page(cursor, &budget).unwrap() else {
            panic!("expected a page")
        };
        let batch = snapshot.next_batch().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].value, expected);
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].record.value, expected);
        assert_eq!(batch.complete, next_cursor.is_none());
        assert_eq!(count.get(), 4);
    }
    assert!(frozen.is_drained());
}

#[test]
fn a_failed_page_preserves_the_original_cursor_and_every_unpublished_row() {
    let count = Cell::new(0);
    let good = Cell::new(false);
    let invalid = Cell::new(true);
    let first = Observed { visits: &count, invalid: &good, value: "first" };
    let next = Observed { visits: &count, invalid: &invalid, value: "next" };
    let mut frozen = FrozenStream::new(vec![first, next]);
    let budget = CollectionBudget::default();
    let Err(error) = frozen.page(None, &budget) else { panic!("invalid serializer was accepted") };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert!(!format!("{error}").contains("private native row"));
    assert!(!frozen.is_drained());
    assert!(frozen.page(Some("1"), &budget).is_err());
    invalid.set(false);
    let CollectionReadFields::Page { records, next_cursor } = frozen.page(None, &budget).unwrap() else {
        panic!("expected retry to deliver the original page")
    };
    assert_eq!(records.iter().map(|row| row.value).collect::<Vec<_>>(), ["first", "next"]);
    assert_eq!(count.get(), 3);
    assert!(next_cursor.is_none() && frozen.is_drained());
    assert!(frozen.page(None, &budget).is_err());
}

#[test]
fn snapshot_admission_limits_the_sum_of_escaped_payloads() {
    let budget = CollectionBudget { page_bytes: 1024, total_bytes: 1024, ..Default::default() };
    let records = |rows| vec![record("\n".repeat(255)), record("\n".repeat(rows))];
    let snapshot = SnapshotBuffer::new(records(255), &budget).unwrap();
    assert_eq!(snapshot.payload_bytes(), 1024);
    assert!(matches!(SnapshotBuffer::new(records(256), &budget),
        Err(error) if CollectionStop::from_error(&error) == CollectionStop::ByteLimit));
}

#[test]
fn empty_frozen_stream_finishes_and_rejects_a_second_read() {
    let mut stream = FrozenStream::<u32>::new(vec![]);
    assert!(matches!(
        stream.page(None, &CollectionBudget::default()).unwrap(),
        CollectionReadFields::Page { next_cursor: None, .. }
    ));
    assert!(stream.page(None, &CollectionBudget::default()).is_err());
}
