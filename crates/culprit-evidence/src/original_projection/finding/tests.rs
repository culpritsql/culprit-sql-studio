use super::{FindingLinks, MAX_DERIVED_REFERENCES};
use crate::original_projection::tests::receipt;
use culprit_model::{identity::NativeIdentity, plan::digest, serialization::json_size};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
};
use std::{cmp::Reverse, collections::BTreeMap};

const MAX: u32 = MAX_DERIVED_REFERENCES as u32;

fn link(ordinal: u32) -> DiagnosticEvidenceRef {
    let capture = receipt("orders", "owner", "1", "1");
    DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id("orders", TelemetryStream::QueryRuntime).unwrap(),
        capture: capture.capture,
        manifest_sha256: capture.manifest_sha256,
        source_scope_id: capture.source_scope_id,
        stream: TelemetryStream::QueryRuntime,
        native_key: NativeRecordIdentity::Runtime(NativeIdentity::new(format!("{ordinal:04}"))),
        record_id: digest(&ordinal.to_be_bytes()),
        payload_sha256: digest(b"payload"),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: ordinal,
    }
}

fn choose<Rank: Ord>(candidates: impl IntoIterator<Item = (u32, Rank)>) -> FindingLinks {
    FindingLinks::choose(candidates.into_iter().collect::<BTreeMap<_, _>>(), |ordinal| Ok(link(ordinal))).unwrap()
}

/// The rows that a reader sees, and how many the finding says are missing.
fn seen(links: FindingLinks) -> (Vec<u32>, Option<u32>) {
    let (inputs, unlinked) = links.finish();
    assert!(culprit_protocol::derived_diagnosis::validation::valid_receipts(&inputs));
    (inputs.iter().map(|link| link.row_ordinal).collect(), unlinked.map(u32::from))
}

#[test]
fn a_finding_links_up_to_256_rows_and_counts_the_others() {
    let all = (0..MAX).collect::<Vec<_>>();
    assert_eq!(seen(choose(all.iter().rev().map(|&row| (row, ())))), (all.clone(), None));
    assert_eq!(seen(choose((0..=MAX).map(|row| (row, ())))), (all.clone(), Some(1)));
    let twice = (0..MAX + 44).chain([0, 1]).map(|row| Ok(link(row)));
    assert_eq!(seen(FindingLinks::first(twice).unwrap()), (all.clone(), Some(44)), "a repeated row counts once");
    let twice = (0..MAX).chain([0]).map(|row| Ok(link(row)));
    assert_eq!(seen(FindingLinks::first(twice).unwrap()), (all, None));
}

#[test]
fn the_costliest_rows_are_linked_and_a_reader_sees_them_in_their_own_order() {
    let cost = |row: u32| (!row.is_multiple_of(100)).then_some(row);
    let (rows, unlinked) = seen(choose((0..MAX + 44).map(|row| (row, Reverse(cost(row))))));
    // The three rows without a known cost go first, and then the 41 cheapest ones.
    assert_eq!(unlinked, Some(44));
    assert_eq!(rows, (0..MAX + 44).filter(|row| *row > 41 && row % 100 != 0).collect::<Vec<_>>());
}

#[test]
fn the_rows_of_named_objects_get_their_links_before_any_measured_row() {
    let measured = || choose((0..MAX).map(|row| (row, Reverse(row))));
    let objects = || choose((1000..1003).map(|row| (row, ())));
    let expected = (3..MAX).chain(1000..1003).collect::<Vec<_>>();
    assert_eq!(seen(measured().with_objects(objects())), (expected, Some(3)));
    assert_eq!(seen(measured().with_objects(FindingLinks::default())), seen(measured()));
    assert_eq!(seen(FindingLinks::default().with_objects(objects())), seen(objects()));
    let many = choose((1000..1000 + MAX + 5).map(|row| (row, ())));
    assert_eq!(seen(measured().with_objects(many)), ((1000..1000 + MAX).collect(), Some(MAX + 5)));
}

#[test]
fn a_record_without_room_for_every_link_keeps_the_most_important_ones() {
    let bytes = json_size(&link(0), usize::MAX).unwrap() + 1;
    let rest = |room| {
        let mut links = choose((0..4).map(|row| (row, Reverse(row))));
        links.fit(room);
        seen(links)
    };
    assert_eq!(rest(4 * bytes), (vec![0, 1, 2, 3], None));
    assert_eq!(rest(4 * bytes - 1), (vec![1, 2, 3], Some(1)));
    assert_eq!(rest(bytes), (vec![3], Some(3)));
    assert_eq!(rest(0), (vec![], Some(4)));
}
