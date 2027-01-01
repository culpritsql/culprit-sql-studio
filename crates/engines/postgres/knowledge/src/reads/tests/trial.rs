//! `dev/shared_check_trial.py --of captured_read_trial/postgres` counts the edits of a new read and compiles nothing. So its
//! read is compiled here.
use super::*;
use crate::fixtures::scripted::metadata_on_version;
use culprit_protocol::{
    declared_reads::{ReadRow, test_support::Decisions},
    saved_scan::ScanUse,
};
use read::{PostgresRowPolicy, RowPolicies};

#[path = "../../../../../../../dev/captured_read_trial/postgres/read.rs"]
pub(super) mod read;

/// Workspace refuses a capture that still awaits its check. With that answer the trial would count too few edits.
#[test]
fn the_read_of_the_trial_could_be_merged() {
    let read = Declared::of(RowPolicies::RECIPE, true, |_, _| Ok(vec![]));
    assert_eq!((read.id, read.is_guarded()), ("postgres.row-policies", false));
    assert!(!matches!(RowPolicies::READ_BY, ScanUse::AwaitsCheck(_) | ScanUse::NotCollected));
}

/// Only a row of the table gives a read to the pager, and this read has none. So the test asks and decodes by itself.
#[test]
fn the_read_of_the_trial_saves_what_it_says() {
    let owner = fixture_owner();
    let server = metadata_on_version(180_000, "f", "2026-11-14T00:00:00Z");
    let server = crate::instance::decode_metadata(&server, HOST, PORT).unwrap();
    let recording = RowPolicies::recorded(180_000, false);
    let answer = recording.rows(&RowPolicies::sql(&server, 3)).unwrap();
    let rows: Vec<PostgresRowPolicy> =
        answer.iter().map(|row| RowPolicies::decode(row, &server, owner.grammar()).unwrap()).collect();
    assert_ne!(rows[0].key().unwrap(), rows[1].key().unwrap());
    let mut decisions = Decisions::default();
    let example = format!("{recording:?}");
    decisions.played(
        RowPolicies::RECIPE.id.name(),
        RowPolicies::saves(),
        &example,
        vec![serde_json::to_value(rows).unwrap()],
    );
    assert_eq!(decisions.broken([RowPolicies::RECIPE.id.name()]), [""; 0]);
}
