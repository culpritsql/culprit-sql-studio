//! `dev/shared_check_trial.py --of captured_read_trial/yugabyte` counts the edits of a new read and compiles nothing. So its
//! read is compiled here.
use super::*;
use crate::{paged_capture::PageRow, reads::declaration::ListRead};
use culprit_protocol::declared_reads::test_support::Decisions;
use read::{LocalTablets, YsqlLocalTablet};

#[path = "../../../../../../../dev/captured_read_trial/yugabyte/read.rs"]
pub(super) mod read;

/// Only a row of the table gives a read its place. This read has none, so its rows go nowhere.
impl From<YsqlLocalTablet> for PageRow {
    fn from(_: YsqlLocalTablet) -> Self {
        unreachable!("no host plays this read")
    }
}

fn declared() -> Declared<Probe> {
    Declared::of(LocalTablets::RECIPE, true, every_statement::<LocalTablets>)
}

/// Workspace refuses a capture that still awaits its check. With that answer the trial would count too few edits.
#[test]
fn the_read_of_the_trial_could_be_merged() {
    assert_eq!((declared().id, declared().is_guarded()), ("yugabyte.local-tablets", false));
    assert_eq!(declared().limit, CollectionBudget::upper_limits());
    assert!(matches!(LocalTablets::FORM, Form::Pages(_)));
    assert!(!matches!(LocalTablets::READ_BY, ScanUse::AwaitsCheck(_) | ScanUse::NotCollected));
}

#[test]
fn the_read_of_the_trial_saves_what_it_says() {
    let server = decode_probe(&servers()[0], Some(NODE.into())).unwrap();
    let asked = Asked { server: &server, node: NODE, budget: &declared().limit, rows: 3 };
    let recording = LocalTablets::recordings().remove(0);
    let answer = recording.rows(&LocalTablets::sql(&asked).unwrap()).unwrap();
    let rows: Vec<_> = answer.iter().map(|row| LocalTablets::decode(row, &asked).unwrap()).collect();
    let mut decisions = Decisions::default();
    let example = format!("{recording:?}");
    decisions.played(declared().id, LocalTablets::saves(), &example, vec![serde_json::to_value(rows).unwrap()]);
    assert_eq!(decisions.broken([declared().id]), [""; 0]);
}
