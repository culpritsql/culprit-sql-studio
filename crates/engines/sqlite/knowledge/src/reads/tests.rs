//! `dev/shared_check_trial.py --of captured_read_trial/sqlite` counts the edits of a new read and compiles nothing. So its
//! read is compiled here.
use super::*;

#[path = "../../../../../../dev/captured_read_trial/sqlite/read.rs"]
mod trial;

/// Only a row of the table gives a read its place. This read has none, so it takes another one's.
impl EngineTypes for trial::ColumnDefaults {
    type Row = <Self as FileRead>::Row;
    type Scope = FileScope;
    type Target = FileScope;
    type Dataset = FileDataset;
}
impl DeclaredRead for trial::ColumnDefaults {
    const READ: Read = Read::declared::<Self>(FileDataset::Sequences, true);
    fn valid_row(row: &trial::ColumnDefault) -> bool {
        culprit_protocol::declared_reads::ReadRow::is_valid(row)
    }
}

/// Workspace refuses a capture that still awaits its check. With that answer the trial would count too few edits.
#[test]
fn the_read_of_the_trial_could_be_merged() {
    let read = trial::ColumnDefaults::READ;
    assert_eq!((read.id, read.repeats.seconds()), ("sqlite.column-defaults", Some(3600)));
    assert!(!matches!(<trial::ColumnDefaults as FileRead>::READ_BY, ScanUse::AwaitsCheck(_) | ScanUse::NotCollected));
}

/// No file is read here, so the test answers what SQLite says of the example.
#[test]
fn the_read_of_the_trial_saves_what_it_says() {
    use culprit_protocol::declared_reads::test_support::Decisions;
    let row = ["orders", "items", "1 + 1"].map(|value| Some(value.to_owned())).to_vec();
    let rows = trial::ColumnDefaults::rows(&mut crate::session::Answers(vec![vec![row]])).unwrap();
    let (id, saves, example) =
        (trial::ColumnDefaults::READ.id, trial::ColumnDefaults::saves(), trial::ColumnDefaults::EXAMPLE);
    let mut decisions = Decisions::default();
    decisions.played(id, saves, example, vec![serde_json::to_value(rows).unwrap()]);
    assert_eq!(decisions.broken([id]), [""; 0]);
}

/// The type decides, not what an example has there, so a place that is mostly empty counts too.
/// `dev/generated_bindings.py` runs this, because only there the types say what they look like.
#[ts_rs::writer]
#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    use culprit_protocol::declared_reads::test_support::contracts::{holds_no_text, says_what_it_masks};
    macro_rules! rows {
        (
            shared { $($shared:ident = $shared_read:ty;)* }
            own { $($own:ident = $own_read:ty => $fact:ident($row:ty);)* }
        ) => {
            // Nothing masks a text in the form that every engine has.
            $(holds_no_text::<<$shared_read as FileRead>::Row>();)*
            // No row of a file has a request.
            $(says_what_it_masks::<$row, ()>();)*
        };
    }
    every_read! { rows }
    says_what_it_masks::<trial::ColumnDefault, ()>();
}
