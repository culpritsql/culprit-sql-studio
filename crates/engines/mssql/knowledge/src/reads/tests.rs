//! `dev/captured_read_trial.py` counts the edits of a new read and compiles nothing. So its read is compiled here.
use super::*;
use crate::session::FrozenRequest;

#[ts_rs::writer]
mod texts;
#[path = "../../../../../../dev/captured_read_trial/read.rs"]
mod trial;

/// Only a row of the table gives a read its place. This read has none, so it takes another one's.
impl Listed for trial::SecurityPredicates {
    const NAME: DeclaredRead = DeclaredRead::MissingIndexes;
    const DATASET: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::MissingIndexes);
    fn into_fact<Request, Source, Row>(_: Self::Row) -> MssqlFact<Request, Source, Row> {
        unreachable!("nobody saves a row of the trial")
    }
}

#[test]
fn the_read_of_the_trial_is_a_whole_read() {
    fn opens<R: PointRead>() -> CaptureRead {
        fn asks<Request: FrozenRequest>(_: Request) {}
        asks(Point::<R>::default());
        CaptureRead::declared::<R>()
    }
    let read = opens::<trial::SecurityPredicates>();
    assert_eq!(read.id, trial::SecurityPredicates::RECIPE.id.name());
    assert_eq!(trial::SecurityPredicates::recordings().len(), 1);
}

/// Workspace refuses a capture that still awaits its check. With that answer the trial would count too few edits.
#[test]
fn the_read_of_the_trial_could_be_merged() {
    assert!(!matches!(trial::SecurityPredicates::READ_BY, ScanUse::AwaitsCheck(_) | ScanUse::NotCollected));
}
