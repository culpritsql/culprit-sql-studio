//! `dev/captured_read_trial.py` counts the edits of a new read and compiles nothing. So its read is compiled here.
use super::*;
use crate::session::FrozenRequest;

mod checked;
mod histories;
mod own;
mod pages;
mod played;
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

#[test]
fn a_proof_covers_only_subjects_of_its_own_kind() {
    use culprit_model::SharedResourceKind::Instance;
    use culprit_protocol::recipes::RecipeSubject::{Database, Shared};
    let of_database = Proof::Database(crate::subject::DatabaseAuthority::Catalog);
    for (subjects, database, server) in [
        (&[Database][..], true, false),
        (&[Shared(Instance)], false, true),
        (&[Shared(Instance), Database], false, false),
    ] {
        assert_eq!((of_database.covers(subjects), Proof::Server.covers(subjects)), (database, server), "{subjects:?}");
    }
}

/// The archive has a place for a source, or the list of the others names it once.
#[test]
fn no_source_of_the_table_is_forgotten_or_named_twice() {
    let others = crate::sources::SCAN_SOURCES.others;
    let times = |source: &str| others.iter().filter(|other| **other == source).count();
    let is_wrong = |source: &&&str| times(source) != usize::from(!crate::sources::ARCHIVE.accounts_for(source));
    let wrong: Vec<_> = RECIPES.iter().flat_map(|read| read.sources).filter(is_wrong).collect();
    assert!(wrong.is_empty(), "{wrong:?} in {others:?}");
}

/// An archive without a place for anything shows that the list has a source of several reads only once.
#[test]
fn a_source_of_several_reads_has_one_place_outside_the_archive() {
    let nothing = ArchiveSources { scan: &[], independent: &[], additional: &[] };
    let named: Vec<_> = RECIPES.iter().flat_map(|read| read.sources).collect();
    let different: std::collections::BTreeSet<_> = named.iter().collect();
    assert!(different.len() < named.len(), "no source has several reads");
    assert_eq!(count_outside_archive(nothing), different.len());
}
