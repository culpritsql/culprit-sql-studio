use super::*;
use crate::catalog::reads::indexes::{self, IndexState, Indexes};
use crate::instance::fixture::epoch;
use crate::query_store::reads::history::fixture::{authority, native_platform};
use crate::row::{Val, replace};
use crate::session::{StreamDeclaration, scripted::FakeRead};
use culprit_model::DatabaseIdentity;
use fixture::known_objects;

/// A read of the indexes that has proved its database and asked for nothing yet.
fn indexes_of(authority: Authority, state: IndexState) -> CatalogCapture<Indexes> {
    let budget = CollectionBudget::upper_limits();
    let statements = Statements::List(Box::new(ObjectList::new(ObjectsOf::TABLES_AND_VIEWS, 1, &budget)));
    let opening = Opening {
        subject: culprit_protocol::CollectionSubject::Database,
        budget,
        host: "fixture.invalid".into(),
        port: 1433,
        approval: None,
        kept_failures: Default::default(),
    };
    let mut capture = CatalogCapture::<Indexes>::new(Indexes::SAVED.source, opening);
    capture.observed = Some(ObservedCatalog {
        authority,
        engine: crate::test_support::engine(),
        layout: indexes::Layout { state, expression_limit: MAX_CATALOG_EXPRESSION_BYTES },
        statements,
        unread_counts: Vec::new(),
        unread_use: None,
    });
    capture
}

#[test]
fn only_retained_indexes_with_withheld_usage_report_the_pool_right() {
    let row = indexes::fixture::row();
    let objects = known_objects([&row]);
    let timing = StreamTime { statement: Duration::from_millis(1), capture: Duration::from_millis(10) };
    let missing = Box::new(SourceRefusal::missing_right(crate::rights::POOL_STATE.named));
    for (state, expected) in [(IndexState::Use, None), (IndexState::Size, Some(missing))] {
        let azure = Authority::Azure {
            owner: AzureDatabase::Primary {
                database: DatabaseIdentity::server(crate::ID, "db", "fixture.invalid", 1433, None),
                physical: "first".into(),
            },
            observed_from: "2026-11-10T07:01:00Z".into(),
        };
        let mut capture = indexes_of(azure, state);
        assert!(capture.decode(&objects).unwrap().is_empty());
        assert_eq!(capture.original().unwrap().unread_use, None);
        capture.advance(timing).unwrap();
        let kept = capture.decode(std::slice::from_ref(&row)).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(capture.original().unwrap().unread_use, expected);
    }
}

/// The server counts the use of an index for all logins, and a login without the right gets no count. If it had the right for
/// a part of the read only, nobody knows which counts are missing.
#[tokio::test]
async fn the_use_of_indexes_is_complete_only_if_the_login_had_the_right_from_start_to_end() {
    let proof = |sees_all: bool| {
        let database = replace(&authority(3), &[("database_wide", Val::Int(sees_all.into()))]);
        [vec![native_platform(3)], vec![epoch(100)], vec![database]].map(Ok)
    };
    for (before, after) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut io = FakeRead::new(proof(before).into());
        let owner = DatabaseAcquisition::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let capture = indexes_of(Authority::Local(Box::new(owner)), IndexState::Use);
        let clock = NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ]);
        let mut io = FakeRead::new(proof(after).into_iter().chain([Ok(vec![clock])]).collect());
        let checked = capture.recheck(&mut io).await.unwrap();
        let [SnapshotScope::Available { failure, .. }] = &checked.scopes[..] else { panic!("one source") };
        let missing = SourceFailure::missing(crate::rights::SERVER_STATE.named);
        assert_eq!(*failure, (!(before && after)).then_some(missing), "{before} and {after}");
    }
}
