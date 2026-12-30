use super::*;
use crate::catalog::reads::indexes::{self, IndexState, Indexes};
use crate::session::StreamDeclaration;
use culprit_model::DatabaseIdentity;
use fixture::known_objects;

#[test]
fn only_retained_indexes_with_withheld_usage_report_the_pool_right() {
    let budget = CollectionBudget::upper_limits();
    let row = indexes::fixture::row();
    let objects = known_objects([&row]);
    let timing = StreamTime { statement: Duration::from_millis(1), capture: Duration::from_millis(10) };
    let missing = Box::new(SourceRefusal::missing_right(crate::rights::POOL_STATE.named));
    for (state, expected) in [(IndexState::Use, None), (IndexState::Size, Some(missing))] {
        let opening = Opening {
            subject: culprit_protocol::CollectionSubject::Database,
            budget: budget.clone(),
            host: "fixture.invalid".into(),
            port: 1433,
            approval: None,
            kept_failures: Default::default(),
        };
        let mut capture = CatalogCapture::<Indexes>::new(Indexes::SAVED.source, opening);
        capture.observed = Some(ObservedCatalog {
            authority: Authority::Azure {
                owner: AzureDatabase::Primary {
                    database: DatabaseIdentity::server(crate::ID, "db", "fixture.invalid", 1433, None),
                    physical: "first".into(),
                },
                observed_from: "2026-11-10T07:01:00Z".into(),
            },
            engine: crate::test_support::engine(),
            layout: indexes::Layout { state, expression_limit: MAX_CATALOG_EXPRESSION_BYTES },
            statements: Statements::List(Box::new(ObjectList::new(ObjectsOf::TABLES_AND_VIEWS, 1, &budget))),
            unread_counts: Vec::new(),
            unread_use: None,
        });
        assert!(capture.decode(&objects).unwrap().is_empty());
        assert_eq!(capture.original().unwrap().unread_use, None);
        capture.advance(timing).unwrap();
        let kept = capture.decode(std::slice::from_ref(&row)).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(capture.original().unwrap().unread_use, expected);
    }
}
