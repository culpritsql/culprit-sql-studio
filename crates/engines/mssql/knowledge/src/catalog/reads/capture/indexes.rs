use super::{CatalogRecipe, ObjectsOf, expression_limit};
use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::indexes;
use crate::catalog::sql::{CatalogWindow, INDEX_USE, IndexState};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::GrammarProfile;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct Indexes;
#[async_trait::async_trait]
impl CatalogRecipe for Indexes {
    type Layout = indexes::Layout;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES_AND_VIEWS);
    fn layouts(budget: &CollectionBudget) -> Vec<indexes::Layout> {
        let expression_limit = expression_limit(budget);
        [IndexState::Use, IndexState::Size].map(|state| indexes::Layout { state, expression_limit }).into()
    }
    fn layout_sql() -> Vec<String> {
        vec![INDEX_USE.to_owned()]
    }
    async fn layout<R: SqlServerSession>(reader: &mut R, budget: &CollectionBudget) -> Result<indexes::Layout> {
        Ok(indexes::Layout { state: indexes::shown_state(reader).await?, expression_limit: expression_limit(budget) })
    }
    fn query(layout: &indexes::Layout, window: CatalogWindow) -> String {
        indexes::window_sql(layout, window)
    }
    fn decode(row: &NativeRow, layout: &indexes::Layout, grammar: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Index(Box::new(indexes::decode_in(row, layout, grammar)?.snapshot)))
    }
    fn usage_withheld(row: &CatalogRow) -> bool {
        row.usage_withheld()
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}

#[test]
fn only_retained_indexes_with_withheld_usage_report_the_pool_right() {
    use super::{Authority, CatalogCapture, ObjectList, ObservedCatalog, Statements, fixture::known_objects};
    use crate::catalog::capture::CatalogRead;
    use crate::session::{Opening, StreamDeclaration, StreamTime};
    use culprit_model::{DatabaseIdentity, catalog::MAX_CATALOG_EXPRESSION_BYTES, error::SourceRefusal};
    use std::time::Duration;

    let read = CatalogRead::Indexes;
    let budget = CollectionBudget::upper_limits();
    let row = indexes::fixture::row();
    let objects = known_objects([&row]);
    let timing = StreamTime { statement: Duration::from_millis(1), capture: Duration::from_millis(10) };
    let missing = Box::new(SourceRefusal::missing_right(crate::rights::POOL_STATE));
    for (state, expected) in [(IndexState::Use, None), (IndexState::Size, Some(missing))] {
        let opening = Opening {
            subject: culprit_protocol::CollectionSubject::Database,
            budget: budget.clone(),
            host: "fixture.invalid".into(),
            port: 1433,
            approval: None,
        };
        let mut capture = CatalogCapture::<Indexes>::new(read.source(), opening);
        capture.observed = Some(ObservedCatalog {
            authority: Authority::Azure {
                database: DatabaseIdentity::server(crate::ID, "db", "fixture.invalid", 1433, None),
                physical: "first".into(),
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
