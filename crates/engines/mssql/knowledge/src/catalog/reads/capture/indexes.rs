use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::indexes;
use crate::catalog::sql::CatalogWindow;
use crate::reads::WithoutRights;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;
pub struct Indexes;
#[async_trait::async_trait]
impl CatalogRecipe for Indexes {
    type Layout = (indexes::Layout, culprit_model::Engine);
    type Row = CatalogRow;
    const SOURCE: &'static str = CatalogRead::Indexes.source();
    const WITHOUT_RIGHTS: WithoutRights = WithoutRights::ObjectsHidden;
    const LIST: Option<CatalogRead> = Some(CatalogRead::Indexes);
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((
            indexes::Layout {
                state: indexes::shown_state(reader).await?,
                expression_limit: MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize),
            },
            reader.engine(),
        ))
    }
    fn query(&self, (layout, _): &Self::Layout, window: CatalogWindow) -> String {
        indexes::window_sql(layout, window)
    }
    fn decode(&self, row: &NativeRow, (layout, engine): &Self::Layout) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Index(Box::new(indexes::decode_in(row, layout, engine.grammar())?.snapshot)))
    }
    fn usage_withheld(row: &CatalogRow) -> bool {
        row.usage_withheld()
    }
}

#[test]
fn only_retained_indexes_with_withheld_usage_report_the_pool_right() {
    use super::{Authority, CatalogCapture, ObjectList, ObservedCatalog, Statements, fixture::known_objects};
    use crate::session::{StreamDeclaration, StreamTime};
    use culprit_model::{DatabaseIdentity, error::SourceRefusal};
    use indexes::IndexState;
    use std::time::Duration;

    let read = CatalogRead::Indexes;
    let budget = CollectionBudget::upper_limits();
    let row = indexes::fixture::row();
    let objects = known_objects(read, [&row]);
    let timing = StreamTime { statement: Duration::from_millis(1), capture: Duration::from_millis(10) };
    let missing = Box::new(SourceRefusal::missing_right(crate::rights::POOL_STATE));
    for (state, expected) in [(IndexState::Use, None), (IndexState::Size, Some(missing))] {
        let mut capture = CatalogCapture::new(Indexes, budget.clone(), "fixture.invalid".into(), 1433);
        capture.observed = Some(ObservedCatalog {
            authority: Authority::Azure {
                database: DatabaseIdentity::server(crate::ID, "db", "fixture.invalid", 1433, None),
                physical: "first".into(),
                observed_from: "2026-11-10T07:01:00Z".into(),
            },
            layout: (
                indexes::Layout { state, expression_limit: MAX_CATALOG_EXPRESSION_BYTES },
                crate::test_support::engine(),
            ),
            statements: Statements::List(Box::new(ObjectList::new(read, &budget))),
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
