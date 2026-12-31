//! Plays the reads whose rows come in pages. Between the first page and the last one the database can move to another server.
use super::{own::as_another, *};
use crate::{
    session::{ReadError, SqlServerSession, StreamDeclaration},
    test_support::{
        played::{Says, Session, opening_of},
        recorded::Recorded,
    },
};
use culprit_model::Result;
use std::pin::Pin;

type Played = Pin<Box<dyn Future<Output = ()>>>;

struct Pages;

impl ReadVisitor for Pages {
    type Output = Played;

    fn point<R: PointRead>(self) -> Played {
        Box::pin(async {})
    }

    fn paged<R: PagedRead>(self) -> Played {
        Box::pin(async {
            for server in &Recorded::of(R::NAME.recipe()) {
                pages_come_from_one_server::<R>(server).await;
            }
        })
    }

    fn selected<R: SelectedRead>(self) -> Played {
        Box::pin(async {})
    }
}

/// Reads one page. Gives the number of statements up to there, and whether the same server confirms them afterwards.
async fn first_page<R: PagedRead>(server: &Recorded, io: &mut Session<'_>) -> Result<(usize, bool)> {
    let mut pages = R::stream(opening_of(R::RECIPE.limit, server));
    pages.describe(io).await?;
    if let Some(page) = pages.begin(io).await? {
        let rows = io.query(&page.sql, page.parameters, page.row_limit).await.map_err(ReadError::into_error)?;
        pages.decode(&rows)?;
    }
    let statements = io.sent();
    Ok((statements, pages.recheck(io).await?.unchanged))
}

async fn pages_come_from_one_server<R: PagedRead>(server: &Recorded) {
    let on = format!("{} on {:?}", R::RECIPE.id.name(), server.product);
    let mut io = Session::new(server);
    let (statements, unchanged) =
        first_page::<R>(server, &mut io).await.unwrap_or_else(|error| panic!("{on}: {error:?}"));
    assert!(unchanged, "{on}");

    let (column, value) = as_another(server.product.edition());
    let mut io = Session::saying(server, [Says(statements..usize::MAX, column, value)]);
    let ended = first_page::<R>(server, &mut io).await;
    assert!(io.said, "{on} never asks again who answers");
    assert!(!matches!(ended, Ok((_, true))), "{on} ends on another server");
}

#[tokio::test]
async fn pages_count_only_if_their_server_is_still_there_after_the_last_one() {
    for read in DeclaredRead::ALL {
        read.visit(Pages).await;
    }
}
