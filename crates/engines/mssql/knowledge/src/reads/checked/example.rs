//! Servers that answer such a read. So its check needs no other example, in no package.
use super::{ScannedRow, ask, of};
use crate::{
    capture_recipes::CaptureRead,
    reads::{DeclaredRead, PagedRead, PointRead, ReadVisitor, SelectedRead},
    test_support::{
        played::{Session, opening_of},
        recorded::{NAME, Recorded},
    },
};
use culprit_model::Source;
use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

pub struct Example {
    pub read: &'static CaptureRead,
    pub source: &'static Source,
    /// The check finds something in the answer of each.
    pub servers: Vec<Recorded>,
    /// What a scan gets from the first server.
    pub rows: Vec<ScannedRow>,
}

impl Example {
    pub fn all() -> Vec<Self> {
        DeclaredRead::ALL.iter().filter_map(|read| read.visit(Of)).collect()
    }
}

struct Of;

impl ReadVisitor for Of {
    type Output = Option<Example>;

    fn point<R: PointRead>(self) -> Self::Output {
        let source = of::<R>()?.source();
        let read = R::NAME.recipe();
        let servers = Recorded::of(read);
        let rows = rows_of::<R>(&servers[0]);
        Some(Example { read, source, servers, rows })
    }
    fn paged<R: PagedRead>(self) -> Self::Output {
        None
    }
    fn selected<R: SelectedRead>(self) -> Self::Output {
        None
    }
}

/// A recorded server answers at once, so nothing has to wait for it.
fn rows_of<R: PointRead>(server: &Recorded) -> Vec<ScannedRow> {
    let mut io = Session::new(server);
    let answer = pin!(ask::<R>(&mut io, opening_of(R::RECIPE.limit, server), NAME));
    match answer.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok((_, rows))) => rows,
        Poll::Ready(Err(error)) => panic!("{} can't be read: {error:?}", R::RECIPE.id.name()),
        Poll::Pending => panic!("{} waits for something else than its server", R::RECIPE.id.name()),
    }
}
