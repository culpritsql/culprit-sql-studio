//! Point reads whose rows a check looks at as they are. A scan asks each of them itself, and a saved capture brings the same
//! rows, so the check has one row from both.
use super::{DatasetRead, DeclaredRead, FillsDataset, Listed, PagedRead, Point, PointRead, ReadVisitor, SelectedRead};
use crate::{
    dataset::DatabaseAnalysis,
    facts::MssqlFact,
    session::{FrozenDeclaration, FrozenRequest, Opening, SqlServerSession},
};
use culprit_model::{Result, StateSourceCoverage, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityLock, RequestPoint, RequestSession},
    declared_reads::CheckedRows,
    saved_scan::{ObservedFact, ScanUse},
};
use std::{any::Any, marker::PhantomData};

#[cfg(any(test, feature = "native-test-support"))]
mod example;
#[cfg(any(test, feature = "native-test-support"))]
pub use example::Example;

/// The rows, if the read says that a check looks at them.
pub(super) const fn of<R: DatasetRead>() -> Option<CheckedRows> {
    let rows = in_use(R::READ_BY);
    if let Some(rows) = rows {
        rows.assert_fits(&[R::SAVED.source]);
    }
    rows
}

/// For a read that no scan asks in this way, so its check would never see a row of a live server.
pub(super) const fn assert_none<R: DatasetRead>() {
    assert!(of::<R>().is_none(), "a scan asks only a point read for the rows that a check looks at");
}

pub(super) const fn assert_none_of_its_own<R: FillsDataset>() {
    let captures = R::CAPTURES;
    let is_checked = matches!(&captures.read_by, ScanUse::Read(DatabaseAnalysis::TheRowItself(_)));
    std::mem::forget(captures);
    assert!(!is_checked, "a scan asks only a point read for the rows that a check looks at");
}

const fn in_use(read_by: ScanUse<DatabaseAnalysis>) -> Option<CheckedRows> {
    let rows = match &read_by {
        ScanUse::Read(DatabaseAnalysis::TheRowItself(rows)) => Some(*rows),
        _ => None,
    };
    // A constant can't drop the list that another answer holds.
    std::mem::forget(read_by);
    rows
}

/// A fact of a host with these sessions and locks.
type FactIn<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

/// A row of a scan. Only the host knows the types that a fact is made with.
pub struct ScannedRow {
    read: DeclaredRead,
    row: Box<dyn Any + Send + Sync>,
}

impl ScannedRow {
    pub(crate) fn new<R: Listed>(row: R::Row) -> Self {
        Self { read: R::NAME, row: Box::new(row) }
    }

    /// Its place in the scan, which it has if a check looks at the rows of this read.
    pub fn observed<Session, Lock, Source, Row>(self) -> Result<ObservedFact<FactIn<Session, Lock, Source, Row>>>
    where
        Session: RequestSession,
        Lock: ActivityLock,
    {
        let Self { read, row } = self;
        let fact = read.visit(IntoFact { row, fact: PhantomData });
        let observed = read.checked().zip(fact).and_then(|(rows, fact)| rows.observed(fact));
        observed.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }
}

struct IntoFact<Fact> {
    row: Box<dyn Any + Send + Sync>,
    fact: PhantomData<fn() -> Fact>,
}

impl<Request, Source, Row> IntoFact<MssqlFact<Request, Source, Row>> {
    fn of<R: Listed>(self) -> Option<MssqlFact<Request, Source, Row>> {
        self.row.downcast::<R::Row>().ok().map(|row| R::into_fact(*row))
    }
}

impl<Request, Source, Row> ReadVisitor for IntoFact<MssqlFact<Request, Source, Row>> {
    type Output = Option<MssqlFact<Request, Source, Row>>;

    fn point<R: PointRead>(self) -> Self::Output {
        self.of::<R>()
    }
    fn paged<R: PagedRead>(self) -> Self::Output {
        self.of::<R>()
    }
    fn selected<R: SelectedRead>(self) -> Self::Output {
        self.of::<R>()
    }
}

/// The rows as a collector would save them, asked on a session of the scan.
pub(crate) async fn ask<R: PointRead>(
    io: &mut impl SqlServerSession,
    opening: Opening,
    database: &str,
) -> Result<(StateSourceCoverage, Vec<ScannedRow>)> {
    let mut capture = Point::<R>::default().capture(opening)?;
    let frame = capture.observe(io).await?;
    let is_scanned = frame.target.database().is_some_and(|asked| asked.database == database);
    if !is_scanned || !capture.verify(io).await? {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok((frame.coverage, frame.rows.into_iter().map(ScannedRow::new::<R>).collect()))
}
