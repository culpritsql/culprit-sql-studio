//! A history that an engine keeps of its server's resources, in rows of its own. Each row also has the measurements that
//! every engine's history has, so a shared reader never needs the engine's own row.

use crate::{
    CollectionStop,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
};
use culprit_model::{Result, locate_error, resources::ResourceMeasurement};

/// One interval of such a history.
pub trait OwnInterval: Sized {
    /// When it ended.
    fn at(&self) -> &str;
    /// The same interval in the form that every engine's history has.
    fn measurement<Role>(&self) -> ResourceMeasurement<Role>;
    fn is_valid(&self) -> bool;
}

/// Which intervals a capture may hold. It recorded itself what its history covers.
pub trait IntervalsOf<Source>: OwnInterval {
    fn belongs_to(&self, source: &Source) -> Result<()>;

    /// The intervals that are still here, in the order of the read. `complete` says that none is missing.
    fn check_all<'a>(source: &'a Source, rows: impl IntoIterator<Item = &'a Self>, complete: bool) -> Result<()>
    where
        Self: 'a;
}

/// The host's captures hold an engine's rows by this rule alone.
pub fn checked_intervals<'a, Source, Row: IntervalsOf<Source> + 'a>(
    source: &'a Source,
    rows: impl IntoIterator<Item = &'a Row>,
    complete: bool,
) -> Result<Vec<&'a Row>> {
    let rows: Vec<_> = rows.into_iter().collect();
    Row::check_all(source, rows.iter().copied(), complete)?;
    Ok(rows)
}

/// The same capture with the rows of one engine. A row of another engine refuses all of it.
pub fn own_intervals<Source, Row, Own>(
    read: CapturedSnapshotRead<Source, Row>,
    own: impl Fn(Row) -> Option<Own>,
) -> Result<CapturedSnapshotRead<Source, Own>>
where
    Source: CapturedPopulation<Own, Record: From<Own>>,
    Own: Clone,
{
    let CapturedSnapshotRead { origin, description, observations, read_complete } = read;
    let rows: Option<Vec<_>> = observations.into_iter().map(own).collect();
    let observations = rows.ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let narrowed = CapturedSnapshotRead { origin, description, observations, read_complete };
    // The positions name the bytes of each row, so this also proves that the narrower type holds the same ones.
    Ok(narrowed.verify()?.into_read())
}
