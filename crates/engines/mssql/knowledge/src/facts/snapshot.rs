//! The host lends the original observation identity and validates its envelope.
//! Each native snapshot separately checks which samples it may contain.
use super::MssqlFact;
use crate::dataset::MssqlDataset;
use culprit_protocol::{
    ObservedSample,
    own_rows::{EngineRow, HostRow, HostSource, KeptFact, Lends, LendsMut, StoredRow},
};
use std::collections::BTreeSet;

pub use culprit_protocol::own_rows::RequestIn;

/// SQL Server's facts with the types of the host that keeps them in this row.
pub type FactIn<Row> = MssqlFact<RequestIn<Row>, <Row as HostRow>::Source, Row>;

impl<Request, Source, Row: HostRow> KeptFact for MssqlFact<Request, Source, Row> {
    type Row = Row;
}

/// A row that lends SQL Server's facts: the host's own, or what a saved report gets of it.
pub trait FactRow: EngineRow + Lends<FactIn<<Self as EngineRow>::Kept>> {}

impl<Row: EngineRow + Lends<FactIn<<Row as EngineRow>::Kept>>> FactRow for Row {}

/// The host's row, as SQL Server sees it.
pub trait OwnRow: HostRow + LendsMut<FactIn<Self>> + Sized {}

impl<Row> OwnRow for Row where Row: HostRow + LendsMut<FactIn<Row>> {}

/// The host's capture, as SQL Server sees it.
pub trait OwnSource:
    HostSource<Row: OwnRow, NativeDataset: From<MssqlDataset> + PartialEq + Copy> + Lends<FactIn<<Self as HostSource>::Row>>
{
}

impl<Source> OwnSource for Source where
    Source: HostSource<Row: OwnRow, NativeDataset: From<MssqlDataset> + PartialEq + Copy> + Lends<FactIn<Source::Row>>
{
}

pub trait SnapshotSample {
    type NativeFact;

    /// A native sample and its envelope must always come from the same observation.
    fn native_fact(&self) -> Option<&Self::NativeFact>;
    fn sample_identity(&self) -> ObservedSample<'_>;
    fn is_valid(&self) -> bool;
}

impl<Row: FactRow> SnapshotSample for Row {
    type NativeFact = FactIn<Row::Kept>;

    fn native_fact(&self) -> Option<&Self::NativeFact> {
        self.lend()
    }

    fn sample_identity(&self) -> ObservedSample<'_> {
        self.sample()
    }

    fn is_valid(&self) -> bool {
        StoredRow::is_valid(self)
    }
}

pub(crate) fn original_rows<'a, Row: SnapshotSample + 'a>(
    source: &str,
    rows: impl IntoIterator<Item = &'a Row>,
    mut accepts: impl FnMut(&Row) -> bool,
) -> bool {
    let mut keys = BTreeSet::new();
    culprit_model::ids::valid_evidence_key(source)
        && rows.into_iter().all(|row| {
            let sample = row.sample_identity();
            sample.source.as_str() == source && row.is_valid() && keys.insert(sample.key) && accepts(row)
        })
}

pub fn change_capture_has_originals(cdc_count: usize, change_feed_count: usize) -> bool {
    cdc_count > 0 || change_feed_count > 0
}
