//! The host lends the original observation identity and validates its envelope.
//! Each native snapshot separately checks which samples it may contain.
use super::MssqlFact;
use crate::{dataset::MssqlDataset, resources::space::OperationalSpace, suspect_pages::SuspectPageSample};
use culprit_protocol::{
    ObservedSample,
    activity::RequestPoint,
    own_rows::{HostRow, HostSource, Lends, LendsMut, StoredRow},
};
use std::collections::BTreeSet;

/// A request with the host's types for its session and its locks.
pub type RequestIn<Row> = RequestPoint<<Row as HostRow>::Session, <Row as HostRow>::Lock>;
/// SQL Server's facts with the types of the host that keeps them in this row.
pub type FactIn<Row> = MssqlFact<RequestIn<Row>, <Row as HostRow>::Source, Row>;

/// The host's row, as SQL Server sees it. Two kinds of its rows are saved beside the facts: storage and damaged pages.
pub trait OwnRow:
    HostRow + LendsMut<FactIn<Self>> + Lends<OperationalSpace> + Lends<SuspectPageSample> + Sized
{
}

impl<Row> OwnRow for Row where Row: HostRow + LendsMut<FactIn<Row>> + Lends<OperationalSpace> + Lends<SuspectPageSample> {}

/// The host's capture, as SQL Server sees it.
pub trait OwnSource:
    HostSource<Row: OwnRow, NativeDataset: From<MssqlDataset> + PartialEq> + Lends<FactIn<<Self as HostSource>::Row>>
{
}

impl<Source> OwnSource for Source where
    Source: HostSource<Row: OwnRow, NativeDataset: From<MssqlDataset> + PartialEq> + Lends<FactIn<Source::Row>>
{
}

pub trait SnapshotSample {
    type NativeFact;

    /// A native sample and its envelope must always come from the same observation.
    fn native_fact(&self) -> Option<&Self::NativeFact>;
    fn sample_identity(&self) -> ObservedSample<'_>;
    fn is_valid(&self) -> bool;
}

impl<Row: OwnRow> SnapshotSample for Row {
    type NativeFact = FactIn<Row>;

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

/// Whether a snapshot carries any original inputs or coverage outcomes for the instance-resources section.
pub fn has_instance_resource_sources(
    has_cpu_originals: bool,
    has_instance_resources: bool,
    sources: &[culprit_model::SourceOutcome],
) -> bool {
    has_cpu_originals
        || has_instance_resources
        || sources.iter().any(|source| {
            source.source == crate::resources::instance::INSTANCE_RESOURCES_SOURCE
                || source.source == crate::read_sources::resources::SCHEDULERS.id
        })
}

pub fn change_capture_has_originals(cdc_count: usize, change_feed_count: usize) -> bool {
    cdc_count > 0 || change_feed_count > 0
}
