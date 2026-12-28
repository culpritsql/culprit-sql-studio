//! What this crate adds to a declared SQL Server read, whichever route opened it.
use culprit_core::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::{CollectionRequest, CollectionSelection, NativeDataset, SnapshotDataset},
};
use culprit_model::Result;
use culprit_mssql_portable::capture::MssqlDataset;

pub(crate) trait CaptureBinding: Sized {
    type Frame: Send + 'static;
    /// The bytes that a page reserves for the envelope of each record. `None` takes the pager's usual reserve. It has
    /// no default here, because a state read that forgot its own would compile and only cut its pages elsewhere.
    const ENVELOPE_BYTES: Option<usize>;

    /// Take the native question out of a valid request, or refuse one that asks something else.
    fn admit(request: &CollectionRequest) -> Result<Self>;

    fn bind(frame: Self::Frame, request: &CollectionRequest) -> Result<FrozenObservation>;

    fn prepare(request: &CollectionRequest) -> Result<(Self, FrozenBinding<Self::Frame>)> {
        request.validate()?;
        let question = Self::admit(request)?;
        Ok((
            question,
            FrozenBinding { request: request.clone(), envelope_bytes: Self::ENVELOPE_BYTES, bind: Self::bind },
        ))
    }
}

/// The read whose dataset the request asks for in full.
pub(super) fn requested<R: Copy, const N: usize>(
    request: &CollectionRequest,
    reads: [R; N],
    dataset: fn(R) -> MssqlDataset,
) -> Result<R> {
    reads
        .into_iter()
        .find(|read| require_snapshot(request, SnapshotDataset::Native(NativeDataset::Mssql(dataset(*read)))).is_ok())
        .ok_or_else(culprit_mssql::row::invalid_data)
}

/// Refuse a request that asks for something other than the whole of this dataset.
pub(super) fn require_snapshot(request: &CollectionRequest, dataset: SnapshotDataset) -> Result<()> {
    if request.selection != CollectionSelection::plain_snapshot(dataset) {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}
