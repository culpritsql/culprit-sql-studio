//! What this crate adds to a declared SQL Server read, whichever route opened it.
use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::{CollectionRequest, CollectionSelection, SnapshotDataset},
};
use culprit_model::Result;

pub trait CaptureBinding: Sized {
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

/// Refuse a request that asks for something other than the whole of this dataset.
pub(super) fn require_snapshot(request: &CollectionRequest, dataset: SnapshotDataset) -> Result<()> {
    if request.selection != CollectionSelection::plain_snapshot(dataset) {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}
