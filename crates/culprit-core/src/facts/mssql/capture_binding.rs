//! What this crate adds to a declared SQL Server read, whichever route opened it.
use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::CollectionRequest,
};
use culprit_model::Result;

pub trait CaptureBinding: Sized {
    type Frame: Send + 'static;

    /// Take the native question out of a valid request, or refuse one that asks something else.
    fn admit(request: &CollectionRequest) -> Result<Self>;

    fn bind(frame: Self::Frame, request: &CollectionRequest) -> Result<FrozenObservation>;

    fn prepare(request: &CollectionRequest) -> Result<(Self, FrozenBinding<Self::Frame>)> {
        request.validate()?;
        Ok((Self::admit(request)?, FrozenBinding::new(request.clone(), Self::bind)))
    }
}
