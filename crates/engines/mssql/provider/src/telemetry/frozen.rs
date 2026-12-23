//! Open a declared frozen read on one held session.
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    capture_recipes::CaptureRead,
    session::{FrozenDeclaration, FrozenRequest, Opening},
};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

type Frame<D> = <<D as FrozenRequest>::Capture as FrozenDeclaration>::Frame;
pub type FrozenCapture<D> = Box<dyn NativeFrozenCapture<Frame = Frame<D>, Work = SourceReadMetrics>>;

/// The row says what the read may spend of the budget that the caller allows.
pub(crate) fn open<D: FrozenRequest>(
    pool: Arc<Pool>,
    read: &CaptureRead,
    request: D,
    requested: Opening,
    guard: Option<NativeProfileGuard>,
) -> Result<FrozenCapture<D>> {
    let budget = crate::capture_budgets::bind(read.limit, &requested.budget);
    let io = ReadSession::bounded_collection(pool, &requested.budget, budget.clone(), guard)?;
    on_session(io, request, Opening { budget, ..requested })
}

pub(super) fn on_session<D: FrozenRequest>(
    io: impl NativeRead + 'static,
    request: D,
    opening: Opening,
) -> Result<FrozenCapture<D>> {
    Ok(Box::new(FrozenReader::bind(io, request.capture(opening)?)))
}

#[cfg(test)]
pub(crate) mod tests;
