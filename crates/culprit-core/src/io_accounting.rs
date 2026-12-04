//! Native I/O counters can count storage operations, cache pages or bookkeeping. Their meaning is part of the
//! observation; a consumer cannot recover it from an engine name, file label or a nonzero timing counter.
pub use culprit_model::resources::{FileIoContext, IoAccounting};

#[cfg(test)]
mod tests;
