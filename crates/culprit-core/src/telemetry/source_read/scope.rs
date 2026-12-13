//! The composed source decides which acquisition context is authoritative.
use super::{CollectionDescription, NativeReadContext, Result, invalid};

pub type SourceReadExecutionScope =
    culprit_protocol::source_read::SourceReadExecutionScope<culprit_mssql::source_read::SharedResourceReadScope>;

impl CollectionDescription {
    /// A source's acquisition owner is independent of historical query/compile execution populations.
    pub fn source_read_context(&self) -> Result<NativeReadContext> {
        if !self.partition_is_consistent() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if let Some(context) = self.observation.execution_context() {
            return Ok(context.clone());
        }
        if let Some(history) = self.query_history() {
            let context =
                history.acquisition_owner.as_deref().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            if !history.is_valid() || context.target != self.target {
                return Err(culprit_model::locate_error!(invalid()));
            }
            return Ok(context.clone());
        }
        self.activity_read_context().or_else(|_| self.snapshot_read_context())
    }
}
