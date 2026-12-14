//! The composed source decides which acquisition context is authoritative.
use super::{CollectionDescription, NativeReadContext, Result, SourceReadFocus, SourceReadQuestion, invalid};
use crate::telemetry::SourceObservation;
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_protocol::{SourcePartition, source_read::QuestionDefinition};

pub type SourceReadExecutionScope = culprit_protocol::source_read::SourceReadExecutionScope<
    <SourceReadQuestion as culprit_protocol::source_read::ReadQuestion>::SharedAuthority,
>;

impl SourceReadFocus {
    /// The reader names the operation it actually ran. A detached focus cannot relabel its result.
    pub(crate) fn snapshot_description(
        &self,
        native: SourceReadQuestion,
        context: NativeReadContext,
        coverage: StateSourceCoverage,
    ) -> Result<CollectionDescription> {
        if self.question != native || !self.target.same_resource(&context.target) {
            return Err(invalid());
        }
        let QuestionDefinition::Snapshot(contract) = native.definition() else { return Err(invalid()) };
        let source = coverage.source.clone();
        let target = context.target.clone();
        let snapshot = contract.single_source(&context, coverage)?;
        let observation = SourceObservation::source_read(snapshot, native, self.key()?, context);
        if observation.source_read_question() != Some(native) {
            return Err(invalid());
        }
        Ok(CollectionDescription {
            target,
            partition: SourcePartition::Target,
            source,
            continuity: SourceContinuity::Unverified,
            observation,
        })
    }
}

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
