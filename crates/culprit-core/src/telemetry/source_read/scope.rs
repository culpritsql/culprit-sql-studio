//! The composed source decides which acquisition context is authoritative.
use super::{CollectionDescription, NativeReadContext, Result, SourceReadFocus, SourceReadQuestion, invalid};
use crate::telemetry::{NativeDataset, NativeSettingsContext, SourceObservation};
use culprit_model::{EngineId, StateSourceCoverage};
use culprit_protocol::{
    SourcePartition,
    source_observation::AcquisitionPolicy,
    source_read::{QuestionDefinition, ReadQuestion},
};

pub use culprit_protocol::source_read::SourceReadExecutionScope;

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
        let QuestionDefinition::Snapshot(contract) = native.contract() else { return Err(invalid()) };
        let source = coverage.source.clone();
        let target = context.target.clone();
        let snapshot = contract.single_source(&context, coverage)?;
        let observation = SourceObservation::source_read(snapshot, native, self.key()?, context);
        if observation.source_read_question() != Some(native) {
            return Err(invalid());
        }
        Ok(CollectionDescription::of_read(target, SourcePartition::Target, source, observation))
    }
}

/// The servers of an engine in which every node writes have no role, and only the engine itself can say so. Of any other one
/// a missing role stays unknown.
pub(super) fn servers_have_role(engine: &EngineId) -> bool {
    <NativeDataset as AcquisitionPolicy<NativeSettingsContext>>::servers_have_role(engine)
}

impl CollectionDescription {
    /// Whether a question can go to the server that this read names with its `context`.
    pub fn can_be_asked(&self, context: &NativeReadContext) -> bool {
        context.can_be_asked(servers_have_role(&context.target.engine()), self.observation.hidden_start())
    }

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
        let of_rows = self.activity_read_context().or_else(|_| self.snapshot_read_context())?;
        // Rows about the whole database name no server. The read itself can know which one answered.
        let answered =
            self.observation.snapshot_acquisition_context().filter(|_| self.partition == SourcePartition::Target);
        Ok(answered.cloned().unwrap_or(of_rows))
    }
}
