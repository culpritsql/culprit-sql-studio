//! Prepare operational records for storage and reconstruct their original read on replay.

pub trait NativeOperationalPublication: Send + Sync {
    fn prepare(&self, _row: &crate::Observation, _document: &mut serde_json::Value) -> culprit_model::Result<()> {
        Ok(())
    }

    fn restore(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _kind: &str,
        _details: &mut serde_json::Value,
    ) -> culprit_model::Result<()> {
        Ok(())
    }
}

impl NativeOperationalPublication for super::Portable {}
