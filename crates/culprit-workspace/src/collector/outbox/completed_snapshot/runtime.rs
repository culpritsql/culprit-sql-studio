use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;

impl CompletedSnapshot {
    /// Move the original rows once into the shared model; no fake native read or warehouse wrapper is introduced.
    pub fn into_cached_runtime_read(self) -> Result<CachedRuntimeRead> {
        if !self
            .source
            .observation
            .snapshot()
            .is_some_and(|header| culprit_core::telemetry::is_cached_runtime(header.dataset))
        {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        self.validate_original_positions()?;
        let origin = CachedRuntimeReadOrigin::Captured {
            capture: self.original.capture,
            source_sha256: self.original.source_sha256,
            positions: self.original.positions,
        };
        let observations = operational_observations(self.records)?;
        let read = CachedRuntimeRead { origin, description: self.source, observations, read_complete: true };
        if !read.is_valid() {
            return Err(locate_error!(integrity()));
        }
        Ok(read)
    }
    /// Retain the original Settings stream through the same completed-file/position verifier.
    pub fn into_pool_settings_read(self) -> Result<culprit_core::telemetry::CapturedPoolSettingsRead> {
        self.validate_original_positions()?;
        let observations = self
            .records
            .into_iter()
            .map(|row| match row.record {
                TelemetryRecord::Setting(value) => Ok(value),
                _ => Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
            })
            .collect::<Result<Vec<_>>>()?;
        let read = culprit_core::telemetry::CapturedPoolSettingsRead {
            origin: self.original,
            description: self.source,
            observations,
            read_complete: true,
        };
        if !read.is_valid() {
            return Err(locate_error!(integrity()));
        }
        Ok(read)
    }
}
