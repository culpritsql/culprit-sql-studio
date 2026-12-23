//! Select a bounded file read and bind its native rows to the common snapshot pager.

use super::{SqliteBinding, recipes};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::facts::sqlite::selected::SelectedPageBinding;
use culprit_model::Result;
use culprit_read::SnapshotSource;

#[async_trait::async_trait]
impl TelemetryProvider for SqliteBinding {
    async fn check_lost_read(
        &self,
        _: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        culprit_protocol::lost_read::ReadCheck::unknown(culprit_protocol::lost_read::EndUnknown::Unsupported)
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        let request = input.require_ordinary()?;
        request.validate()?;
        let read = recipes::select(request)?;
        let request = recipes::bounded_request(request, read);
        let native = self.0.capture_reader(read, &request.budget)?;
        Ok(Box::new(SnapshotSource::new(native, SelectedPageBinding, &request)?))
    }
}
