use crate::telemetry::CollectionDescription;
use culprit_model::Result;
use culprit_mssql::operations::reads::cleanup::{CleanupPoint, RetainedCleanup};

impl CollectionDescription {
    pub(crate) fn retained_cleanup<'a>(
        &self,
        rows: impl Iterator<Item = &'a crate::Observation>,
    ) -> Result<RetainedCleanup<'a>> {
        RetainedCleanup::from_rows(self, rows)
    }
}

impl crate::Observation {
    pub(in crate::retained_synthesis) fn retained_cleanup_point(&self) -> Option<CleanupPoint<'_>> {
        CleanupPoint::of(self)
    }
}
