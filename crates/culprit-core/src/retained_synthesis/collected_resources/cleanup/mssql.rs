use culprit_mssql::operations::reads::cleanup::CleanupPoint;

impl crate::Observation {
    pub(in crate::retained_synthesis) fn retained_cleanup_point(&self) -> Option<CleanupPoint<'_>> {
        CleanupPoint::of(self)
    }
}
