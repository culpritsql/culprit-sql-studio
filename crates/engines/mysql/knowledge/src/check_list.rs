culprit_check_kit::check_list! {
    /// The checks that only MySQL needs. Core's table still has a row for those about waiting.
    pub enum MysqlCheck {
        ClusterHealth = "cluster-health",
        MetadataLockWaits = "metadata-lock-waits",
        MissingHistogram = "missing-histogram",
        RowLockWaits = "row-lock-waits",
    }
}
