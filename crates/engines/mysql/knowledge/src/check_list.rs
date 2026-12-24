culprit_check_kit::check_list! {
    /// The checks that only MySQL needs. Core's table has a row for each.
    pub enum MysqlCheck {
        ClusterHealth = "cluster-health",
        MissingHistogram = "missing-histogram",
        RowLockWaits = "row-lock-waits",
    }
}
