culprit_check_kit::check_list! {
    /// The checks that only ClickHouse needs. `own_checks` binds each of them.
    pub enum ClickhouseCheck {
        ClickhouseHealth = "clickhouse-health",
        DiskSpace = "disk-space",
        PartLimit = "part-limit",
    }
}
