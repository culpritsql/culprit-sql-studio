culprit_check_kit::check_list! {
    /// The checks that only ClickHouse needs. Core's table has a row for each.
    pub enum ClickhouseCheck {
        ClickhouseHealth = "clickhouse-health",
        DiskSpace = "disk-space",
    }
}
