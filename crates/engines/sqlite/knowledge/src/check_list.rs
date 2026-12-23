culprit_check_kit::check_list! {
    /// The checks that only SQLite needs. Core's table has a row for each.
    pub enum SqliteCheck {
        LoggedErrors = "logged-errors",
        SqliteWal = "sqlite-wal",
    }
}
