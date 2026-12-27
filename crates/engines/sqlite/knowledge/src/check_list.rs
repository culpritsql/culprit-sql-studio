culprit_check_kit::check_list! {
    /// The checks that only SQLite needs. `own_checks` binds each of them.
    pub enum SqliteCheck {
        LoggedErrors = "logged-errors",
        SqliteWal = "sqlite-wal",
    }
}
