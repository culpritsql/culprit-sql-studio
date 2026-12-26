culprit_check_kit::check_list! {
    /// The checks that only YugabyteDB needs. `own_checks` binds each of them.
    pub enum YugabyteCheck {
        InternalRetries = "internal-retries",
        TerminatedQueries = "terminated-queries",
    }
}
