culprit_check_kit::check_list! {
    /// The checks that only YugabyteDB needs. Core's table has a row for each.
    pub enum YugabyteCheck {
        InternalRetries = "internal-retries",
        TerminatedQueries = "terminated-queries",
    }
}
