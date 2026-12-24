culprit_check_kit::check_list! {
    /// The checks that only PostgreSQL needs. Core's table has a row for each.
    pub enum PostgresCheck {
        CheckpointPressure = "checkpoint-pressure",
        DeadRows = "dead-rows",
        HotUpdates = "hot-updates",
        JitOverhead = "jit-overhead",
        MultixactAge = "multixact-age",
        ParallelWorkerShortfall = "parallel-worker-shortfall",
        XidAge = "xid-age",
    }
}
