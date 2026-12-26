culprit_check_kit::check_list! {
    /// The checks that only PostgreSQL needs. `own_checks` binds each of them.
    pub enum PostgresCheck {
        CheckpointPressure = "checkpoint-pressure",
        DeadRows = "dead-rows",
        HotUpdates = "hot-updates",
        JitOverhead = "jit-overhead",
        MultixactAge = "multixact-age",
        ParallelWorkerShortfall = "parallel-worker-shortfall",
        TableBloat = "table-bloat",
        XidAge = "xid-age",
    }
}
