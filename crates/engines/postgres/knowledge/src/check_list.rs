culprit_check_kit::check_list! {
    /// The checks that only PostgreSQL needs. Core's table still has a row for checkpoints. `own_checks` binds the others.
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
