culprit_check_kit::check_list! {
    /// The checks that only SQL Server needs. Core's table still has a row for memory grants. `own_checks` binds the others.
    pub enum MssqlCheck {
        CompilationPolicy = "compilation-policy",
        CompilePressure = "compile-pressure",
        CompileQueue = "compile-queue",
        DamagedPages = "damaged-pages",
        HeapTable = "heap-table",
        HotRows = "hot-rows",
        LastActualPlans = "last-actual-plans",
        LastPageInsert = "last-page-insert",
        LockEscalations = "lock-escalations",
        LogReuseBlocked = "log-reuse-blocked",
        MemoryGrant = "memory-grant",
        MemoryQueue = "memory-queue",
        MissingIndex = "missing-index",
        PlanRegression = "plan-regression",
        QuerySpills = "query-spills",
        StorageCapacity = "storage-capacity",
        SyncStatsRefresh = "sync-stats-refresh",
        TierLimit = "tier-limit",
        TuningAdvice = "tuning-advice",
    }
}
