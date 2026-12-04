use culprit_core::PlanRuleId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostgresPlanRule {
    PartitionFiltering,
    HeapFetches,
    LossyBitmap,
    WorkersShort,
    Jit,
}

impl PostgresPlanRule {
    pub const fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::PartitionFiltering => "partition-filtering",
            Self::HeapFetches => "heap-fetches",
            Self::LossyBitmap => "lossy-bitmap",
            Self::WorkersShort => "workers-short",
            Self::Jit => "jit",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssqlPlanRule {
    KeyLookups,
    MissingIndexHint,
    ImplicitConversion,
    ScalarUdf,
    ParallelismBlocked,
    EagerSpool,
    MemoryGrant,
    MemoryGrantFeedback,
    MissingStatistics,
    OptimizerTimeout,
    LegacyCe,
    ManyToMany,
    RemoteQuery,
}

impl MssqlPlanRule {
    pub const fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::KeyLookups => "key-lookups",
            Self::MissingIndexHint => "missing-index-hint",
            Self::ImplicitConversion => "implicit-conversion",
            Self::ScalarUdf => "scalar-udf",
            Self::ParallelismBlocked => "parallelism-blocked",
            Self::EagerSpool => "eager-spool",
            Self::MemoryGrant => "memory-grant",
            Self::MemoryGrantFeedback => "memory-grant-feedback",
            Self::MissingStatistics => "missing-statistics",
            Self::OptimizerTimeout => "optimizer-timeout",
            Self::LegacyCe => "legacy-ce",
            Self::ManyToMany => "many-to-many",
            Self::RemoteQuery => "remote-query",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlitePlanRule {
    AutomaticIndex,
}

impl SqlitePlanRule {
    pub const fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::AutomaticIndex => "automatic-index",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MysqlPlanRule {
    JoinBuffer,
    TempTableSort,
    IndexIgnored,
}

impl MysqlPlanRule {
    pub const fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::JoinBuffer => "join-buffer",
            Self::TempTableSort => "temp-table-sort",
            Self::IndexIgnored => "index-ignored",
        })
    }
}
