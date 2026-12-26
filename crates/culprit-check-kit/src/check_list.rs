//! The checks an owner ships, each named once.
//!
//! A declaration takes its ID from its owner's list. The host's table has a row for each shared entry, so one that was
//! never registered doesn't compile. A test in the host compares each engine's list with the checks that run.

/// An entry of a list that [`check_list!`](macro@crate::check_list) made.
pub trait ListedCheck: Copy + 'static {
    const ALL: &'static [Self];

    /// The check's ID in reports, commands and dismissals.
    fn name(self) -> &'static str;

    fn id(self) -> culprit_model::CheckId {
        culprit_model::CheckId::parse(self.name()).expect("a listed check has a valid ID")
    }
}

/// Name the checks of one owner. A declaration accepts only an entry of such a list.
#[macro_export]
macro_rules! check_list {
    ($(#[$doc:meta])* $vis:vis enum $list:ident { $($check:ident = $name:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        $vis enum $list {
            $($check,)+
        }

        #[allow(dead_code, reason = "A list needs neither of these when nobody asks for them")]
        impl $list {
            pub const ALL: &'static [Self] = &[$(Self::$check,)+];

            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$check => $name,)+
                }
            }
        }

        impl $crate::ListedCheck for $list {
            const ALL: &'static [Self] = Self::ALL;

            fn name(self) -> &'static str {
                Self::name(self)
            }
        }
    };
}

check_list! {
    /// The checks that more than one engine can run. Some of them wait until an engine's
    /// [analysis policy](crate::engine_policy::EngineAnalysisPolicy) lists them, because not every engine has the
    /// evidence they need.
    pub enum SharedCheck {
        AuditDisabled = "audit-disabled",
        BackupRetentionShort = "backup-retention-short",
        BigResult = "big-result",
        ChattyQuery = "chatty-query",
        Config = "config",
        ConnectionChurn = "connection-churn",
        ContentionShare = "contention-share",
        Deadlocks = "deadlocks",
        DuplicateIndex = "duplicate-index",
        FailingQuery = "failing-query",
        FilteredScan = "filtered-scan",
        GrowingWork = "growing-work",
        HeavyQuery = "heavy-query",
        HeldCleanup = "held-cleanup",
        IntegrityCheckOverdue = "integrity-check-overdue",
        LargeRows = "large-rows",
        LockTime = "lock-time",
        LogVolume = "log-volume",
        NetworkWait = "network-wait",
        OperationalErrors = "operational-errors",
        OverIndexed = "over-indexed",
        OverlappingIndex = "overlapping-index",
        ParameterSensitive = "parameter-sensitive",
        PasswordAuthEnabled = "password-auth-enabled",
        PlanInsights = "plan-insights",
        PlanWarnings = "plan-warnings",
        PlanningTime = "planning-time",
        PublicEndpoint = "public-endpoint",
        QueryFamily = "query-family",
        Regression = "regression",
        RepeatedRequest = "repeated-request",
        RepeatedWait = "repeated-wait",
        ReplicaLag = "replica-lag",
        SampledShare = "sampled-share",
        ScanHeavy = "scan-heavy",
        SequenceCapacity = "sequence-capacity",
        SlowStorage = "slow-storage",
        StaleStatistics = "stale-stats",
        TempSpill = "temp-spill",
        UnencryptedConnections = "unencrypted-connections",
        UnindexedForeignKey = "unindexed-fk",
        UnstableQuery = "unstable-query",
        UntrustedConstraint = "untrusted-constraint",
        UnusedIndex = "unused-index",
        WorkShare = "work-share",
        WorkerPressure = "worker-pressure",
    }
}

check_list! {
    /// Names under which more than one check reports. An engine without a check of that name reports the same trouble
    /// through a shared check, and it keeps its name in reports and dismissals. So does an expiring last partition, which
    /// PostgreSQL reports with its own check of the space in tables.
    pub enum SharedFinding {
        TableSpace = "table-bloat",
    }
}
