//! The approved reads whose cost nobody can look up, with the reason. `dev/budgets.toml` counts them, and that number only
//! goes down.

pub(super) const WITHOUT_NUMBERS: &[(&str, &[&str])] = &[
    (
        "They were approved before a file kept the numbers.",
        &[
            "postgres.activity",
            "postgres.statement-counters",
            "postgres.settings",
            "postgres.tables",
            "postgres.indexes",
        ],
    ),
    (
        "They ask about a session of an open case, and the measuring script opens none yet.",
        &[
            "postgres.readable-secondary-recovery",
            "postgres.transaction-metadata",
            "postgres.maintenance-progress",
            "postgres.current-request-work",
            "postgres.blocking",
        ],
    ),
];
