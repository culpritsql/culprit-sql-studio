//! The approved reads whose cost nobody can look up, with the reason. `dev/budgets.toml` counts them, and that number only
//! goes down.

pub(super) const WITHOUT_NUMBERS: &[(&str, &[&str])] = &[
    ("It was approved before a file kept the numbers.", &["mysql.group-replication"]),
    (
        "They ask about a session or a member of an open case, and the measuring script opens none yet.",
        &["mysql.blocking", "mysql.metadata-lock-context", "mysql.group-member-log", "mysql.current-request-work"],
    ),
];
