//! The kinds of incidents that every engine can have and that no test causes in a running collector on this product yet, with
//! the reason. `dev/budgets.toml` counts them, and that number only goes down.

const NOT_WRITTEN: &str = "No scripted or real server causes it in a running collector yet.";

pub(super) const SHARED_WITHOUT_A_PROOF: &[(&str, &str, &[&str])] = &[
    ("postgres", NOT_WRITTEN, &["HeavyStatement"]),
    ("postgres", "Its log is a file, and only an operator knows where that is.", &["LoggedFailure"]),
    ("mysql", NOT_WRITTEN, &["LongRequest", "Deadlock"]),
    ("mariadb", NOT_WRITTEN, &["LongRequest", "ClientWait", "Deadlock"]),
    (
        "yugabyte",
        "A test at a real node opens it and reads who had the row, but doesn't wait for its end.",
        &["LockWait"],
    ),
    ("yugabyte", NOT_WRITTEN, &["LongRequest", "HeavyStatement"]),
    ("clickhouse", NOT_WRITTEN, &["LongRequest", "HeavyStatement"]),
];
