//! The reads a built-in profile can admit. `safety` resolves each one to its SQL templates.

#[derive(Clone, Copy)]
pub enum GuardedRead {
    /// The recipe's row says what it sends.
    Declared(&'static crate::safety::DeclaredSql),
    QueryHistory,
    ResourceHistory,
    PoolResourceHistory,
    DeadlockHistory,
    SystemHealthDeadlocks,
}
