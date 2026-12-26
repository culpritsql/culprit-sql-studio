//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

/// The facts of a scan, by the names that PostgreSQL gives them.
pub use culprit_postgres_knowledge::facts::scan;

/// Compose the owner's native tags with the host's checked activity and receipt carriers.
pub type PostgresFact = culprit_postgres_knowledge::facts::rows::FactIn<crate::Observation>;
