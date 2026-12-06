//! Relation-lock SQL lives in `culprit_postgres_knowledge::relation_locks`.
//! Kept as a re-export bridge while `culprit-workspace` hashes this path in its built-in safety fingerprint.
pub(super) use culprit_postgres_knowledge::relation_locks::focused_locks_query;
