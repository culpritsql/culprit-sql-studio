//! What TimescaleDB's job scheduler recorded.
pub type TimescaleJobsSnapshot =
    culprit_postgres_knowledge::timescale::jobs::evidence::TimescaleJobsSnapshot<crate::Observation>;

#[cfg(test)]
mod tests;
