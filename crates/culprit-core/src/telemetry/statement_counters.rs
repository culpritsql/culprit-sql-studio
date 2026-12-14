//! The closed operational envelope supplies the observation type for a portable counter read.
pub type StatementCounterSnapshot = culprit_protocol::StatementCounterSnapshot<crate::Observation>;

#[cfg(test)]
mod tests;
