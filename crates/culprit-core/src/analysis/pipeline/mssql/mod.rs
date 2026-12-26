//! SQL Server and Azure SQL operational report preparation.

use super::Snapshot;

fn owns_snapshot(snapshot: &Snapshot) -> bool {
    snapshot.server.engine == culprit_portable_roster::engine_ids::MSSQL
}

pub(crate) mod cleanup;
pub(super) mod operational_sections;

// These go through Core's whole preparation. The rules themselves are tested where SQL Server keeps them.
#[cfg(test)]
mod change_capture {
    mod tests;
}
#[cfg(test)]
mod completed_spills {
    mod tests;
}
#[cfg(test)]
mod counter_ratios {
    mod tests;
}
#[cfg(test)]
mod database_properties {
    mod tests;
}
