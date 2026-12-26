//! SQL Server and Azure SQL operational report preparation.

pub(super) use super::{Snapshot, recorded_operational};

fn owns_snapshot(snapshot: &Snapshot) -> bool {
    snapshot.server.engine == culprit_portable_roster::engine_ids::MSSQL
}

pub(super) fn admit_explanation<R>(
    snapshot: &mut Snapshot,
    source: String,
    message: culprit_model::i18n::Message,
    result: culprit_model::error::Result<R>,
) -> Option<R> {
    if result.is_err() && !owns_snapshot(snapshot) {
        return None;
    }
    super::admit_explanation(snapshot, source, message, result)
}

pub(crate) mod cleanup;
pub(crate) mod completed_spills;
pub(crate) mod index_configuration;
pub(crate) mod indexed_views;
pub(crate) mod instance_resources;
pub(crate) mod numa_nodes;
pub(crate) mod page_server_reads;
pub(crate) mod performance_counters;
pub(crate) mod storage;
pub(crate) mod table_full_text;
pub(crate) mod table_temporal;

pub(super) mod operational_sections;

// These go through Core's whole preparation. The rules themselves are tested where SQL Server keeps them.
#[cfg(test)]
mod change_capture {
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
