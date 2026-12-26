//! What the checks do with the rows of each source, in the captures that a scan reads.

use crate::{
    MssqlCheck,
    capture_recipes::{CaptureRead, DECLARED, Selects},
    dataset::MssqlDataset,
    replication::{hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE, samples::MSSQL_AZURE_REPLICA_STATE_SOURCE},
    resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
    sources,
};
use culprit_check_kit::SharedCheck;
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::saved_scan::{
    CaptureSubject, RowUse,
    RowUse::{AwaitsCheck, EvidenceOnly, Judged},
    RowsBySource, SavedSource, rows_by_source,
};
use std::collections::BTreeSet;

const CLEANUP: RowUse = Judged(&[SharedCheck::HeldCleanup.name()]);
const COPIES: &[&str] = &[SharedCheck::ReplicaLag.name()];
const LIMITS: RowUse = Judged(&[MssqlCheck::TierLimit.name()]);
/// How many requests wait right now. The polls look at the same waits every minute and open an incident when they last. A
/// capture every quarter of an hour sees one moment, and that alone is no finding.
const QUEUE: RowUse = EvidenceOnly(EvidenceUse::Incidents);
const STORAGE: RowUse = Judged(&[MssqlCheck::StorageCapacity.name()]);
const TUNING: RowUse = Judged(&[MssqlCheck::TuningAdvice.name()]);

/// Only the captures with more than one source are here. One source has the answer of its dataset.
const DECIDED: &[(&str, RowUse)] = &[
    (sources::RESOURCES.name, LIMITS),
    (MSSQL_READABLE_RESOURCE_HISTORY_SOURCE, LIMITS),
    (sources::DATABASE_PROPERTIES.name, Judged(&[SharedCheck::IntegrityCheckOverdue.name()])),
    (sources::LOG_CAPACITY.name, STORAGE),
    (sources::FILE_CAPACITY.name, STORAGE),
    (sources::SEQUENCE_CAPACITY.name, Judged(&[SharedCheck::SequenceCapacity.name()])),
    (sources::OPEN_TRANSACTIONS.name, CLEANUP),
    (sources::VERSION_STORE.name, CLEANUP),
    (sources::PERSISTENT_VERSION_STORE.name, CLEANUP),
    (sources::CONFIGURED_LOG_RATES.name, EvidenceOnly(EvidenceUse::Report)),
    // Pages that SQL Server itself found damaged. The scan shows them in a report and has no finding for them either.
    (sources::SUSPECT_PAGES.name, AwaitsCheck(&[SharedCheck::OperationalErrors.name()])),
    (sources::FILE_LATENCY.name, Judged(&[SharedCheck::SlowStorage.name()])),
    (sources::PENDING_GRANTS.name, QUEUE),
    (sources::WORKER_QUEUE.name, QUEUE),
    (sources::COMPILATION_QUEUE.name, QUEUE),
    (sources::AVAILABILITY_GROUP_STATE.name, Judged(COPIES)),
    (sources::GEO_REPLICATION_LINKS.name, Judged(COPIES)),
    (MSSQL_AZURE_REPLICA_STATE_SOURCE, Judged(COPIES)),
    // Which copies a database has and whom each one follows. Nothing in it says how late one is.
    (MSSQL_HYPERSCALE_REPLICAS_SOURCE, AwaitsCheck(COPIES)),
    (sources::TUNING_OPTIONS.name, TUNING),
    (sources::TUNING_RECOMMENDATIONS.name, TUNING),
    (sources::FORCED_PLANS.name, TUNING),
    (sources::QUERY_HINTS.name, TUNING),
];

pub(super) fn of(source: SavedSource<MssqlDataset>, subject: CaptureSubject) -> RowsBySource {
    let fills = |read: &&CaptureRead| {
        saved_source(read.selects) == Some(source)
            && read.subjects.iter().any(|taken| CaptureSubject::of_recipe(taken) == subject)
    };
    let declared: BTreeSet<_> = DECLARED.iter().filter(fills).flat_map(|read| read.sources).copied().collect();
    rows_by_source(declared, DECIDED)
}

/// `None` for a read that answers one question of an incident.
fn saved_source(selects: Selects) -> Option<SavedSource<MssqlDataset>> {
    match selects {
        Selects::Dataset(dataset) | Selects::Source(dataset, _) => Some(SavedSource::Snapshot(dataset)),
        Selects::Activity => Some(SavedSource::Activity),
        Selects::QueryHistory => Some(SavedSource::QueryHistory),
        Selects::ResourceHistory { .. } => Some(SavedSource::ResourceHistory),
        Selects::DeadlockHistory { .. } => Some(SavedSource::DeadlockHistory),
        Selects::Blocking | Selects::CurrentRequestWork | Selects::Focused(_) | Selects::Question(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::waits::{COMPILATION_ADMISSION_WAIT, activity_wait_class};

    #[test]
    fn a_queue_without_a_finding_is_one_whose_waits_open_an_incident() {
        let opens = [
            (sources::PENDING_GRANTS.name, "RESOURCE_SEMAPHORE"),
            (sources::WORKER_QUEUE.name, "THREADPOOL"),
            (sources::COMPILATION_QUEUE.name, COMPILATION_ADMISSION_WAIT),
        ];
        for (_, wait) in opens {
            assert!(activity_wait_class(wait).is_some(), "{wait}");
        }
        let left = DECIDED.iter().filter(|(_, used)| *used == QUEUE).map(|(source, _)| *source);
        assert_eq!(left.collect::<BTreeSet<_>>(), opens.map(|(source, _)| source).into());
    }
}
