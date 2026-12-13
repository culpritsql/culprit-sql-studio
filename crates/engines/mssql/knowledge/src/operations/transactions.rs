//! SQL Server's oldest qualifying cleanup holder is one current statistic, not a history of all transactions.
use super::valid_counter;
use crate::facts::snapshot::{SnapshotSample, original_rows};
use culprit_model::{
    EngineId, NativeActivityIdentity, SourceState, StateSourceCoverage,
    ids::valid_evidence_key as valid_key,
    resources::{CLEANUP_ATTENTION_AGE_SECONDS, OpenTransaction, TransactionActivity},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCleanupTransaction {
    pub session: NativeActivityIdentity,
    /// The generation is the engine's native begin time, with no invented UTC offset.
    pub transaction: NativeActivityIdentity,
    pub observed_time_without_offset: String,
    pub age_seconds: Option<String>,
    pub program: Option<String>,
    pub native_status: Option<String>,
    pub log_record_count: Option<String>,
    pub log_bytes_used: Option<String>,
    /// Native LSNs can exceed u64; decimal text preserves the entire value.
    pub begin_lsn: Option<String>,
    /// XSN membership includes transactions which make versions, independently of snapshot isolation.
    pub row_version_participant: bool,
    pub snapshot_isolation: Option<bool>,
    pub transaction_sequence_number: Option<String>,
    /// Time since the XSN was assigned, distinct from the transaction's age.
    pub versioning_age_seconds: Option<String>,
}
impl MssqlCleanupTransaction {
    pub fn needs_cleanup_investigation(&self) -> bool {
        self.is_valid()
            && self
                .age_seconds
                .as_deref()
                .and_then(|age| age.parse::<u64>().ok())
                .is_some_and(|age| age >= CLEANUP_ATTENTION_AGE_SECONDS)
    }
    pub fn has_database_evidence(&self) -> bool {
        self.snapshot_isolation == Some(true)
            || self.log_record_count.as_deref().is_some_and(|value| value.parse::<u64>().is_ok_and(|count| count > 0))
    }
    pub fn is_valid(&self) -> bool {
        let text = |value: &String| value.len() <= 2048;
        self.session.is_valid()
            && self.transaction.is_valid()
            && valid_key(&self.observed_time_without_offset)
            && [
                &self.age_seconds,
                &self.log_record_count,
                &self.log_bytes_used,
                &self.transaction_sequence_number,
                &self.versioning_age_seconds,
            ]
            .into_iter()
            .flatten()
            .all(|value| valid_counter(value))
            && [&self.program, &self.native_status].into_iter().flatten().all(text)
            && self.begin_lsn.as_deref().is_none_or(|value| {
                !value.is_empty() && value.len() <= 25 && value.bytes().all(|byte| byte.is_ascii_digit())
            })
            && (self.row_version_participant
                || self
                    .log_record_count
                    .as_deref()
                    .is_some_and(|value| value.parse::<u64>().is_ok_and(|count| count > 0)))
            && (self.row_version_participant
                || (self.snapshot_isolation.is_none()
                    && self.transaction_sequence_number.is_none()
                    && self.versioning_age_seconds.is_none()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCleanupHorizon {
    /// The oldest transaction with logged work or an explicit snapshot in this database.
    /// None establishes no such transaction, rather than proving no cleanup pressure.
    /// Source failures never produce this empty measurement.
    pub oldest_confirmed: Option<Box<MssqlCleanupTransaction>>,
    /// Native row-version membership cannot attribute this transaction to this database.
    pub oldest_unattributed_versioning: Option<Box<MssqlCleanupTransaction>>,
}
impl MssqlCleanupHorizon {
    pub fn is_empty(&self) -> bool {
        self.oldest_confirmed.is_none() && self.oldest_unattributed_versioning.is_none()
    }

    pub fn is_valid(&self) -> bool {
        self.oldest_confirmed.as_ref().is_none_or(|row| row.is_valid() && row.has_database_evidence())
            && self
                .oldest_unattributed_versioning
                .as_ref()
                .is_none_or(|row| row.is_valid() && row.row_version_participant && !row.has_database_evidence())
    }
}

/// One complete native observation of an empty boundary can clear the recorded retainer.
/// Missing bodies, partial coverage and another oldest transaction cannot clear it.
pub fn cleared_boundary<'a>(
    engine: &EngineId,
    coverage: &[StateSourceCoverage],
    mut points: impl Iterator<Item = (&'a str, &'a MssqlCleanupHorizon)>,
) -> Option<&'a str> {
    let (source, boundary) = points.next()?;
    (engine == &crate::ID
        && points.next().is_none()
        && boundary.oldest_confirmed.is_none()
        && coverage.iter().any(|entry| {
            entry.source == source
                && entry.records == 1
                && entry.complete_scope
                && entry.state == SourceState::Collected
                && entry.error_code.is_none()
                && entry.stopped.is_none()
        }))
    .then_some(source)
}

pub fn oldest_open_transaction(
    horizon: &MssqlCleanupHorizon,
    version_store_bytes: Option<f64>,
) -> Option<OpenTransaction> {
    let row = horizon.oldest_confirmed.as_ref()?;
    Some(OpenTransaction {
        catalog_only: false,
        session: row.session.id.clone(),
        seconds: row.age_seconds.as_ref()?.parse::<u64>().ok()? as f64,
        program: row.program.clone().filter(|value| !value.trim().is_empty()),
        activity: match (row.native_status.as_deref(), row.snapshot_isolation == Some(true)) {
            (Some("sleeping"), _) => TransactionActivity::IdleInTransaction,
            (_, true) => TransactionActivity::Snapshot,
            _ => TransactionActivity::Running,
        },
        state: None,
        // This is explicitly this database's version-store context, not bytes attributable to the transaction.
        held_bytes: version_store_bytes.filter(|_| row.snapshot_isolation == Some(true)),
        holder: culprit_model::resources::CleanupHolder::Session,
        xid_age: None,
        wrote: row.log_record_count.as_ref().and_then(|value| value.parse::<u64>().ok()).map(|count| count > 0),
        database: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_a_boundary_requires_one_complete_observed_empty_point() {
        let empty = MssqlCleanupHorizon { oldest_confirmed: None, oldest_unattributed_versioning: None };
        assert!(empty.is_empty());

        let holder = Box::new(MssqlCleanupTransaction {
            session: NativeActivityIdentity { id: "42".into(), generation: "2026-01-01T00:00:00Z".into() },
            transaction: NativeActivityIdentity { id: "100".into(), generation: "2026-01-01T00:00:01".into() },
            observed_time_without_offset: "2026-01-01T00:10:00".into(),
            age_seconds: Some("599".into()),
            program: None,
            native_status: None,
            log_record_count: Some("10".into()),
            log_bytes_used: None,
            begin_lsn: None,
            row_version_participant: true,
            snapshot_isolation: Some(true),
            transaction_sequence_number: None,
            versioning_age_seconds: None,
        });
        assert!(
            !MssqlCleanupHorizon { oldest_confirmed: Some(holder.clone()), oldest_unattributed_versioning: None }
                .is_empty()
        );
        assert!(
            !MssqlCleanupHorizon { oldest_confirmed: None, oldest_unattributed_versioning: Some(holder.clone()) }
                .is_empty()
        );
        assert!(
            !MssqlCleanupHorizon {
                oldest_confirmed: Some(holder.clone()),
                oldest_unattributed_versioning: Some(holder)
            }
            .is_empty()
        );
        let source = "cleanup_transactions";
        let complete = StateSourceCoverage::collected(source.into(), 1);
        let point = (source, &empty);
        assert_eq!(cleared_boundary(&crate::ID, std::slice::from_ref(&complete), [point].into_iter()), Some(source));

        for unavailable in [
            StateSourceCoverage::observed(source.into(), 1, false),
            StateSourceCoverage::collected(source.into(), 0),
            StateSourceCoverage::unavailable(source.into(), culprit_model::ErrorCode::PermissionDenied, None),
        ] {
            assert_eq!(cleared_boundary(&crate::ID, &[unavailable], [point].into_iter()), None);
        }
        let foreign = EngineId::from_static("test-extension");
        assert_eq!(cleared_boundary(&foreign, std::slice::from_ref(&complete), [point].into_iter()), None);
        assert_eq!(cleared_boundary(&crate::ID, std::slice::from_ref(&complete), std::iter::empty()), None);
        assert_eq!(cleared_boundary(&crate::ID, &[complete], [point, point].into_iter()), None);
    }
}

pub const MAX_CLEANUP_OBSERVATIONS: usize = 10_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub struct CleanupSnapshot<Row> {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<Row>,
}

pub trait CleanupSample: SnapshotSample {
    fn is_cleanup_sample(&self) -> bool;
}

impl<Row: CleanupSample> CleanupSnapshot<Row> {
    pub fn is_valid(&self) -> bool {
        self.observations.len() <= MAX_CLEANUP_OBSERVATIONS
            && culprit_model::ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && original_rows(&self.source, &self.observations, CleanupSample::is_cleanup_sample)
    }
}
