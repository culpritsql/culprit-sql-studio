//! SQL Server's oldest qualifying cleanup holder is one current statistic, not a history of all transactions.
use crate::{
    dataset::IncidentFamily,
    facts::{
        MssqlFact,
        snapshot::{OwnRow, SnapshotSample, original_rows},
    },
    recorded_troubles::{RecordedCase, RecordedKind, RecordedWords, ShownByRow},
};
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
    own_cleanup::OwnCleanup as _,
};
use culprit_model::{
    ActivityKey, ClientName, Counter, EngineId, NativeActivityIdentity, SourceState, StateSourceCoverage,
    derived_diagnosis::{DerivedParticipantRole as Role, DerivedSessionState},
    ids::valid_evidence_key as valid_key,
    message,
    plan::ActivityClient,
    resources::{CLEANUP_ATTENTION_AGE_SECONDS, OpenTransaction, TransactionActivity},
};
use culprit_protocol::{
    derived_diagnosis::{participants::DerivedActor, responsibility::SeenSession},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCleanupTransaction {
    pub session: NativeActivityIdentity,
    /// The generation is the engine's native begin time, with no invented UTC offset.
    pub transaction: NativeActivityIdentity,
    pub observed_time_without_offset: String,
    pub age_seconds: Option<Counter>,
    pub program: Option<ClientName>,
    pub native_status: Option<String>,
    pub log_record_count: Option<Counter>,
    pub log_bytes_used: Option<Counter>,
    /// Native LSNs can exceed u64; decimal text preserves the entire value.
    pub begin_lsn: Option<String>,
    /// XSN membership includes transactions which make versions, independently of snapshot isolation.
    pub row_version_participant: bool,
    pub snapshot_isolation: Option<bool>,
    pub transaction_sequence_number: Option<Counter>,
    /// Time since the XSN was assigned, distinct from the transaction's age.
    pub versioning_age_seconds: Option<Counter>,
}
impl MssqlCleanupTransaction {
    pub fn needs_cleanup_investigation(&self) -> bool {
        self.is_valid() && self.age_seconds.is_some_and(|age| age.get() >= CLEANUP_ATTENTION_AGE_SECONDS)
    }
    pub fn has_database_evidence(&self) -> bool {
        self.snapshot_isolation == Some(true) || self.has_logged_work()
    }
    fn seen_session(&self) -> SeenSession {
        let is_idle = self.native_status.as_deref() == Some("sleeping");
        let state = match self.native_status.as_deref() {
            Some("sleeping") => Some(DerivedSessionState::IdleInTransaction),
            Some("running") => Some(DerivedSessionState::Running),
            _ => None,
        };
        let transaction = is_idle.then(|| self.transaction.id.clone());
        SeenSession {
            actor: DerivedActor::Activity(ActivityKey { session: self.session.clone(), request: None, transaction }),
            client: self.program.clone().map(|program| ActivityClient {
                application: Some(program),
                user: None,
                host: None,
            }),
            state,
            native_state: self.native_status.clone(),
            database: None,
            transaction_age_ms: self.age_seconds.map(|age| Counter::new(age.get().saturating_mul(1_000))),
            statement: None,
        }
    }
    pub fn has_logged_work(&self) -> bool {
        self.log_record_count.is_some_and(|count| count.get() > 0)
    }
    pub fn is_valid(&self) -> bool {
        let text = |value: &str| value.len() <= 2048;
        self.session.is_valid()
            && self.transaction.is_valid()
            && valid_key(&self.observed_time_without_offset)
            && [self.program.as_deref(), self.native_status.as_deref()].into_iter().flatten().all(text)
            && self.begin_lsn.as_deref().is_none_or(|value| {
                !value.is_empty() && value.len() <= 25 && value.bytes().all(|byte| byte.is_ascii_digit())
            })
            && (self.row_version_participant || self.has_logged_work())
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

/// An old transaction holds back the cleanup of row versions and of the log.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CleanupBoundary {
    pub session: NativeActivityIdentity,
    pub transaction: NativeActivityIdentity,
}

impl RecordedCase for CleanupBoundary {
    type Seen = MssqlCleanupHorizon;
    const KIND: RecordedKind<Self> = RecordedKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read(
            "mssql.cleanup",
            First::Picked("h.transaction_id=@confirmed_in AND h.session_id=@confirmed_by"),
        )],
        asks: Asks::Reads(&["mssql.task-space"]),
        limit: IncidentLimit::HOLDS_CLEANUP_BACK,
        responsible: crate::who::VERSIONS,
        names: &[Names::Session {
            role: Role::Retainer,
            session: |horizon| Some(horizon.oldest_confirmed.as_deref()?.seen_session()),
        }],
        // The transaction ends with the process.
        over: IncidentRecovery::CompleteScope(AfterRestart::Over),
        shown_by: |horizon| {
            let age = horizon.oldest_confirmed.as_ref()?.age_seconds;
            Some(Extent::lasting(age.map(|age| Duration::from_secs(age.get()))))
        },
        words: RecordedWords::ItsReport { title: |_| message!("view.tempdb_question.question") },
    };
    const FAMILY: Option<IncidentFamily> = Some(IncidentFamily::Cleanup);

    fn is_valid(&self) -> bool {
        self.session.is_valid() && self.transaction.is_valid()
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }
}

impl ShownByRow for CleanupBoundary {
    fn row<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<&MssqlCleanupHorizon> {
        if let MssqlFact::MssqlCleanupHorizon(horizon) = fact { Some(horizon) } else { None }
    }

    fn kept(horizon: &MssqlCleanupHorizon) -> Option<Self> {
        let oldest = horizon.oldest_confirmed.as_deref()?;
        Some(Self { session: oldest.session.clone(), transaction: oldest.transaction.clone() })
    }

    /// A row alone can't tell. See `cleared_boundary`.
    fn is_over(_: &MssqlCleanupHorizon) -> bool {
        false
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
        seconds: row.age_seconds?.get() as f64,
        program: row.program.as_ref().filter(|value| !value.trim().is_empty()).map(ClientName::shown),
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
        wrote: row.log_record_count.map(|count| count.get() > 0),
        database: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::named_parts::named_by;
    use culprit_protocol::derived_diagnosis::responsibility::{Named, NamedSession};

    fn holder() -> MssqlCleanupTransaction {
        MssqlCleanupTransaction {
            session: NativeActivityIdentity { id: "42".into(), generation: "2026-01-01T00:00:00Z".into() },
            transaction: NativeActivityIdentity { id: "100".into(), generation: "2026-01-01T00:00:01".into() },
            observed_time_without_offset: "2026-01-01T00:10:00".into(),
            age_seconds: Some(Counter::new(599)),
            program: None,
            native_status: None,
            log_record_count: Some(Counter::new(10)),
            log_bytes_used: None,
            begin_lsn: None,
            row_version_participant: true,
            snapshot_isolation: Some(true),
            transaction_sequence_number: None,
            versioning_age_seconds: None,
        }
    }

    /// The title names it, so the report has to name the same one.
    #[test]
    fn whoever_has_the_oldest_transaction_is_named_with_its_program_and_what_it_does() {
        let named = |horizon: &MssqlCleanupHorizon| named_by(CleanupBoundary::KIND.names, horizon).pop();
        let of = |status: &str| {
            let program = Some("nightly-report".into());
            let transaction = MssqlCleanupTransaction { program, native_status: Some(status.to_owned()), ..holder() };
            let horizon = MssqlCleanupHorizon {
                oldest_confirmed: Some(Box::new(transaction)),
                oldest_unattributed_versioning: None,
            };
            let Some(Named::Session(of_the_row)) = named(&horizon) else { panic!("nobody") };
            let NamedSession { role, session } = *of_the_row;
            assert_eq!(role, Role::Retainer);
            assert_eq!(session.client.unwrap().application.as_deref(), Some("nightly-report"));
            assert_eq!(session.transaction_age_ms, Some(Counter::new(599_000)));
            let DerivedActor::Activity(key) = session.actor else { panic!("the row has its session") };
            assert_eq!(key.session, holder().session);
            (session.state, key.transaction)
        };
        // A session that sleeps runs no request. Only the transaction that it left open says which work is meant.
        assert_eq!(of("sleeping"), (Some(DerivedSessionState::IdleInTransaction), Some(holder().transaction.id)));
        assert_eq!(of("running"), (Some(DerivedSessionState::Running), None));
        assert_eq!(of("dormant"), (None, None));

        // Nobody confirmed that this one keeps anything.
        let unconfirmed =
            MssqlCleanupHorizon { oldest_confirmed: None, oldest_unattributed_versioning: Some(Box::new(holder())) };
        assert!(named(&unconfirmed).is_none());
    }

    #[test]
    fn clearing_a_boundary_requires_one_complete_observed_empty_point() {
        let empty = MssqlCleanupHorizon { oldest_confirmed: None, oldest_unattributed_versioning: None };
        assert!(empty.is_empty());

        let holder = Box::new(holder());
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

impl<Row: OwnRow> CleanupSample for Row {
    fn is_cleanup_sample(&self) -> bool {
        let source = self.sample_identity().source.as_str();
        self.native_fact().is_some_and(|fact| fact.cleanup_finding(source).is_some())
    }
}

impl<Row: CleanupSample> CleanupSnapshot<Row> {
    pub fn is_valid(&self) -> bool {
        self.observations.len() <= culprit_check_kit::own_cleanup::MAX_CLEANUP_ROWS
            && culprit_model::ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && original_rows(&self.source, &self.observations, CleanupSample::is_cleanup_sample)
    }
}
